"""Relay demo access: visitors request access, the owner approves by email,
and the visitor's IP is added to the demo security group for a limited time.

Routes (API Gateway HTTP API, payload v2):
  POST /requests        visitor submits name/email/company/reason
  GET  /requests/{id}   visitor polls status (only from the same IP)
  GET  /review          owner opens the link from the email (shows details)
  POST /review          owner approves or rejects (form post, single use)
Scheduled event:        revokes access whose time is up
"""
import base64
import logging
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError

TABLE = os.environ["TABLE_NAME"]
SG_ID = os.environ["SECURITY_GROUP_ID"]
PORTS = [int(p) for p in os.environ.get("DEMO_PORTS", "80").split(",") if p.strip()]
OWNER_PORTS = [int(p) for p in os.environ.get("OWNER_PORTS", "8000,50051").split(",") if p.strip()]
OWNER_EMAIL = os.environ["OWNER_EMAIL"]
SENDER_EMAIL = os.environ.get("SENDER_EMAIL") or OWNER_EMAIL
SENDER_NAME = os.environ.get("SENDER_NAME", "Relay Compute")
NOTIFY_VISITORS = os.environ.get("NOTIFY_VISITORS", "true").lower() == "true"
SITE_URL = os.environ.get("SITE_URL", "https://shreyas-bk24.github.io/relay-compute/")
DEMO_URL = os.environ.get("DEMO_URL", "")
DEMO_API_KEY = os.environ.get("DEMO_API_KEY", "")
ACCESS_HOURS = int(os.environ.get("ACCESS_HOURS", "48"))
INSTANCE_ID = os.environ.get("INSTANCE_ID", "")  # empty = don't manage the instance
BOOT_GRACE = int(os.environ.get("BOOT_GRACE_SECONDS", "120"))  # time for the app to come up after boot
INSTANCE_KEY = "__instance__"
OWNER_PREFIX = "owner#"  # DynamoDB items for your own machines
DEVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")  # DynamoDB marker: did this API start the instance?
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")
TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TG_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
# A random string you choose. Telegram sends it back in a header on every webhook call,
# and it unlocks the one-time /telegram/setup link.
TG_SECRET = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "")

_ddb = boto3.resource("dynamodb").Table(TABLE)
_ec2 = boto3.client("ec2")
_ses = boto3.client("ses")

log = logging.getLogger()
log.setLevel(logging.INFO)

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,40}$")


# ---------- helpers ----------

def _json(status, body):
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(body),
    }


def _html(status, body):
    page = (
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<meta name=robots content=noindex><title>Relay demo access</title>"
        "<style>body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;"
        "background:#03060F;color:#E9ECFF}dt{color:#949BC4;margin-top:.6rem}dd{margin:0}"
        "button{font:600 1rem system-ui;padding:.7rem 1.2rem;border-radius:10px;border:0;cursor:pointer;margin-right:.5rem}"
        ".ok{background:#2E7BFF;color:#fff}.no{background:#1E2A55;color:#E9ECFF}</style>" + body
    )
    return {"statusCode": status, "headers": {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"}, "body": page}


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _now():
    return int(time.time())


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _clean(value, limit):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(value or "")).strip()[:limit]


def _source_ip(event):
    ip = event.get("requestContext", {}).get("http", {}).get("sourceIp", "")
    return str(ipaddress.ip_address(ip))  # raises ValueError if missing or malformed


def _body(event):
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8", "replace")
    return raw


def _base_url(event):
    ctx = event.get("requestContext", {})
    stage = ctx.get("stage", "$default")
    prefix = "" if stage == "$default" else "/" + stage
    return "https://" + ctx.get("domainName", "") + prefix


def _ip_rule(ip):
    addr = ipaddress.ip_address(ip)
    if addr.version == 6:
        return {"Ipv6Ranges": [{"CidrIpv6": f"{ip}/128", "Description": "relay-demo"}]}
    return {"IpRanges": [{"CidrIp": f"{ip}/32", "Description": "relay-demo"}]}


def _permissions(ip, req_id, until):
    perms = []
    for port in PORTS:
        rule = _ip_rule(ip)
        for rng in rule.get("IpRanges", []) + rule.get("Ipv6Ranges", []):
            rng["Description"] = f"relay-demo {req_id} until {_iso(until)}"[:255]
        perms.append({"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **rule})
    return perms


def _grant(ip, req_id, until):
    for perm in _permissions(ip, req_id, until):
        try:
            _ec2.authorize_security_group_ingress(GroupId=SG_ID, IpPermissions=[perm])
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidPermission.Duplicate":
                raise


def _rules(ip, ports, description):
    perms = []
    for port in ports:
        rule = _ip_rule(ip)
        for rng in rule.get("IpRanges", []) + rule.get("Ipv6Ranges", []):
            rng["Description"] = description[:255]
        perms.append({"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **rule})
    return perms


def _grant_ports(ip, ports, description):
    for perm in _rules(ip, ports, description):
        try:
            _ec2.authorize_security_group_ingress(GroupId=SG_ID, IpPermissions=[perm])
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidPermission.Duplicate":
                raise


def _revoke_ports(ip, ports):
    for port in ports:
        perm = {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **_ip_rule(ip)}
        for rng in perm.get("IpRanges", []) + perm.get("Ipv6Ranges", []):
            rng.pop("Description", None)
        try:
            _ec2.revoke_security_group_ingress(GroupId=SG_ID, IpPermissions=[perm])
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidPermission.NotFound":
                raise


def _owner_devices():
    items = []
    kwargs = {"FilterExpression": Attr("id").begins_with(OWNER_PREFIX)}
    while True:
        resp = _ddb.scan(**kwargs)
        items += resp.get("Items", [])
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _ports_still_needed(ip, skip_visitor_id=None, skip_device=None):
    """Ports that must stay open for this IP because another visitor or owner device uses it."""
    keep = set()
    for d in _owner_devices():
        if d.get("owner_ip") == ip and d["id"] != skip_device:
            keep.update(OWNER_PORTS)
    for v in _ddb.query(IndexName="by_ip", KeyConditionExpression=Key("ip").eq(ip)).get("Items", []):
        if v["id"] != skip_visitor_id and v["status"] == "approved" and int(v.get("expires_at", 0)) > _now():
            keep.update(PORTS)
    return keep


def _revoke(ip, visitor_id=None):
    keep = _ports_still_needed(ip, skip_visitor_id=visitor_id)
    _revoke_ports(ip, [p for p in PORTS if p not in keep])


def _from():
    name = SENDER_NAME.replace('"', "")
    return f'"{name}" <{SENDER_EMAIL}>' if name else SENDER_EMAIL


def _notify_visitor(item, subject, text):
    """Email the visitor. Never fails the request: in the SES sandbox, unverified
    addresses are rejected, and that must not block the owner's approval."""
    if not NOTIFY_VISITORS:
        return False
    try:
        _ses.send_email(
            Source=_from(),
            Destination={"ToAddresses": [item["email"]]},
            ReplyToAddresses=[OWNER_EMAIL],
            Message={"Subject": {"Data": subject}, "Body": {"Text": {"Data": text}}},
        )
        return True
    except ClientError as e:
        log.warning("visitor email to %s failed: %s", item["email"], e.response["Error"].get("Message"))
        return False


def _instance():
    """(state, launch_ts) of the demo instance, or (None, 0) if not managed or not found."""
    if not INSTANCE_ID:
        return None, 0
    try:
        inst = _ec2.describe_instances(InstanceIds=[INSTANCE_ID])["Reservations"][0]["Instances"][0]
    except (ClientError, IndexError, KeyError) as e:
        log.warning("describe instance failed: %s", e)
        return None, 0
    launch = inst.get("LaunchTime")
    return inst["State"]["Name"], int(launch.timestamp()) if launch else 0


def _demo_ready():
    """True if the demo should be reachable now; False if it's off or still booting. None = not managed."""
    state, launched = _instance()
    if state is None:
        return None
    return state == "running" and _now() - launched >= BOOT_GRACE


def _start_instance(reason):
    """Start the instance if it's stopped. Returns 'started', 'running', 'starting' or None."""
    state, _ = _instance()
    if state is None:
        return None
    if state == "running":
        return "running"
    if state in ("pending",):
        return "starting"
    if state == "stopping":
        # Can't start while stopping; the next status poll or approval will retry.
        return "starting"
    try:
        _ec2.start_instances(InstanceIds=[INSTANCE_ID])
    except ClientError as e:
        log.error("start instance failed: %s", e)
        return None
    _ddb.put_item(Item={"id": INSTANCE_KEY, "started_by_api": True, "started_at": _now(), "reason": reason})
    return "started"


def _stop_instance_if_ours():
    """Stop the instance only if this API started it and nobody has access any more."""
    if not INSTANCE_ID:
        return False
    marker = _ddb.get_item(Key={"id": INSTANCE_KEY}).get("Item")
    if not marker or not marker.get("started_by_api"):
        return False  # started by hand: leave it alone
    active = [i for i in _ddb.query(IndexName="by_status", KeyConditionExpression=Key("status").eq("approved")).get("Items", [])
              if int(i.get("expires_at", 0)) > _now()]
    if active:
        return False
    state, _ = _instance()
    if state not in ("running", "pending"):
        _ddb.delete_item(Key={"id": INSTANCE_KEY})
        return False
    try:
        _ec2.stop_instances(InstanceIds=[INSTANCE_ID])
    except ClientError as e:
        log.error("stop instance failed: %s", e)
        return False
    _ddb.delete_item(Key={"id": INSTANCE_KEY})
    return True


def _first(name):
    return (name.split() or ["there"])[0]


# ---------- routes ----------

def create_request(event):
    try:
        ip = _source_ip(event)
        data = json.loads(_body(event) or "{}")
    except (ValueError, json.JSONDecodeError):
        return _json(400, {"error": "bad_request"})

    # Honeypot: a field hidden from people. Not called "website", because phone autofill filled that in
    # and silently dropped real requests.
    if data.get("hp"):
        return _json(202, {"id": secrets.token_urlsafe(12), "status": "pending"})

    name = _clean(data.get("name"), 80)
    email = _clean(data.get("email"), 254)
    company = _clean(data.get("company"), 120)
    reason = _clean(data.get("reason"), 600)
    if not name or not EMAIL_RE.match(email):
        return _json(400, {"error": "name_and_valid_email_required"})

    # One open request per IP: return the existing one instead of emailing again.
    existing = _ddb.query(
        IndexName="by_ip",
        KeyConditionExpression=Key("ip").eq(ip),
    ).get("Items", [])
    for item in existing:
        if item["status"] == "pending" or (item["status"] == "approved" and int(item.get("expires_at", 0)) > _now()):
            key = secrets.token_urlsafe(18)
            _ddb.update_item(Key={"id": item["id"]}, UpdateExpression="SET status_key = :k",
                             ExpressionAttributeValues={":k": _hash(key)})
            if item["status"] == "pending" and not item.get("tg_msg"):
                _tg_new_request(item)  # the first alert never went out; try again
            return _json(200, {"id": item["id"], "status": item["status"], "key": key})

    req_id = secrets.token_urlsafe(12)
    token = secrets.token_urlsafe(24)
    status_key = secrets.token_urlsafe(18)  # lets the visitor's browser check status even if their IP changes
    now = _now()
    _ddb.put_item(Item={
        "id": req_id, "ip": ip, "name": name, "email": email, "company": company,
        "reason": reason, "status": "pending", "created_at": now,
        "token_hash": _hash(token), "status_key": _hash(status_key), "ttl": now + 30 * 86400,
    })

    link = f"{_base_url(event)}/review?id={req_id}&t={urllib.parse.quote(token)}"
    text = (
        f"New Relay demo access request\n\nName: {name}\nEmail: {email}\nCompany: {company or '-'}\n"
        f"IP: {ip}\nReason: {reason or '-'}\n\nReview it (approve or reject): {link}\n\n"
        f"Approving opens ports {', '.join(map(str, PORTS))} to this IP for {ACCESS_HOURS} hours."
    )
    _tg_new_request({"id": req_id, "name": name, "email": email, "company": company, "reason": reason, "ip": ip})
    try:
        _ses.send_email(
            Source=_from(),
            Destination={"ToAddresses": [OWNER_EMAIL]},
            ReplyToAddresses=[email],
            Message={
                "Subject": {"Data": f"Relay demo request: {name}" + (f" ({company})" if company else "")},
                "Body": {"Text": {"Data": text}},
            },
        )
    except ClientError as e:
        # Don't lose the request over email trouble (e.g. SES identity not verified); Telegram still fires.
        log.error("owner email failed: %s", e.response["Error"].get("Message"))
    _notify_visitor(
        {"email": email},
        "We got your Relay demo request",
        f"Hi {_first(name)},\n\nThanks for your interest in Relay Compute. We've received your request to see the "
        f"live demo and will review it shortly, usually the same day.\n\nOnce it's approved, we'll email you the demo "
        f"link. It will work from the network you sent the request from ({ip}) for {ACCESS_HOURS} hours.\n\n"
        f"Relay Compute\n{SITE_URL}",
    )
    return _json(201, {"id": req_id, "status": "pending", "key": status_key})


def get_status(event, req_id):
    if not ID_RE.match(req_id or ""):
        return _json(404, {"error": "not_found"})
    item = _ddb.get_item(Key={"id": req_id}).get("Item")
    key = (event.get("queryStringParameters") or {}).get("k", "")
    try:
        ip = _source_ip(event)
    except ValueError:
        ip = ""
    # Status, and the demo link, only for the requester: their browser's status key, or the same IP.
    allowed = item and (
        (key and item.get("status_key") and hmac.compare_digest(item["status_key"], _hash(key)))
        or item["ip"] == ip
    )
    if not allowed:
        return _json(404, {"error": "not_found"})
    status = item["status"]
    if status == "approved" and int(item.get("expires_at", 0)) <= _now():
        status = "expired"
    body = {"id": req_id, "status": status}
    if status == "approved":
        ready = _demo_ready()
        if ready is False:
            state, _ = _instance()
            if state == "stopped":  # e.g. stopped by hand after approval: bring it back
                _start_instance("visitor waiting")
            body["starting"] = True
        else:
            body["demo_url"] = DEMO_URL
        body["expires_at"] = _iso(int(item["expires_at"]))
    return _json(200, body)


def _load_for_review(req_id, token):
    if not ID_RE.match(req_id or "") or not token:
        return None
    item = _ddb.get_item(Key={"id": req_id}).get("Item")
    if not item or not hmac.compare_digest(item.get("token_hash", ""), _hash(token)):
        return None
    return item


def review_page(event):
    q = event.get("queryStringParameters") or {}
    item = _load_for_review(q.get("id"), q.get("t"))
    if not item:
        return _html(404, "<h1>Link not valid</h1>")
    e = html.escape
    details = (
        f"<h1>Demo access request</h1><dl>"
        f"<dt>Name</dt><dd>{e(item['name'])}</dd><dt>Email</dt><dd>{e(item['email'])}</dd>"
        f"<dt>Company</dt><dd>{e(item.get('company') or '-')}</dd><dt>IP</dt><dd>{e(item['ip'])}</dd>"
        f"<dt>Reason</dt><dd>{e(item.get('reason') or '-')}</dd><dt>Status</dt><dd>{e(item['status'])}</dd></dl>"
    )
    if item["status"] != "pending":
        return _html(200, details + "<p>This request has already been handled.</p>")
    # A form post, not a GET link, so mail scanners that prefetch links can't approve anything.
    form = (
        f"<form method=post action='review'><input type=hidden name=id value='{e(item['id'])}'>"
        f"<input type=hidden name=t value='{e(q.get('t'))}'>"
        f"<p><button class=ok name=action value=approve>Approve for {ACCESS_HOURS} hours</button>"
        f"<button class=no name=action value=reject>Reject</button></p></form>"
    )
    return _html(200, details + form)


class AlreadyHandled(Exception):
    pass


def _approve(item):
    """Open the demo to the request's IP. Returns (until, emailed). Raises AlreadyHandled."""
    req_id = item["id"]
    until = _now() + ACCESS_HOURS * 3600
    # Mark first (only if still pending), so two clicks can't both open the firewall.
    try:
        _ddb.update_item(
            Key={"id": req_id},
            UpdateExpression="SET #s = :a, expires_at = :u, token_hash = :x",
            ConditionExpression="#s = :p",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":a": "approved", ":u": until, ":x": "", ":p": "pending"},
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise AlreadyHandled()
        raise
    try:
        _grant(item["ip"], req_id, until)
    except ClientError:
        # Put it back to pending so the owner can retry.
        _ddb.update_item(
            Key={"id": req_id},
            UpdateExpression="SET #s = :p, token_hash = :h REMOVE expires_at",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":p": "pending", ":h": item.get("token_hash", "")},
        )
        raise
    started = _start_instance(f"approved {item['name']}")
    if started == "started":
        _tg("sendMessage", {"chat_id": TG_CHAT_ID, "text": f"Demo instance starting for {item['name']} (about 2 minutes)."})
    emailed = _notify_visitor(
        item,
        "Your Relay demo access is approved",
        f"Hi {_first(item['name'])},\n\nYour access to the Relay Compute live demo is approved.\n\n"
        f"Demo: {DEMO_URL}\n"
        + ("(It's starting up now. Give it about 2 minutes before opening.)\n" if started in ("started", "starting") else "")
        + (f"API key: {DEMO_API_KEY}\n(paste it into the X-API-Key box at the top of the demo)\n" if DEMO_API_KEY else "")
        + f"Open until: {_iso(until)}\n\n"
        f"New to it? Here's how to use the demo: {SITE_URL.rstrip('/')}/how-to-use.html\n\n"
        f"It works from the network you requested it from "
        f"({item['ip']}). If you've switched networks, send a new request from the site.\n\n"
        f"Reply to this email with any questions, or if you'd like a walkthrough.\n\nRelay Compute\n{SITE_URL}",
    )
    return until, emailed


def _reject(item):
    try:
        _ddb.update_item(
            Key={"id": item["id"]},
            UpdateExpression="SET #s = :r, token_hash = :x",
            ConditionExpression="#s = :p",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":r": "rejected", ":x": "", ":p": "pending"},
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise AlreadyHandled()
        raise
    _notify_visitor(
        item,
        "About your Relay demo request",
        f"Hi {_first(item['name'])},\n\nThanks for your interest in Relay Compute. We can't open the live demo for "
        f"this request right now. Reply to this email and we'll set up a walkthrough instead.\n\n"
        f"Relay Compute\n{SITE_URL}",
    )


def _email_note(emailed):
    return "They've been emailed the demo link and API key." if emailed else (
        "The email to them didn't send (SES sandbox?), so they don't have the API key yet. Email it to them yourself.")


def review_action(event):
    form = urllib.parse.parse_qs(_body(event))
    req_id, token, action = (form.get(k, [""])[0] for k in ("id", "t", "action"))
    item = _load_for_review(req_id, token)
    if not item:
        return _html(404, "<h1>Link not valid</h1>")
    try:
        if action == "approve":
            until, emailed = _approve(item)
            _tg_handled(item, f"Approved from email until {_iso(until)}")
            return _html(200, f"<h1>Approved</h1><p>{html.escape(item['ip'])} can reach the demo until {_iso(until)}. "
                              f"{html.escape(_email_note(emailed))}</p>")
        if action == "reject":
            _reject(item)
            _tg_handled(item, "Rejected from email")
            return _html(200, "<h1>Rejected</h1>")
    except AlreadyHandled:
        return _html(200, "<h1>Already handled</h1>")
    return _html(400, "<h1>Unknown action</h1>")


# ---------- Telegram ----------

def _tg(method, payload):
    """Call the Telegram Bot API. Returns the result, or None on failure (never raises)."""
    if not TG_TOKEN:
        return None
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{TG_TOKEN}/{method}",
        data=json.dumps(payload).encode(),
        headers={"content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read()).get("result")
    except Exception as e:  # network, HTTP or JSON errors must not break the request
        log.warning("telegram %s failed: %s", method, e)
        return None


def _tg_card(item):
    e = html.escape
    return (
        f"<b>Relay demo request</b>\n"
        f"<b>{e(item['name'])}</b>" + (f" · {e(item['company'])}" if item.get("company") else "") + "\n"
        f"{e(item['email'])}\nIP <code>{e(item['ip'])}</code>"
        + (f"\n\n<i>{e(item['reason'])}</i>" if item.get("reason") else "")
    )


def _tg_new_request(item):
    res = _tg("sendMessage", {
        "chat_id": TG_CHAT_ID,
        "text": _tg_card(item),
        "parse_mode": "HTML",
        "reply_markup": {"inline_keyboard": [[
            {"text": f"✅ Approve {ACCESS_HOURS}h", "callback_data": f"a:{item['id']}"},
            {"text": "❌ Reject", "callback_data": f"r:{item['id']}"},
        ]]},
    })
    if res and "message_id" in res:
        _ddb.update_item(Key={"id": item["id"]}, UpdateExpression="SET tg_msg = :m",
                         ExpressionAttributeValues={":m": res["message_id"]})


def _tg_handled(item, outcome):
    """Replace the buttons on the Telegram card with the outcome."""
    msg = item.get("tg_msg")
    if not msg:
        fresh = _ddb.get_item(Key={"id": item["id"]}).get("Item") or {}
        msg = fresh.get("tg_msg")
    if msg:
        _tg("editMessageText", {
            "chat_id": TG_CHAT_ID, "message_id": int(msg), "parse_mode": "HTML",
            "text": _tg_card(item) + f"\n\n<b>{html.escape(outcome)}</b>",
        })


def telegram_webhook(event):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    if not TG_TOKEN or not TG_SECRET or not hmac.compare_digest(headers.get("x-telegram-bot-api-secret-token", ""), TG_SECRET):
        return _json(403, {"error": "forbidden"})
    try:
        update = json.loads(_body(event) or "{}")
    except json.JSONDecodeError:
        return _json(200, {})
    msg = update.get("message")
    if msg and not update.get("callback_query"):
        return _tg_command(msg)
    cq = update.get("callback_query")
    if not cq:
        return _json(200, {})
    chat = str(((cq.get("message") or {}).get("chat") or {}).get("id", ""))
    if chat != str(TG_CHAT_ID) or str((cq.get("from") or {}).get("id", "")) != str(TG_CHAT_ID):
        _tg("answerCallbackQuery", {"callback_query_id": cq.get("id"), "text": "Not allowed"})
        return _json(200, {})
    action, _, req_id = (cq.get("data") or "").partition(":")
    item = _ddb.get_item(Key={"id": req_id}).get("Item") if ID_RE.match(req_id) else None
    if not item:
        _tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Request not found"})
        return _json(200, {})
    try:
        if action == "a":
            until, emailed = _approve(item)
            outcome = f"✅ Approved until {_iso(until)}" + ("" if emailed else " (email didn't send: send them the API key yourself)")
        elif action == "r":
            _reject(item)
            outcome = "❌ Rejected"
        else:
            return _json(200, {})
    except AlreadyHandled:
        outcome = "Already handled"
    except ClientError as e:
        outcome = "⚠️ Failed: " + e.response["Error"].get("Code", "error")
    _tg("answerCallbackQuery", {"callback_query_id": cq["id"], "text": outcome[:190]})
    _tg_handled(item, outcome)
    return _json(200, {})


def expire_access():
    now = _now()
    resp = _ddb.query(
        IndexName="by_status",
        KeyConditionExpression=Key("status").eq("approved"),
    )
    revoked = 0
    for item in resp.get("Items", []):
        if int(item.get("expires_at", 0)) <= now:
            _revoke(item["ip"], visitor_id=item["id"])
            _ddb.update_item(
                Key={"id": item["id"]},
                UpdateExpression="SET #s = :e",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":e": "expired"},
            )
            revoked += 1
    stopped = _stop_instance_if_ours()
    if stopped:
        _tg("sendMessage", {"chat_id": TG_CHAT_ID, "text": "No one has demo access now, so I stopped the demo instance."})
    return {"revoked": revoked, "stopped": stopped}


def _device_token(device, ver):
    return hmac.new(TG_SECRET.encode(), f"owner:{device}:{ver}".encode(), hashlib.sha256).hexdigest()[:32]


def _device_link(base, device, ver):
    return f"{base}/owner/allow?device={device}&t={_device_token(device, ver)}"


def _api_base():
    item = _ddb.get_item(Key={"id": "__api__"}).get("Item")
    return item["base"] if item else ""


def owner_allow(event):
    """A trusted machine opens its private link: its current IP replaces its previous one on the allowlist."""
    q = event.get("queryStringParameters") or {}
    device, token = (q.get("device") or "").lower(), q.get("t") or ""
    if not TG_SECRET or not DEVICE_RE.match(device):
        return _html(404, "<h1>Link not valid</h1>")
    rec = _ddb.get_item(Key={"id": OWNER_PREFIX + device}).get("Item")
    if not rec or rec.get("forgotten") or not hmac.compare_digest(token, _device_token(device, int(rec["ver"]))):
        return _html(404, "<h1>Link not valid</h1>")
    try:
        ip = _source_ip(event)
    except ValueError:
        return _html(400, "<h1>Couldn't read your IP</h1>")
    old = rec.get("owner_ip") or ""
    _grant_ports(ip, OWNER_PORTS, f"relay-owner {device}")
    if old and old != ip:
        keep = _ports_still_needed(old, skip_device=OWNER_PREFIX + device)
        _revoke_ports(old, [p for p in OWNER_PORTS if p not in keep])
    _ddb.update_item(Key={"id": rec["id"]}, UpdateExpression="SET owner_ip = :i, updated_at = :u",
                     ExpressionAttributeValues={":i": ip, ":u": _now()})
    if old != ip:
        _tg("sendMessage", {"chat_id": TG_CHAT_ID, "text": f"{device} is now allowed from {ip}" + (f" (was {old})" if old else "")
                            + ". If you didn't do this, send /demo forget " + device + "."})
    ports = ", ".join(map(str, OWNER_PORTS))
    if "text/html" not in (event.get("headers") or {}).get("accept", "text/html"):  # curl from a headless node
        return _json(200, {"device": device, "ip": ip, "ports": OWNER_PORTS, "changed": old != ip})
    return _html(200, f"<h1>{html.escape(device)} is allowed</h1><p>From <b>{html.escape(ip)}</b> on ports {ports}"
                      + (f", replacing {html.escape(old)}" if old and old != ip else "")
                      + ".</p><p>Bookmark this page. If the demo stops loading after your IP changes, open it again.</p>")


def _owner_command(parts, reply):
    """/demo link NAME | /demo machines | /demo forget NAME"""
    cmd = parts[1] if len(parts) > 1 else ""
    if cmd == "machines":
        devices = sorted((d for d in _owner_devices() if not d.get("forgotten")), key=lambda d: d["id"])
        if not devices:
            reply("No trusted machines yet. Add one with /demo link home-pc")
        else:
            reply("Trusted machines (ports " + ", ".join(map(str, OWNER_PORTS)) + "):\n" + "\n".join(
                f"• {d['id'][len(OWNER_PREFIX):]}: {d.get('owner_ip') or 'link not opened yet'}"
                + (f" (updated {_iso(int(d['updated_at']))})" if d.get("updated_at") else "") for d in devices))
        return
    name = parts[2] if len(parts) > 2 else ""
    if not DEVICE_RE.match(name):
        reply("Give the machine a short name: letters, digits and dashes, e.g. /demo " + cmd + " home-pc")
        return
    key = OWNER_PREFIX + name
    rec = _ddb.get_item(Key={"id": key}).get("Item")
    if cmd == "link":
        api_base = _api_base()
        if not api_base:
            reply("Open the /telegram/setup link once more first, so I know this API's address.")
            return
        if not rec or rec.get("forgotten"):
            ver = int(rec["ver"]) + 1 if rec else 1  # a forgotten machine's old link never works again
            rec = {"id": key, "ver": ver, "created_at": _now()}
            _ddb.put_item(Item=rec)
        reply(f"Private link for {name}. Open it on that machine and bookmark it; open it again whenever its IP "
              f"changes. Don't share it.\n\n{_device_link(api_base, name, int(rec['ver']))}\n\n"
              f"Headless node? Run this at boot and every 15 minutes:\ncurl -fsS -H 'Accept: application/json' '"
              f"{_device_link(api_base, name, int(rec['ver']))}'")
    elif cmd == "forget":
        if not rec or rec.get("forgotten"):
            reply(f"There's no trusted machine called {name}.")
            return
        if rec.get("owner_ip"):
            keep = _ports_still_needed(rec["owner_ip"], skip_device=key)
            _revoke_ports(rec["owner_ip"], [p for p in OWNER_PORTS if p not in keep])
        _ddb.put_item(Item={"id": key, "ver": int(rec["ver"]), "forgotten": True})
        reply(f"Removed {name}" + (f" ({rec['owner_ip']})" if rec.get("owner_ip") else "") + ". Its link no longer works.")


def _tg_command(msg):
    """/demo on | off | status, from the owner only."""
    if str((msg.get("from") or {}).get("id", "")) != str(TG_CHAT_ID) or str((msg.get("chat") or {}).get("id", "")) != str(TG_CHAT_ID):
        return _json(200, {})
    text = (msg.get("text") or "").strip().lower()
    if not text.startswith("/demo"):
        return _json(200, {})
    parts = text.split()
    arg = parts[1] if len(parts) > 1 else "status"

    def reply(t):
        _tg("sendMessage", {"chat_id": TG_CHAT_ID, "text": t})

    if arg in ("link", "machines", "forget"):
        _owner_command(parts, reply)
        return _json(200, {})

    if not INSTANCE_ID:
        reply("Instance control isn't set up (InstanceId is empty).")
        return _json(200, {})
    if arg == "on":
        r = _start_instance("telegram /demo on")
        # Started by hand from Telegram: don't auto-stop it.
        if r == "started":
            _ddb.put_item(Item={"id": INSTANCE_KEY, "started_by_api": False, "started_at": _now()})
        reply({"started": "Starting the demo instance (about 2 minutes).", "running": "It's already running.",
               "starting": "It's already starting."}.get(r, "Couldn't start it, check the logs."))
    elif arg == "off":
        try:
            _ec2.stop_instances(InstanceIds=[INSTANCE_ID])
            _ddb.delete_item(Key={"id": INSTANCE_KEY})
            reply("Stopping the demo instance. Approved visitors' pages will show 'starting' and bring it back on.")
        except ClientError as e:
            reply("Couldn't stop it: " + e.response["Error"].get("Code", "error"))
    else:
        state, launched = _instance()
        active = [i for i in _ddb.query(IndexName="by_status", KeyConditionExpression=Key("status").eq("approved")).get("Items", [])
                  if int(i.get("expires_at", 0)) > _now()]
        marker = _ddb.get_item(Key={"id": INSTANCE_KEY}).get("Item") or {}
        auto = "will auto-stop when access ends" if marker.get("started_by_api") else "won't auto-stop (started by hand)"
        names = ", ".join(i["name"] for i in active) or "nobody"
        reply(f"Demo instance: {state}" + (f", {auto}" if state == "running" else "") + f"\nActive access: {names}"
              "\n\nCommands: /demo on, /demo off, /demo link NAME, /demo machines, /demo forget NAME")
    return _json(200, {})


def telegram_setup(event):
    """One-time: point the bot's webhook at this API. Open <ApiUrl>/telegram/setup?key=<TelegramWebhookSecret>."""
    q = event.get("queryStringParameters") or {}
    if not TG_TOKEN or not TG_SECRET or not hmac.compare_digest(q.get("key", ""), TG_SECRET):
        return _json(403, {"error": "forbidden"})
    _ddb.put_item(Item={"id": "__api__", "base": _base_url(event)})
    ok = _tg("setWebhook", {"url": _base_url(event) + "/telegram", "secret_token": TG_SECRET,
                            "allowed_updates": ["callback_query", "message"]})
    _tg("sendMessage", {"chat_id": TG_CHAT_ID, "text": "Relay demo alerts are connected. New requests will show up here."})
    return _json(200, {"webhook_set": bool(ok)})


def handler(event, context):
    if event.get("source") == "aws.events" or event.get("cleanup"):
        return expire_access()
    route = event.get("routeKey", "")
    if route == "POST /requests":
        return create_request(event)
    if route == "GET /requests/{id}":
        return get_status(event, (event.get("pathParameters") or {}).get("id"))
    if route == "GET /review":
        return review_page(event)
    if route == "POST /review":
        return review_action(event)
    if route == "POST /telegram":
        return telegram_webhook(event)
    if route == "GET /telegram/setup":
        return telegram_setup(event)
    if route == "GET /owner/allow":
        return owner_allow(event)
    return _json(404, {"error": "not_found"})
