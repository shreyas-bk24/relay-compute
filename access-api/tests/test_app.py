import importlib
import json
import os
import re
import sys
import urllib.parse

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _evt(route, ip="203.0.113.7", body=None, qs=None, path=None):
    return {
        "routeKey": route,
        "requestContext": {"http": {"sourceIp": ip}, "domainName": "api.example.com", "stage": "$default"},
        "body": body, "queryStringParameters": qs, "pathParameters": path,
    }


@pytest.fixture
def env():
    with mock_aws():
        os.environ.update(AWS_DEFAULT_REGION="ap-south-1", AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x")
        ddb = boto3.client("dynamodb")
        ddb.create_table(
            TableName="req", BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("id", "ip", "status")],
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            GlobalSecondaryIndexes=[
                {"IndexName": "by_ip", "KeySchema": [{"AttributeName": "ip", "KeyType": "HASH"}], "Projection": {"ProjectionType": "ALL"}},
                {"IndexName": "by_status", "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}], "Projection": {"ProjectionType": "ALL"}},
            ],
        )
        ec2 = boto3.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        sg = ec2.create_security_group(GroupName="demo", Description="d", VpcId=vpc)["GroupId"]
        boto3.client("ses").verify_email_identity(EmailAddress="owner@example.com")
        os.environ.update(TABLE_NAME="req", SECURITY_GROUP_ID=sg, DEMO_PORTS="80,8000",
                          OWNER_EMAIL="owner@example.com", DEMO_URL="http://198.51.100.1/", ACCESS_HOURS="48",
                          DEMO_API_KEY="demo-key-123")
        import app
        importlib.reload(app)
        yield app, ec2, sg


def _cidrs(ec2, sg):
    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    return sorted((p["FromPort"], r["CidrIp"]) for p in perms for r in p.get("IpRanges", []))


def _token_from_email(app, monkeypatch):
    """Captures the owner's email in `sent`; visitor emails go to sent["visitor"]."""
    sent = {"visitor": []}
    def fake(**kw):
        if kw["Destination"]["ToAddresses"] == ["owner@example.com"]:
            sent.update(kw)
        else:
            sent["visitor"].append(kw)
    monkeypatch.setattr(app._ses, "send_email", fake)
    return sent


def test_full_flow(env, monkeypatch):
    app, ec2, sg = env
    sent = _token_from_email(app, monkeypatch)
    r = app.handler(_evt("POST /requests", body=json.dumps({"name": "Ravi", "email": "r@bytebeam.io", "company": "Bytebeam"})), None)
    assert r["statusCode"] == 201
    rid = json.loads(r["body"])["id"]
    link = re.search(r"https://\S+", sent["Message"]["Body"]["Text"]["Data"]).group(0)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(link).query))

    # pending, no demo link yet; other IPs see nothing
    st = json.loads(app.handler(_evt("GET /requests/{id}", path={"id": rid}), None)["body"])
    assert st == {"id": rid, "status": "pending"}
    assert app.handler(_evt("GET /requests/{id}", ip="198.51.100.9", path={"id": rid}), None)["statusCode"] == 404

    # review page needs the right token; GET never changes anything
    assert app.handler(_evt("GET /review", qs={"id": rid, "t": "wrong"}), None)["statusCode"] == 404
    page = app.handler(_evt("GET /review", qs=q), None)
    assert "Approve for 48 hours" in page["body"] and "Ravi" in page["body"]
    assert _cidrs(ec2, sg) == []

    # approve opens both ports for that IP only
    body = urllib.parse.urlencode({"id": rid, "t": q["t"], "action": "approve"})
    assert "Approved" in app.handler(_evt("POST /review", body=body), None)["body"]
    assert _cidrs(ec2, sg) == [(80, "203.0.113.7/32"), (8000, "203.0.113.7/32")]
    st = json.loads(app.handler(_evt("GET /requests/{id}", path={"id": rid}), None)["body"])
    assert st["status"] == "approved" and st["demo_url"] == "http://198.51.100.1/"

    # token is single-use
    assert app.handler(_evt("POST /review", body=body), None)["statusCode"] == 404

    # cleanup only removes expired access
    assert app.handler({"source": "aws.events"}, None) == {"revoked": 0}
    monkeypatch.setattr(app, "_now", lambda: 10**12)
    assert app.handler({"source": "aws.events"}, None) == {"revoked": 1}
    assert _cidrs(ec2, sg) == []


def test_validation_dedupe_and_honeypot(env, monkeypatch):
    app, ec2, sg = env
    sent = _token_from_email(app, monkeypatch)
    assert app.handler(_evt("POST /requests", body=json.dumps({"name": "x", "email": "bad"})), None)["statusCode"] == 400
    assert app.handler(_evt("POST /requests", body="not json"), None)["statusCode"] == 400
    hp = app.handler(_evt("POST /requests", body=json.dumps({"name": "b", "email": "b@b.co", "hp": "spam"})), None)
    assert hp["statusCode"] == 202 and "Message" not in sent and not sent["visitor"]
    a = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])
    sent.clear(); sent["visitor"] = []
    b = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])
    assert a["id"] == b["id"] and "Message" not in sent and not sent["visitor"]  # same IP again: no new emails


def test_reject(env, monkeypatch):
    app, ec2, sg = env
    sent = _token_from_email(app, monkeypatch)
    rid = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])["id"]
    t = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(re.search(r"https://\S+", sent["Message"]["Body"]["Text"]["Data"]).group(0)).query))["t"]
    app.handler(_evt("POST /review", body=urllib.parse.urlencode({"id": rid, "t": t, "action": "reject"})), None)
    assert json.loads(app.handler(_evt("GET /requests/{id}", path={"id": rid}), None)["body"])["status"] == "rejected"
    assert _cidrs(ec2, sg) == []


def test_html_is_escaped(env, monkeypatch):
    app, ec2, sg = env
    sent = _token_from_email(app, monkeypatch)
    app.handler(_evt("POST /requests", body=json.dumps({"name": "<script>x</script>", "email": "a@a.co"})), None)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(re.search(r"https://\S+", sent["Message"]["Body"]["Text"]["Data"]).group(0)).query))
    assert "<script>x" not in app.handler(_evt("GET /review", qs=q), None)["body"]


def test_visitor_emails(env, monkeypatch):
    app, ec2, sg = env
    sent = _token_from_email(app, monkeypatch)
    rid = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "Ravi Teja", "email": "r@bytebeam.io"})), None)["body"])["id"]
    got = sent["visitor"][0]
    assert got["Destination"]["ToAddresses"] == ["r@bytebeam.io"]
    assert got["Source"] == '"Relay Compute" <owner@example.com>'
    assert "Hi Ravi," in got["Message"]["Body"]["Text"]["Data"]
    t = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(re.search(r"https://\S+", sent["Message"]["Body"]["Text"]["Data"]).group(0)).query))["t"]
    page = app.handler(_evt("POST /review", body=urllib.parse.urlencode({"id": rid, "t": t, "action": "approve"})), None)["body"]
    approved = sent["visitor"][1]["Message"]["Body"]["Text"]["Data"]
    assert "http://198.51.100.1/" in approved and "API key: demo-key-123" in approved and "how-to-use.html" in approved
    assert "emailed the demo link" in page
    # the key is only in the visitor's email, never in the public status response
    st = app.handler(_evt("GET /requests/{id}", path={"id": rid}), None)["body"]
    assert "demo-key-123" not in st


def test_visitor_email_failure_does_not_block_approval(env, monkeypatch):
    app, ec2, sg = env
    from botocore.exceptions import ClientError
    owner = {}
    def fake(**kw):
        if kw["Destination"]["ToAddresses"] == ["owner@example.com"]:
            owner.update(kw); return
        raise ClientError({"Error": {"Code": "MessageRejected", "Message": "Email address is not verified."}}, "SendEmail")
    monkeypatch.setattr(app._ses, "send_email", fake)
    r = app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)
    assert r["statusCode"] == 201
    rid = json.loads(r["body"])["id"]
    t = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(re.search(r"https://\S+", owner["Message"]["Body"]["Text"]["Data"]).group(0)).query))["t"]
    page = app.handler(_evt("POST /review", body=urllib.parse.urlencode({"id": rid, "t": t, "action": "approve"})), None)["body"]
    assert "Approved" in page and "didn&#x27;t send" in page
    assert _cidrs(ec2, sg) == [(80, "203.0.113.7/32"), (8000, "203.0.113.7/32")]


@pytest.fixture
def tg(env, monkeypatch):
    app, ec2, sg = env
    monkeypatch.setattr(app, "TG_TOKEN", "123:abc")
    monkeypatch.setattr(app, "TG_CHAT_ID", "555")
    monkeypatch.setattr(app, "TG_SECRET", "s3cret")
    calls = []
    def fake_tg(method, payload):
        calls.append((method, payload))
        return {"message_id": 42} if method == "sendMessage" else True
    monkeypatch.setattr(app, "_tg", fake_tg)
    sent = _token_from_email(app, monkeypatch)
    return app, ec2, sg, calls, sent


def _tap(app, data, user="555", secret="s3cret"):
    upd = {"callback_query": {"id": "cb1", "data": data, "from": {"id": int(user)}, "message": {"chat": {"id": int(user)}, "message_id": 42}}}
    return app.handler({"routeKey": "POST /telegram", "headers": {"X-Telegram-Bot-Api-Secret-Token": secret},
                        "body": json.dumps(upd), "requestContext": {"http": {"sourceIp": "149.154.167.1"}}}, None)


def test_telegram_approve(tg):
    app, ec2, sg, calls, sent = tg
    rid = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "Ravi", "email": "r@b.io", "company": "Bytebeam"})), None)["body"])["id"]
    method, card = calls[0]
    assert method == "sendMessage" and "Bytebeam" in card["text"]
    assert card["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == f"a:{rid}"
    calls.clear()
    assert _tap(app, f"a:{rid}")["statusCode"] == 200
    assert _cidrs(ec2, sg) == [(80, "203.0.113.7/32"), (8000, "203.0.113.7/32")]
    methods = [m for m, _ in calls]
    assert "answerCallbackQuery" in methods and "editMessageText" in methods
    edit = [p for m, p in calls if m == "editMessageText"][0]
    assert edit["message_id"] == 42 and "Approved" in edit["text"]
    # second tap: no double grant
    calls.clear(); _tap(app, f"a:{rid}")
    assert [p for m, p in calls if m == "answerCallbackQuery"][0]["text"] == "Already handled"


def test_telegram_rejects_strangers_and_bad_secret(tg):
    app, ec2, sg, calls, sent = tg
    rid = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])["id"]
    assert _tap(app, f"a:{rid}", secret="wrong")["statusCode"] == 403
    _tap(app, f"a:{rid}", user="999")
    assert _cidrs(ec2, sg) == []
    assert json.loads(app.handler(_evt("GET /requests/{id}", path={"id": rid}), None)["body"])["status"] == "pending"


def test_email_approval_updates_telegram_card(tg):
    app, ec2, sg, calls, sent = tg
    rid = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])["id"]
    t = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(re.search(r"https://\S+", sent["Message"]["Body"]["Text"]["Data"]).group(0)).query))["t"]
    calls.clear()
    app.handler(_evt("POST /review", body=urllib.parse.urlencode({"id": rid, "t": t, "action": "reject"})), None)
    assert any(m == "editMessageText" and "Rejected" in p["text"] for m, p in calls)


def test_telegram_setup_needs_key(tg):
    app, ec2, sg, calls, sent = tg
    r = app.handler(_evt("GET /telegram/setup", qs={"key": "nope"}), None)
    assert r["statusCode"] == 403
    r = app.handler(_evt("GET /telegram/setup", qs={"key": "s3cret"}), None)
    assert r["statusCode"] == 200
    hook = [p for m, p in calls if m == "setWebhook"][0]
    assert hook["url"] == "https://api.example.com/telegram" and hook["secret_token"] == "s3cret"


def test_no_telegram_configured_is_fine(env, monkeypatch):
    app, ec2, sg = env
    _token_from_email(app, monkeypatch)
    assert app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["statusCode"] == 201


def test_status_key_works_when_ip_changes(env, monkeypatch):
    app, ec2, sg = env
    _token_from_email(app, monkeypatch)
    r = json.loads(app.handler(_evt("POST /requests", ip="203.0.113.7", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])
    assert r["key"]
    # mobile network: next call comes from another IP
    other = _evt("GET /requests/{id}", ip="198.51.100.50", path={"id": r["id"]}, qs={"k": r["key"]})
    assert json.loads(app.handler(other, None)["body"])["status"] == "pending"
    # wrong key from another IP: nothing
    bad = _evt("GET /requests/{id}", ip="198.51.100.50", path={"id": r["id"]}, qs={"k": "nope"})
    assert app.handler(bad, None)["statusCode"] == 404
    # resubmitting from the same IP returns the same request with a fresh working key, and no new email
    r2 = json.loads(app.handler(_evt("POST /requests", ip="203.0.113.7", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])
    assert r2["id"] == r["id"] and r2["key"] != r["key"]
    ok = _evt("GET /requests/{id}", ip="198.51.100.51", path={"id": r["id"]}, qs={"k": r2["key"]})
    assert app.handler(ok, None)["statusCode"] == 200


def test_autofilled_website_field_is_ignored(env, monkeypatch):
    app, ec2, sg = env
    sent = _token_from_email(app, monkeypatch)
    r = app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co", "website": "https://me.dev"})), None)
    assert r["statusCode"] == 201 and "Message" in sent
