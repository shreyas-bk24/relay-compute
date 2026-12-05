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
                          OWNER_EMAIL="owner@example.com", DEMO_URL="http://198.51.100.1/", ACCESS_HOURS="48")
        import app
        importlib.reload(app)
        yield app, ec2, sg


def _cidrs(ec2, sg):
    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    return sorted((p["FromPort"], r["CidrIp"]) for p in perms for r in p.get("IpRanges", []))


def _token_from_email(app, monkeypatch):
    sent = {}
    monkeypatch.setattr(app._ses, "send_email", lambda **kw: sent.update(kw))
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
    hp = app.handler(_evt("POST /requests", body=json.dumps({"name": "b", "email": "b@b.co", "website": "spam"})), None)
    assert hp["statusCode"] == 202 and not sent
    a = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])
    sent.clear()
    b = json.loads(app.handler(_evt("POST /requests", body=json.dumps({"name": "a", "email": "a@a.co"})), None)["body"])
    assert a["id"] == b["id"] and not sent  # second request from the same IP: no second email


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
