import hashlib
import importlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from moto import mock_aws

r = importlib.import_module("lambda.responder.responder")
NOW = datetime(2026, 5, 20, 12, tzinfo=timezone.utc)
RULES = Path(__file__).resolve().parents[1] / "policies" / "containment_rules.json"


@pytest.fixture
def world():
    with mock_aws():
        region = "eu-north-1"
        table = boto3.resource("dynamodb", region_name=region).create_table(
            TableName="blackbox-incidents", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "incident_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "incident_id", "AttributeType": "S"}],
        )
        iam = boto3.client("iam", region_name=region)
        user = iam.create_user(UserName="blackbox-target-user")["User"]["Arn"]
        s3 = boto3.client("s3", region_name=region)
        s3.create_bucket(Bucket="blackbox-test", CreateBucketConfiguration={"LocationConstraint": region})
        excluded = {"arn:aws:iam::123456789012:role/responder"}
        config = {"targets": {user}, "excluded": excluded, "bucket": "blackbox-test", "region": region}
        yield table, iam, s3, config


def event(event_id="event-1", actor="arn:aws:iam::123456789012:user/operator"):
    return {"detail": {
        "eventID": event_id, "eventTime": "2026-05-20T11:59:58Z", "eventName": "CreateAccessKey",
        "eventSource": "iam.amazonaws.com", "requestID": "request-1", "userIdentity": {"arn": actor},
        "requestParameters": {"userName": "blackbox-target-user"},
    }}


def run(world, payload=None, loader=lambda: json.loads(RULES.read_text()), now=lambda: NOW):
    table, iam, s3, config = world
    return r.respond(payload or event(), table=table, iam=iam, s3=s3, config=config,
                     policy_loader=loader, clock=now, pause=lambda seconds: None)


def deny(**args):
    return {"EvaluationResults": [{"EvalActionName": args["ActionNames"][0],
                                  "EvalResourceName": args["ResourceArns"][0], "EvalDecision": "explicitDeny"}]}


def test_boundary_deny_cannot_replace_missing_quarantine(world, monkeypatch):
    table, iam, *_ = world
    monkeypatch.setattr(iam, "put_user_policy", Mock())
    simulator = Mock(side_effect=deny)
    monkeypatch.setattr(iam, "simulate_principal_policy", simulator)
    with pytest.raises(r.ContainmentVerificationError):
        run(world)
    simulator.assert_not_called()
    assert table.get_item(Key={"incident_id": "event-1"})["Item"]["status"] == "CONTAINMENT_FAILED"


def test_evidence_then_quarantine_and_duplicate(world, monkeypatch):
    table, iam, s3, config = world
    payload = event()
    key = iam.create_access_key(UserName="blackbox-target-user")["AccessKey"]["AccessKeyId"]
    payload["detail"]["responseElements"] = {"accessKey": {"accessKeyId": key}}
    put_policy = iam.put_user_policy
    simulator = Mock(side_effect=deny)
    monkeypatch.setattr(iam, "simulate_principal_policy", simulator)

    def assert_evidence(**args):
        assert s3.head_object(Bucket=config["bucket"], Key="forensics/event-1.json")["ContentLength"] > 0
        return put_policy(**args)

    monkeypatch.setattr(iam, "put_user_policy", assert_evidence)
    assert run(world, payload)["status"] == "VERIFIED_CONTAINED"
    item = table.get_item(Key={"incident_id": "event-1"})["Item"]
    body = s3.get_object(Bucket=config["bucket"], Key=item["evidence_s3_key"])["Body"].read()
    assert json.loads(body)["posture"]["access_keys"][0]["Status"] == "Active"
    assert item["evidence_sha256"] == hashlib.sha256(body).hexdigest()
    assert item["actor_arn"] != item["target_principal"]
    assert iam.list_access_keys(UserName="blackbox-target-user")["AccessKeyMetadata"][0]["Status"] == "Inactive"
    assert simulator.call_count == 4
    assert run(world, payload)["status"] == "SKIPPED_DUPLICATE"
    assert table.get_item(Key={"incident_id": "event-1"})["Item"]["attempt_count"] == 1


def test_scope_self_and_missing_id(world):
    table, _, _, config = world
    payload = event(actor="arn:aws:sts::123456789012:assumed-role/responder/session")
    assert r.actor_arn(payload["detail"]) in config["excluded"]
    assert run(world, payload)["status"] == "SKIPPED_SELF"
    payload = event(actor=next(iter(config["targets"])))
    payload["detail"]["requestParameters"]["userName"] = "other-user"
    assert run(world, payload)["status"] == "SKIPPED_SCOPE"
    del payload["detail"]["requestParameters"]["userName"]
    payload["detail"]["resources"] = [{"ARN": "arn:aws:iam::123456789012:user/other-user"}]
    assert run(world, payload)["status"] == "SKIPPED_SCOPE"
    with pytest.raises(ValueError, match="eventID"):
        run(world, event(event_id=None))
    assert table.scan()["Count"] == 0


def test_no_violation_is_terminal_without_mutation(world):
    table, iam, s3, config = world
    payload = event(actor=next(iter(config["targets"])))
    payload["detail"].update(eventName="ConsoleLogin", eventSource="signin.amazonaws.com",
                             additionalEventData={"MFAUsed": "Yes"})
    assert run(world, payload)["status"] == "NO_VIOLATION"
    assert run(world, payload)["status"] == "SKIPPED_DUPLICATE"
    row = table.get_item(Key={"incident_id": "event-1"})["Item"]
    assert row["attempt_count"] == 1 and row["status"] == "NO_VIOLATION"
    assert s3.list_objects_v2(Bucket=config["bucket"])["KeyCount"] == 0
    assert iam.list_user_policies(UserName="blackbox-target-user")["PolicyNames"] == []


def test_invalid_policy_and_verification_failure(world, monkeypatch):
    table, iam, s3, config = world
    with pytest.raises(r.policy_engine.PolicyError):
        run(world, loader=lambda: {})
    assert iam.list_user_policies(UserName="blackbox-target-user")["PolicyNames"] == []
    assert s3.list_objects_v2(Bucket=config["bucket"])["KeyCount"] == 0
    monkeypatch.setattr(iam, "simulate_principal_policy", Mock(return_value={"EvaluationResults": []}))
    with pytest.raises(r.ContainmentVerificationError):
        run(world)
    item = table.get_item(Key={"incident_id": "event-1"})["Item"]
    assert item["status"] == "CONTAINMENT_FAILED" and item["attempt_count"] == 2
    assert item["error_details"] == "ContainmentVerificationError"


def test_lease_expiry_and_fencing(world):
    table, *_ = world
    table.put_item(Item={"incident_id": "inc", "status": "RECEIVED"})
    clock = Mock(return_value=NOW)
    first = r.Lease(table, "inc", clock)
    second = r.Lease(table, "inc", clock)
    assert first.acquire() and not second.acquire()
    clock.return_value = NOW + timedelta(seconds=60)
    first.heartbeat()
    clock.return_value = NOW + timedelta(seconds=91)
    assert not second.acquire()
    clock.return_value = NOW + timedelta(seconds=150)
    assert second.acquire()
    with pytest.raises(r.LeaseLostError):
        first.heartbeat()
    second.update(status="NO_VIOLATION")
    assert not first.acquire()


def test_lost_fence_prevents_mutation(world, monkeypatch):
    table, iam, s3, _ = world
    original = s3.put_object

    def steal(**kwargs):
        response = original(**kwargs)
        table.update_item(Key={"incident_id": "event-1"}, UpdateExpression="SET lease_owner = :new",
                          ExpressionAttributeValues={":new": "another-owner"})
        return response

    monkeypatch.setattr(s3, "put_object", steal)
    with pytest.raises(r.LeaseLostError):
        run(world)
    assert iam.list_user_policies(UserName="blackbox-target-user")["PolicyNames"] == []
