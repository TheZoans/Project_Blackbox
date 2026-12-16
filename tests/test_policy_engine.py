import importlib
import json
from pathlib import Path

import pytest

policy = importlib.import_module("lambda.responder.policy_engine")
FILE = Path(__file__).resolve().parents[1] / "policies" / "containment_rules.json"
ARN = "arn:aws:iam::000000000000:user/blackbox-target-sample"


@pytest.fixture
def rules():
    value = json.loads(FILE.read_text())
    value["exceptions"][0]["expires_at"] = "2026-06-01T00:00:00Z"
    value["exceptions"][0]["allowed_events"].append("ConsoleLogin")
    return value


def test_exception_expiry_boundary_and_precedence(rules):
    before = {"principal_arn": ARN, "detected_at": "2026-05-31T23:59:59Z"}
    result = policy.evaluate(rules, event="CreateAccessKey", **before)
    assert result == {"violation": False, "summary": "Active exception: SAMPLE-TEST-ONLY"}
    result = policy.evaluate(rules, event="ConsoleLogin", no_mfa=True, **before)
    assert result["violation"] and "overridden exception: SAMPLE-TEST-ONLY" in result["summary"]
    result = policy.evaluate(rules, event="CreateAccessKey", principal_arn=ARN,
                             detected_at="2026-06-01T00:00:00Z")
    assert result["violation"] and "SAMPLE-TEST-ONLY" not in result["summary"]


@pytest.mark.parametrize("field,value", [
    ("policy_version", "2.0.0"), ("policy_version", "1.00.0"), ("precedence", "allow"),
    ("deny_rules", []), ("exceptions", {}), ("unknown", 1),
])
def test_bad_policy(rules, field, value):
    rules[field] = value
    with pytest.raises(policy.PolicyError):
        policy.validate(rules)


@pytest.mark.parametrize("field,value", [
    ("id", "DENY-NO-MFA-CONSOLE-LOGIN"), ("principal_arn", "arn:aws:iam::000000000000:user/*"),
    ("allowed_events", ["madeUp"]), ("expires_at", "2030-01-01"), ("approved_by", " "), ("ticket", []),
])
def test_bad_exception(rules, field, value):
    rules["exceptions"][0][field] = value
    with pytest.raises((policy.PolicyError, ValueError)):
        policy.validate(rules)


@pytest.mark.parametrize("actions,resources,expected", [
    ("s3:GetObject", "*", False),
    ("iam:PassRole", "arn:aws:iam::000000000000:role/blackbox-target-sample", False),
    ("iam:PassRole", "*", True),
    (["sts:AssumeRole", "s3:GetObject"], ["*", "arn:aws:s3:::test/key"], True),
])
def test_live_policy_inspection(actions, resources, expected):
    assert policy.grants_privilege({"Statement": {"Effect": "Allow", "Action": actions, "Resource": resources}}) is expected


def test_not_action_under_an_unrelated_resource_is_not_a_privileged_grant():
    assert not policy.grants_privilege({
        "Statement": {"Effect": "Allow", "NotAction": "s3:GetObject", "Resource": "arn:aws:s3:::example/*"}
    })
