#!/usr/bin/env python3
import argparse
import importlib
import json
import math
import re
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

import boto3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
read_api = importlib.import_module("lambda.read_api.read_api")
STOCKHOLM = "eu-north-1"
TABLE = "blackbox-incidents"
STAGES = ("event_delivery_ms", "containment_exec_ms", "total_latency_ms")
OUTCOMES = ("VERIFIED_CONTAINED", "CONTAINMENT_FAILED", "MISSED")


class PreflightError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise PreflightError(message)


def preflight(session, expected_account):
    _require(session.region_name == STOCKHOLM, "Preflight requires region eu-north-1.")
    caller = session.client("sts").get_caller_identity()
    _require(caller.get("Account") == expected_account and caller.get("Arn", "").startswith("arn:aws:"),
             "Caller does not match the expected AWS account and partition.")

    account_arn = f"arn:aws:iam::{expected_account}"
    user_arn = account_arn + ":user/blackbox-target-user"
    role_arn = account_arn + ":role/blackbox-target-role"
    iam = session.client("iam")
    _require(iam.get_user(UserName="blackbox-target-user")["User"].get("Arn") == user_arn,
             "Canary user ARN does not match.")
    _require(iam.get_role(RoleName="blackbox-target-role")["Role"].get("Arn") == role_arn,
             "Canary role ARN does not match.")

    functions = session.client("lambda")
    config = functions.get_function_configuration(FunctionName="blackbox-responder")
    prefix = f"arn:aws:lambda:{STOCKHOLM}:{expected_account}:function:"
    _require(config.get("FunctionArn") == prefix + "blackbox-responder", "Responder function ARN does not match.")
    env = config.get("Environment", {}).get("Variables", {})
    _require(all(env.get(key) == value for key, value in {
        "TARGET_USER_ARN": user_arn, "TARGET_ROLE_ARN": role_arn, "INCIDENTS_TABLE": TABLE,
    }.items()), "Responder is not configured for the expected canaries and incident table.")
    for name in ("blackbox-responder", "blackbox-read-api"):
        concurrency = functions.get_function_concurrency(FunctionName=name)
        _require(concurrency.get("ReservedConcurrentExecutions", -1) == -1,
                 f"{name} is not using the default unreserved concurrency.")

    sqs = session.client("sqs")
    failure_queue = f"arn:aws:sqs:{STOCKHOLM}:{expected_account}:blackbox-lambda-failure-dlq"
    for name in ("blackbox-eventbridge-dlq", "blackbox-lambda-failure-dlq"):
        queue = sqs.get_queue_url(QueueName=name, QueueOwnerAWSAccountId=expected_account)["QueueUrl"]
        attrs = sqs.get_queue_attributes(
            QueueUrl=queue, AttributeNames=["QueueArn", "MessageRetentionPeriod", "SqsManagedSseEnabled"]
        )["Attributes"]
        _require(attrs.get("QueueArn") == f"arn:aws:sqs:{STOCKHOLM}:{expected_account}:{name}"
                 and attrs.get("MessageRetentionPeriod") == "1209600" and attrs.get("SqsManagedSseEnabled") == "true",
                 f"{name} ARN, retention, or encryption does not match.")

    delivery = functions.get_function_event_invoke_config(FunctionName="blackbox-responder")
    destination = delivery.get("DestinationConfig", {}).get("OnFailure", {}).get("Destination")
    _require(delivery.get("MaximumRetryAttempts") == 2 and delivery.get("MaximumEventAgeInSeconds") == 900
             and destination == failure_queue, "Responder asynchronous delivery configuration does not match.")
    return user_arn, role_arn


def export_snapshot(table, output, clock=lambda: datetime.now(timezone.utc)):
    snapshot = {
        "source": "AWS SNAPSHOT",
        "captured_at": clock().isoformat(timespec="seconds").replace("+00:00", "Z"),
        "incidents": read_api.newest_incidents(table, limit=20),
    }
    output.write_text(json.dumps(snapshot, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return len(snapshot["incidents"])


def export_metrics(samples, output, clock=lambda: datetime.now(timezone.utc), source="OPERATOR TIMINGS"):
    if not isinstance(samples, list):
        raise ValueError("Metrics input must be an array of timing samples.")
    outcomes = Counter()
    timings = {stage: [] for stage in STAGES}
    for sample in samples:
        if (not isinstance(sample, dict) or sample.get("status") not in OUTCOMES
                or sample.keys() - {"status", *STAGES}):
            raise ValueError("Samples must contain only a supported status and timing fields.")
        outcomes[sample["status"]] += 1
        for stage in STAGES:
            value = sample.get(stage)
            if value is None:
                continue
            if (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
                raise ValueError("Timing values must be finite, nonnegative milliseconds.")
            timings[stage].append(value)
    stages = {}
    for stage, values in timings.items():
        if values:
            values.sort()
            stages[stage] = {"n": len(values), "p50": values[math.ceil(len(values) * .5) - 1],
                             "p95": values[math.ceil(len(values) * .95) - 1]}
    report = {
        "source": source,
        "captured_at": clock().isoformat(timespec="seconds").replace("+00:00", "Z"),
        "n": len(samples),
        "outcomes": {outcome: outcomes[outcome] for outcome in OUTCOMES},
        "stages": stages,
    }
    text = json.dumps(report, indent=2, allow_nan=False) + "\n"
    temp = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as handle:
            temp = Path(handle.name)
            handle.write(text)
        temp.replace(output)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return report["n"]


USER_NAME = "blackbox-target-user"
ROLE_NAME = "blackbox-target-role"
RESPONDER = "blackbox-responder"
RULE = "blackbox-identity-writes"
EVENTS_STATEMENT = "AllowBlackboxEventBridge"
QUARANTINE = "BlackboxQuarantineDeny"
TEST_POLICY = "BlackboxBenchmarkTest"
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
TERMINAL = ("VERIFIED_CONTAINED", "NO_VIOLATION", "CONTAINMENT_FAILED")
BENIGN_DOCUMENT = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::blackbox-benchmark-nonexistent/*"}]})
PRIVILEGED_DOCUMENT = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "*", "Resource": "*"}]})


def _utc(value=None):
    return (value or datetime.now(timezone.utc)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ms(start, end):
    return None if start is None or end is None else max(0, int((end - start).total_seconds() * 1000))


def _int(value):
    return int(value) if value is not None else None


class CleanupError(RuntimeError):
    pass


class Live:
    """Live AWS clients bound to the verified account, region and canary identities."""

    def __init__(self, session, account, user_arn, role_arn):
        self.account, self.user_arn, self.role_arn = account, user_arn, role_arn
        self.region = session.region_name
        self.iam = session.client("iam")
        self.sqs = session.client("sqs")
        self.lam = session.client("lambda")
        self.events = session.client("events")
        self.table = session.resource("dynamodb").Table(TABLE)
        self.eventbridge_dlq = self.sqs.get_queue_url(
            QueueName="blackbox-eventbridge-dlq", QueueOwnerAWSAccountId=account)["QueueUrl"]
        self.failure_dlq = self.sqs.get_queue_url(
            QueueName="blackbox-lambda-failure-dlq", QueueOwnerAWSAccountId=account)["QueueUrl"]


class EventGenerator:
    """Performs controlled IAM writes against the two canary identities only."""

    def __init__(self, live, settle=time.sleep):
        self.live = live
        self.settle = settle
        self.failures = []

    def create_access_key(self):
        response = self.live.iam.create_access_key(UserName=USER_NAME)
        key_id = response["AccessKey"]["AccessKeyId"]
        response["AccessKey"].pop("SecretAccessKey", None)
        return response["ResponseMetadata"]["RequestId"], key_id

    def put_user_policy(self, document):
        response = self.live.iam.put_user_policy(UserName=USER_NAME, PolicyName=TEST_POLICY, PolicyDocument=document)
        return response["ResponseMetadata"]["RequestId"]

    def put_role_policy(self, document):
        response = self.live.iam.put_role_policy(RoleName=ROLE_NAME, PolicyName=TEST_POLICY, PolicyDocument=document)
        return response["ResponseMetadata"]["RequestId"]

    def attach_user_admin(self):
        response = self.live.iam.attach_user_policy(UserName=USER_NAME, PolicyArn=ADMIN_POLICY)
        return response["ResponseMetadata"]["RequestId"]

    def _attempt(self, label, operation, **kwargs):
        try:
            operation(**kwargs)
        except Exception as exc:  # recorded and reported; cleanup continues
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code not in ("NoSuchEntity", "NoSuchEntityException"):
                self.failures.append(f"{label}: {code or type(exc).__name__}")

    def reset(self):
        """Return both canaries to their baseline: no keys, test policies, admin attachment or quarantine."""
        iam = self.live.iam
        before = len(self.failures)
        try:
            keys = iam.list_access_keys(UserName=USER_NAME)["AccessKeyMetadata"]
        except Exception as exc:
            keys = []
            self.failures.append(f"list access keys: {type(exc).__name__}")
        for key in keys:
            self._attempt("delete access key", iam.delete_access_key, UserName=USER_NAME, AccessKeyId=key["AccessKeyId"])
        self._attempt("detach admin", iam.detach_user_policy, UserName=USER_NAME, PolicyArn=ADMIN_POLICY)
        for name in (TEST_POLICY, QUARANTINE):
            self._attempt(f"delete user policy {name}", iam.delete_user_policy, UserName=USER_NAME, PolicyName=name)
            self._attempt(f"delete role policy {name}", iam.delete_role_policy, RoleName=ROLE_NAME, PolicyName=name)
        self.settle(5)
        return len(self.failures) == before


class Measurer:
    """Observes DynamoDB incidents, the IAM simulator and both DLQs; never mutates IAM."""

    def __init__(self, live, timeout_s, sleep=time.sleep, monotonic=time.monotonic):
        self.live = live
        self.timeout_s = timeout_s
        self.sleep = sleep
        self.monotonic = monotonic

    def wait_incident(self, request_id=None, event_id=None):
        from boto3.dynamodb.conditions import Attr
        deadline = self.monotonic() + self.timeout_s
        last = None
        while self.monotonic() < deadline:
            if event_id:
                items = [self.live.table.get_item(Key={"incident_id": event_id}, ConsistentRead=True).get("Item")]
            else:
                items, kwargs = [], {"FilterExpression": Attr("request_id").eq(request_id), "ConsistentRead": True}
                while True:
                    page = self.live.table.scan(**kwargs)
                    items.extend(page.get("Items", []))
                    if "LastEvaluatedKey" not in page:
                        break
                    kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
            for item in items:
                if item:
                    last = item
                    if item.get("status") in TERMINAL:
                        return item, datetime.now(timezone.utc)
            self.sleep(1)
        return last, None

    def quarantine_denies(self, arn):
        response = self.live.iam.simulate_principal_policy(PolicySourceArn=arn, ActionNames=["iam:CreateUser"])
        results = response.get("EvaluationResults") or []
        return bool(results) and all(item.get("EvalDecision") == "explicitDeny" for item in results)

    def wait_dlq(self, queue_url, tokens, timeout_s):
        found, deadline = set(), self.monotonic() + timeout_s
        while self.monotonic() < deadline and found != set(tokens):
            response = self.live.sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                                     WaitTimeSeconds=20, VisibilityTimeout=30)
            for message in response.get("Messages", []):
                matched = {token for token in tokens if token in message.get("Body", "")}
                if matched:
                    found |= matched
                    self.live.sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
        return found


def _result(name, expected, item, started, observed_at, extra=None):
    status = (item or {}).get("status")
    result = {
        "case": name, "expected": expected, "observed": status or "MISSED",
        "passed": status == expected and (extra or {}).get("verified", True),
        "event_delivery_ms": _int((item or {}).get("event_delivery_ms")),
        "containment_exec_ms": _int((item or {}).get("containment_exec_ms")),
        "total_latency_ms": _int((item or {}).get("total_latency_ms")),
        "api_to_observed_ms": _ms(started, observed_at),
        "attempt_count": _int((item or {}).get("attempt_count")),
    }
    result.update(extra or {})
    return result


def run_scenario(generator, measurer, name, expected, action, target_arn):
    if not generator.reset():
        raise CleanupError("Canary baseline could not be restored before " + name)
    started = datetime.now(timezone.utc)
    request_id = action()
    if isinstance(request_id, tuple):
        request_id = request_id[0]
    item, observed = measurer.wait_incident(request_id=request_id)
    extra = {"request_id": request_id}
    if expected == "VERIFIED_CONTAINED":
        extra["verified"] = measurer.quarantine_denies(target_arn)
    return _result(name, expected, item, started, observed, extra)


def quick_scenarios(live, generator):
    return [
        ("unapproved-access-key", "VERIFIED_CONTAINED", generator.create_access_key, live.user_arn),
        ("wildcard-role-inline-policy", "VERIFIED_CONTAINED",
         lambda: generator.put_role_policy(PRIVILEGED_DOCUMENT), live.role_arn),
        ("admin-managed-policy-on-user", "VERIFIED_CONTAINED", generator.attach_user_admin, live.user_arn),
        ("scoped-user-inline-policy", "NO_VIOLATION", lambda: generator.put_user_policy(BENIGN_DOCUMENT), live.user_arn),
        ("scoped-role-inline-policy", "NO_VIOLATION", lambda: generator.put_role_policy(BENIGN_DOCUMENT), live.role_arn),
    ]


def synthetic_event(live, name, *, event_id=None, source="iam.amazonaws.com", params=None, actor=None,
                    extra=None, include_id=True):
    detail = {
        "eventVersion": "1.10", "eventTime": _utc(), "eventSource": source, "eventName": name,
        "awsRegion": "us-east-1", "sourceIPAddress": "blackbox-benchmark", "userAgent": "blackbox-benchmark",
        "requestID": f"blackbox-synthetic-{uuid.uuid4()}",
        "userIdentity": {"type": "IAMUser", "arn": actor or f"arn:aws:iam::{live.account}:user/blackbox-operator"},
        "requestParameters": params if params is not None else {}, "eventType": "AwsApiCall",
    }
    if include_id:
        detail["eventID"] = event_id or f"blackbox-synthetic-{uuid.uuid4()}"
    detail.update(extra or {})
    detail_type = "AWS Console Sign In via CloudTrail" if source == "signin.amazonaws.com" else "AWS API Call via CloudTrail"
    return {"version": "0", "source": "aws." + source.split(".")[0], "detail-type": detail_type, "detail": detail}


def invoke_sync(live, payload):
    response = live.lam.invoke(FunctionName=RESPONDER, InvocationType="RequestResponse",
                               Payload=json.dumps(payload).encode())
    body = json.loads(response["Payload"].read() or b"{}")
    if response.get("FunctionError"):
        return "ERROR:" + str(body.get("errorType", "Unknown"))
    return body.get("status")


def policy_edge_cases(live):
    user, role = {"userName": USER_NAME}, {"roleName": ROLE_NAME}
    responder_role = f"arn:aws:iam::{live.account}:role/{RESPONDER}-execution"
    other = {"userName": "not-a-blackbox-user"}
    return [
        ("console-login-without-mfa", "VERIFIED_CONTAINED", dict(name="ConsoleLogin", source="signin.amazonaws.com",
         actor=live.user_arn, extra={"additionalEventData": {"MFAUsed": "No"}})),
        ("console-login-with-mfa", "NO_VIOLATION", dict(name="ConsoleLogin", source="signin.amazonaws.com",
         actor=live.user_arn, extra={"additionalEventData": {"MFAUsed": "Yes"}})),
        ("console-login-non-canary", "SKIPPED_SCOPE", dict(name="ConsoleLogin", source="signin.amazonaws.com",
         extra={"additionalEventData": {"MFAUsed": "No"}})),
        ("create-key-by-name", "VERIFIED_CONTAINED", dict(name="CreateAccessKey", params=user)),
        ("create-key-self-service", "VERIFIED_CONTAINED", dict(name="CreateAccessKey", actor=live.user_arn)),
        ("create-key-via-resources", "VERIFIED_CONTAINED", dict(name="CreateAccessKey", extra={
         "resources": [{"ARN": live.user_arn, "type": "AWS::IAM::User"}]})),
        ("create-key-ambiguous-resources", "SKIPPED_SCOPE", dict(name="CreateAccessKey", extra={
         "resources": [{"ARN": live.user_arn}, {"ARN": f"arn:aws:iam::{live.account}:user/blackbox-target-other"}]})),
        ("create-key-non-canary", "SKIPPED_SCOPE", dict(name="CreateAccessKey", params=other)),
        ("create-key-user-name-on-role", "SKIPPED_SCOPE", dict(name="CreateAccessKey", params={"userName": ROLE_NAME})),
        ("delete-key-no-rule", "NO_VIOLATION", dict(name="DeleteAccessKey", params=user)),
        ("errored-api-call", "SKIPPED_SCOPE", dict(name="CreateAccessKey", params=user,
         extra={"errorCode": "AccessDenied"})),
        ("self-loop-responder-actor", "SKIPPED_SELF", dict(name="PutUserPolicy", actor=responder_role,
         params={**user, "policyName": QUARANTINE})),
        ("unmonitored-event", "SKIPPED_SCOPE", dict(name="CreateUser", params=user)),
        ("wrong-event-source", "SKIPPED_SCOPE", dict(name="CreateAccessKey", source="sts.amazonaws.com", params=user)),
        ("attach-not-live-on-role", "NO_VIOLATION", dict(name="AttachRolePolicy", params={
         **role, "policyArn": ADMIN_POLICY})),
    ]


def suite_quick(live, generator, measurer, log=print):
    results = []
    for index, (name, expected, action, arn) in enumerate(quick_scenarios(live, generator), 1):
        result = run_scenario(generator, measurer, name, expected, action, arn)
        results.append(result)
        log(f"[quick {index}/5] {name}: expected {expected}, observed {result['observed']}")
    return results


def suite_containment(live, generator, measurer, iterations, log=print):
    results = []
    for index in range(1, iterations + 1):
        result = run_scenario(generator, measurer, f"containment-{index}", "VERIFIED_CONTAINED",
                              generator.create_access_key, live.user_arn)
        results.append(result)
        log(f"[containment {index}/{iterations}] observed {result['observed']} total={result['total_latency_ms']}ms")
    return results


def suite_policy_edges(live, generator, log=print):
    results = []
    cases = policy_edge_cases(live)
    for index, (name, expected, spec) in enumerate(cases, 1):
        if not generator.reset():
            raise CleanupError("Canary baseline could not be restored before " + name)
        observed = invoke_sync(live, synthetic_event(live, **spec))
        results.append({"case": name, "expected": expected, "observed": observed, "passed": observed == expected})
        log(f"[policy edge {index}/{len(cases)}] {name}: expected {expected}, observed {observed}")
    return results


def suite_duplicates(live, generator, count, log=print):
    results = []
    for index in range(1, count + 1):
        if not generator.reset():
            raise CleanupError("Canary baseline could not be restored before duplicate test")
        payload = synthetic_event(live, "DeleteAccessKey", params={"userName": USER_NAME})
        event_id = payload["detail"]["eventID"]
        first, second = invoke_sync(live, payload), invoke_sync(live, payload)
        item = live.table.get_item(Key={"incident_id": event_id}, ConsistentRead=True).get("Item") or {}
        attempts = _int(item.get("attempt_count"))
        passed = first in TERMINAL and second == "SKIPPED_DUPLICATE" and attempts == 1
        results.append({"case": f"duplicate-{index}", "first": first, "second": second,
                        "attempt_count": attempts, "passed": passed})
        log(f"[duplicate {index}/{count}] first={first} second={second} attempts={attempts}")
    return results


def suite_failure_injection(live, generator, measurer, malformed, delivery, timeout_s, log=print):
    results = []
    tokens = [f"blackbox-inject-{uuid.uuid4()}" for _ in range(malformed)]
    for token in tokens:
        payload = synthetic_event(live, "CreateAccessKey", params={"userName": USER_NAME}, include_id=False)
        payload["detail"]["requestID"] = token
        live.lam.invoke(FunctionName=RESPONDER, InvocationType="Event", Payload=json.dumps(payload).encode())
    found = measurer.wait_dlq(live.failure_dlq, tokens, timeout_s)
    results += [{"case": "malformed-missing-event-id", "token": token, "dlq": "blackbox-lambda-failure-dlq",
                 "passed": token in found} for token in tokens]

    rule_arn = live.events.describe_rule(Name=RULE)["Arn"]
    request_ids = []
    if not generator.reset():
        raise CleanupError("Canary baseline could not be restored before delivery failure injection")
    live.lam.remove_permission(FunctionName=RESPONDER, StatementId=EVENTS_STATEMENT)
    try:
        generator.settle(15)
        for _ in range(delivery):
            request_ids.append(generator.put_user_policy(BENIGN_DOCUMENT))
            generator.settle(1)
        found = measurer.wait_dlq(live.eventbridge_dlq, request_ids, timeout_s)
    finally:
        live.lam.add_permission(FunctionName=RESPONDER, StatementId=EVENTS_STATEMENT, Action="lambda:InvokeFunction",
                                Principal="events.amazonaws.com", SourceArn=rule_arn)
        log("[failure injection] EventBridge invoke permission restored.")
    results += [{"case": "eventbridge-permission-removed", "request_id": request_id, "dlq": "blackbox-eventbridge-dlq",
                 "passed": request_id in found} for request_id in request_ids]
    for result in results:
        log(f"[failure injection] {result['case']} -> {result['dlq']}: passed={result['passed']}")
    return results


def verify_target_isolation(live):
    """Assert the responder's IAM write permissions name only the two canaries."""
    role = f"{RESPONDER}-execution"
    document = live.iam.get_role_policy(RoleName=role, PolicyName="blackbox-containment")["PolicyDocument"]
    if isinstance(document, str):
        from urllib.parse import unquote
        document = json.loads(unquote(document))
    writes = {"iam:UpdateAccessKey", "iam:PutUserPolicy", "iam:PutRolePolicy"}
    statements = document.get("Statement", [])
    statements = statements if isinstance(statements, list) else [statements]
    for statement in statements:
        actions = statement.get("Action", [])
        actions = {actions} if isinstance(actions, str) else set(actions)
        if statement.get("Effect") == "Allow" and (actions & writes or any("*" in a for a in actions)):
            resources = statement.get("Resource", [])
            resources = {resources} if isinstance(resources, str) else set(resources)
            if not resources or not resources <= {live.user_arn, live.role_arn}:
                return False
    return True


def run_live(session, args, log=print):
    user_arn, role_arn = preflight(session, args.expected_account)
    log(f"Preflight passed: account {args.expected_account}, region {session.region_name}.")
    log(f"Canaries: {user_arn}, {role_arn}. Resources: {RESPONDER}, {TABLE}, {RULE}, both DLQs.")
    live = Live(session, args.expected_account, user_arn, role_arn)
    if not verify_target_isolation(live):
        raise PreflightError("Responder IAM write permissions are not limited to the canaries.")
    generator = EventGenerator(live)
    measurer = Measurer(live, args.timeout)
    report = {"mode": args.mode, "started_at": _utc(), "infrastructure": {
        "preflight": True, "dlq_retention_14d": True, "async_retry_destination": True,
        "unreserved_concurrency": True, "target_isolation": True}}
    cleaned = False
    try:
        report["functional"] = suite_quick(live, generator, measurer, log)
        if args.mode == "full":
            report["containment"] = suite_containment(live, generator, measurer, args.iterations, log)
            report["policy_edges"] = suite_policy_edges(live, generator, log)
            report["duplicates"] = suite_duplicates(live, generator, args.duplicates, log)
            report["failure_injection"] = suite_failure_injection(
                live, generator, measurer, args.failures, args.failures, args.dlq_timeout, log)
    finally:
        cleaned = generator.reset()
        report["finished_at"] = _utc()
        report["cleanup_complete"] = cleaned
        report["cleanup_failures"] = generator.failures
        if not cleaned:
            log("WARNING: cleanup incomplete; inspect the canaries: " + "; ".join(generator.failures))
    return report


def timing_samples(report):
    rows = report.get("containment") or [r for r in report.get("functional", []) if r["expected"] == "VERIFIED_CONTAINED"]
    samples = []
    for row in rows:
        status = row["observed"] if row["observed"] in OUTCOMES else "MISSED"
        sample = {"status": status}
        sample.update({stage: row.get(stage) for stage in STAGES if row.get(stage) is not None})
        samples.append(sample)
    return samples


def all_passed(report):
    groups = ("functional", "containment", "policy_edges", "duplicates", "failure_injection")
    return all(row.get("passed") for group in groups for row in report.get(group, []))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify canaries, export a snapshot, or summarize recorded timings.")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--export-only", action="store_true")
    modes.add_argument("--preflight-only", action="store_true", help="Check the intended account and canaries without modifying AWS.")
    modes.add_argument("--metrics-from", type=Path, help="Write aggregate metrics from a local JSON array; does not contact AWS.")
    modes.add_argument("--mode", choices=("quick", "full"),
                       help="Run the live canary suite: IAM writes against the two canaries only.")
    parser.add_argument("--confirm", action="store_true", help="Authorize the selected live AWS action.")
    parser.add_argument("--iterations", type=int, default=100, help="Full-mode containment iterations (practice: 5).")
    parser.add_argument("--duplicates", type=int, default=10, help="Full-mode duplicate-event tests.")
    parser.add_argument("--failures", type=int, default=5, help="Full-mode failure injections per DLQ.")
    parser.add_argument("--timeout", type=int, default=180, help="Seconds to wait for each incident.")
    parser.add_argument("--dlq-timeout", type=int, default=1200, help="Seconds to wait for DLQ arrivals.")
    parser.add_argument("--report", type=Path, help="Write the full local run report (not for publishing).")
    parser.add_argument("--profile", help="Use an existing AWS CLI profile; defaults to the SDK credential chain.")
    parser.add_argument("--region", default=STOCKHOLM)
    parser.add_argument("--expected-account", help="The intended 12-digit AWS account ID, required for preflight and live modes.")
    args = parser.parse_args(argv)
    if args.metrics_from is not None:
        if args.confirm or args.profile or args.expected_account is not None or args.region != STOCKHOLM:
            parser.error("Local metrics mode does not use AWS options.")
        try:
            samples = json.loads(args.metrics_from.read_text(encoding="utf-8"))
            count = export_metrics(samples, ROOT / "docs" / "benchmark_results.json")
        except (OSError, ValueError, OverflowError) as exc:
            parser.exit(1, f"Metrics export failed ({type(exc).__name__}).\n")
        print(f"Summarized {count} samples in docs/benchmark_results.json. Review before publishing.")
        return 0
    if not args.confirm:
        parser.error("Live AWS actions require --confirm.")
    if args.preflight_only or args.mode:
        if not re.fullmatch(r"[0-9]{12}", args.expected_account or ""):
            parser.error("Preflight and live modes require a 12-digit --expected-account.")
        if args.region != STOCKHOLM:
            parser.error("Preflight requires region eu-north-1.")
    elif args.expected_account is not None:
        parser.error("--expected-account is only supported with --preflight-only or --mode.")
    if args.mode and min(args.iterations, args.duplicates, args.failures, args.timeout, args.dlq_timeout) < 1:
        parser.error("Counts and timeouts must be positive.")
    if args.mode:
        return _main_live(parser, args)
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        if args.preflight_only:
            user, role = preflight(session, args.expected_account)
            print(f"Read-only preflight passed: account {args.expected_account}, region {args.region}.")
            print(f"Canaries: {user}, {role}. Verified responder configuration and both DLQs.")
            return 0
        table = session.resource("dynamodb").Table(TABLE)
        count = export_snapshot(table, ROOT / "docs" / "incidents_snapshot.json")
    except PreflightError as exc:
        parser.exit(1, f"Preflight refused: {exc}\n")
    except Exception as exc:
        operation = "Preflight" if args.preflight_only else "Snapshot export"
        parser.exit(1, f"{operation} failed ({type(exc).__name__}).\n")
    print(f"Exported {count} incidents to docs/incidents_snapshot.json. Review before publishing.")
    return 0


def _main_live(parser, args):
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        report = run_live(session, args)
    except PreflightError as exc:
        parser.exit(1, f"Preflight refused: {exc}\n")
    except CleanupError as exc:
        parser.exit(1, f"Live suite stopped: {exc}\n")
    except Exception as exc:
        parser.exit(1, f"Live suite failed ({type(exc).__name__}); check the canaries and EventBridge permission.\n")
    if args.report:
        args.report.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    passed = all_passed(report)
    if report["cleanup_complete"]:
        count = export_metrics(timing_samples(report), ROOT / "docs" / "benchmark_results.json",
                               source=f"AWS LIVE BENCHMARK ({args.mode.upper()})")
        exported = export_snapshot(session.resource("dynamodb").Table(TABLE), ROOT / "docs" / "incidents_snapshot.json")
        print(f"Exported {count} timing samples and {exported} incidents to docs/. Review before publishing.")
    else:
        print("Cleanup incomplete; artifacts were not exported.")
    print("All live checks passed." if passed else "Some live checks failed; see the run log or --report.")
    return 0 if passed and report["cleanup_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
