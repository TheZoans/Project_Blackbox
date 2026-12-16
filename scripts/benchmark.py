#!/usr/bin/env python3
import argparse
import importlib
import json
import math
import re
import sys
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


def export_metrics(samples, output, clock=lambda: datetime.now(timezone.utc)):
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
        "source": "OPERATOR TIMINGS",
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify canaries, export a snapshot, or summarize recorded timings.")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--export-only", action="store_true")
    modes.add_argument("--preflight-only", action="store_true", help="Check the intended account and canaries without modifying AWS.")
    modes.add_argument("--metrics-from", type=Path, help="Write aggregate metrics from a local JSON array; does not contact AWS.")
    parser.add_argument("--confirm", action="store_true", help="Authorize this live AWS read only.")
    parser.add_argument("--profile", help="Use an existing AWS CLI profile; defaults to the SDK credential chain.")
    parser.add_argument("--region", default=STOCKHOLM)
    parser.add_argument("--expected-account", help="The intended 12-digit AWS account ID, required for preflight.")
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
        parser.error("Live AWS reads require --confirm.")
    if args.preflight_only:
        if not re.fullmatch(r"[0-9]{12}", args.expected_account or ""):
            parser.error("--preflight-only requires a 12-digit --expected-account.")
        if args.region != STOCKHOLM:
            parser.error("Preflight requires region eu-north-1.")
    elif args.expected_account is not None:
        parser.error("--expected-account is only supported with --preflight-only.")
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


if __name__ == "__main__":
    raise SystemExit(main())
