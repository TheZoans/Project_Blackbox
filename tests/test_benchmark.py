import importlib
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, call

import pytest

benchmark = importlib.import_module("scripts.benchmark")
ACCOUNT = "111122223333"
USER = f"arn:aws:iam::{ACCOUNT}:user/blackbox-target-user"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/blackbox-target-role"


@pytest.fixture
def aws(monkeypatch):
    session = Mock(region_name="eu-north-1")
    clients = {name: Mock() for name in ("sts", "iam", "lambda", "sqs")}
    session.client.side_effect = clients.__getitem__
    constructor = Mock(return_value=session)
    monkeypatch.setattr(benchmark.boto3, "Session", constructor)
    clients["sts"].get_caller_identity.return_value = {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/operator"}
    clients["iam"].get_user.return_value = {"User": {"Arn": USER}}
    clients["iam"].get_role.return_value = {"Role": {"Arn": ROLE}}
    clients["lambda"].get_function_configuration.return_value = {
        "FunctionArn": f"arn:aws:lambda:eu-north-1:{ACCOUNT}:function:blackbox-responder",
        "Environment": {"Variables": {"TARGET_USER_ARN": USER, "TARGET_ROLE_ARN": ROLE, "INCIDENTS_TABLE": "blackbox-incidents"}},
    }
    clients["lambda"].get_function_concurrency.return_value = {}
    failure = f"arn:aws:sqs:eu-north-1:{ACCOUNT}:blackbox-lambda-failure-dlq"
    clients["lambda"].get_function_event_invoke_config.return_value = {
        "MaximumRetryAttempts": 2, "MaximumEventAgeInSeconds": 900,
        "DestinationConfig": {"OnFailure": {"Destination": failure}},
    }
    clients["sqs"].get_queue_url.side_effect = lambda QueueName, **kwargs: {"QueueUrl": QueueName}
    clients["sqs"].get_queue_attributes.side_effect = lambda QueueUrl, **kwargs: {"Attributes": {
        "QueueArn": f"arn:aws:sqs:eu-north-1:{ACCOUNT}:{QueueUrl}",
        "MessageRetentionPeriod": "1209600", "SqsManagedSseEnabled": "true",
    }}
    return constructor, session, clients


@pytest.mark.parametrize("arguments", [
    ["--preflight-only", "--expected-account", ACCOUNT],
    ["--preflight-only", "--confirm"],
    ["--preflight-only", "--confirm", "--expected-account", ACCOUNT, "--region", "us-east-1"],
    ["--preflight-only", "--export-only", "--confirm", "--expected-account", ACCOUNT],
])
def test_preflight_gating(aws, arguments):
    constructor, _, _ = aws
    with pytest.raises(SystemExit) as error:
        benchmark.main(arguments)
    assert error.value.code == 2
    constructor.assert_not_called()


@pytest.mark.parametrize("mismatch", ["account", "user", "role", "responder target"])
def test_refuses_unexpected_identity_before_queue_access(aws, capsys, mismatch):
    _, session, clients = aws
    if mismatch == "account":
        clients["sts"].get_caller_identity.return_value["Account"] = "999999999999"
    elif mismatch == "user":
        clients["iam"].get_user.return_value["User"]["Arn"] = USER + "-other"
    elif mismatch == "role":
        clients["iam"].get_role.return_value["Role"]["Arn"] = ROLE.replace("role/", "role/other/")
    else:
        clients["lambda"].get_function_configuration.return_value["Environment"]["Variables"]["TARGET_ROLE_ARN"] = USER
    with pytest.raises(SystemExit) as error:
        benchmark.main(["--preflight-only", "--expected-account", ACCOUNT, "--confirm"])
    assert error.value.code == 1
    assert "Preflight refused:" in capsys.readouterr().err
    assert call("sqs") not in session.client.call_args_list
    session.resource.assert_not_called()


def test_preflight_asserts_default_infrastructure(aws, capsys):
    constructor, session, clients = aws
    args = ["--preflight-only", "--expected-account", ACCOUNT, "--confirm", "--profile", "local"]
    assert benchmark.main(args) == 0
    constructor.assert_called_once_with(profile_name="local", region_name="eu-north-1")
    assert USER in capsys.readouterr().out
    assert clients["lambda"].get_function_concurrency.call_count == 2
    assert clients["sqs"].get_queue_attributes.call_count == 2
    session.resource.assert_not_called()
    clients["lambda"].get_function_event_invoke_config.return_value["MaximumRetryAttempts"] = 0
    with pytest.raises(SystemExit) as error:
        benchmark.main(args)
    assert error.value.code == 1
    assert "asynchronous delivery" in capsys.readouterr().err


def test_metrics_cli_is_local_only_and_keeps_sparse_outcomes(aws, monkeypatch, tmp_path):
    constructor, _, _ = aws
    (tmp_path / "docs").mkdir()
    monkeypatch.setattr(benchmark, "ROOT", tmp_path)
    source = tmp_path / "recorded.json"
    source.write_text(json.dumps([
        {"status": "VERIFIED_CONTAINED", "event_delivery_ms": 22, "total_latency_ms": 30},
        {"status": "VERIFIED_CONTAINED", "total_latency_ms": 90},
        {"status": "MISSED"},
    ]))
    assert benchmark.main(["--metrics-from", str(source)]) == 0
    constructor.assert_not_called()
    result = json.loads((tmp_path / "docs" / "benchmark_results.json").read_text())
    assert result["source"] == "OPERATOR TIMINGS"
    assert result["n"] == 3 and result["outcomes"]["MISSED"] == 1
    assert result["stages"] == {"event_delivery_ms": {"n": 1, "p50": 22, "p95": 22},
                               "total_latency_ms": {"n": 2, "p50": 30, "p95": 90}}


def test_metrics_empty_and_failed_replace_cleanup(tmp_path, monkeypatch):
    output = tmp_path / "benchmark_results.json"
    assert benchmark.export_metrics([], output, lambda: datetime(2026, 5, 20, tzinfo=timezone.utc)) == 0
    previous = output.read_text()
    result = json.loads(previous)
    assert result["stages"] == {} and result["captured_at"] == "2026-05-20T00:00:00Z"
    with pytest.raises(ValueError):
        benchmark.export_metrics([{"status": "MISSED", "actor_arn": "private"}], output)

    def failed_replace(self, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(Path, "replace", failed_replace)
    with pytest.raises(OSError):
        benchmark.export_metrics([{"status": "MISSED"}], output)
    assert output.read_text() == previous
    assert list(tmp_path.iterdir()) == [output]
