import importlib
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest
from botocore.exceptions import ClientError

benchmark = importlib.import_module("scripts.benchmark")
ACCOUNT = "111122223333"
USER = f"arn:aws:iam::{ACCOUNT}:user/blackbox-target-user"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/blackbox-target-role"


def no_such_entity(*args, **kwargs):
    raise ClientError({"Error": {"Code": "NoSuchEntity"}}, "Delete")


def live_stub():
    live = SimpleNamespace(account=ACCOUNT, user_arn=USER, role_arn=ROLE, region="eu-north-1",
                           iam=MagicMock(), sqs=MagicMock(), lam=MagicMock(), events=MagicMock(), table=MagicMock(),
                           eventbridge_dlq="eb-dlq", failure_dlq="fail-dlq")
    live.iam.list_access_keys.return_value = {"AccessKeyMetadata": []}
    return live


@pytest.mark.parametrize("arguments", [
    ["--mode", "quick", "--expected-account", ACCOUNT],
    ["--mode", "full", "--confirm"],
    ["--mode", "quick", "--export-only", "--confirm", "--expected-account", ACCOUNT],
    ["--mode", "full", "--confirm", "--expected-account", ACCOUNT, "--iterations", "0"],
    ["--mode", "quick", "--confirm", "--expected-account", ACCOUNT, "--region", "us-east-1"],
])
def test_live_modes_are_gated_before_any_aws_session(monkeypatch, arguments):
    constructor = Mock()
    monkeypatch.setattr(benchmark.boto3, "Session", constructor)
    with pytest.raises(SystemExit) as error:
        benchmark.main(arguments)
    assert error.value.code == 2
    constructor.assert_not_called()


def test_live_mode_refuses_wrong_account_without_iam_writes(monkeypatch, capsys):
    session = Mock(region_name="eu-north-1")
    clients = {name: MagicMock() for name in ("sts", "iam", "lambda", "sqs", "events")}
    session.client.side_effect = clients.__getitem__
    clients["sts"].get_caller_identity.return_value = {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/x"}
    monkeypatch.setattr(benchmark.boto3, "Session", Mock(return_value=session))
    with pytest.raises(SystemExit) as error:
        benchmark.main(["--mode", "full", "--confirm", "--expected-account", ACCOUNT])
    assert error.value.code == 1
    assert "Preflight refused" in capsys.readouterr().err
    clients["iam"].create_access_key.assert_not_called()
    clients["iam"].put_user_policy.assert_not_called()
    clients["lambda"].remove_permission.assert_not_called()


def test_target_isolation_rejects_broad_write_resources():
    live = live_stub()
    scoped = {"Statement": [{"Effect": "Allow", "Action": ["iam:PutUserPolicy", "iam:UpdateAccessKey"], "Resource": USER},
                            {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [ROLE]},
                            {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": "arn:aws:dynamodb:x"}]}
    live.iam.get_role_policy.return_value = {"PolicyDocument": scoped}
    assert benchmark.verify_target_isolation(live)
    scoped["Statement"][1]["Resource"] = "*"
    assert not benchmark.verify_target_isolation(live)
    live.iam.get_role_policy.return_value = {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "iam:*",
                                                                              "Resource": USER + "*"}]}}
    assert not benchmark.verify_target_isolation(live)


def test_reset_only_touches_canaries_and_reports_real_failures():
    live = live_stub()
    live.iam.list_access_keys.return_value = {"AccessKeyMetadata": [{"AccessKeyId": "AKIATEST"}]}
    live.iam.delete_user_policy.side_effect = no_such_entity
    generator = benchmark.EventGenerator(live, settle=lambda seconds: None)
    assert generator.reset()
    live.iam.delete_access_key.assert_called_once_with(UserName="blackbox-target-user", AccessKeyId="AKIATEST")
    for name, call in [("user", live.iam.delete_user_policy), ("role", live.iam.delete_role_policy)]:
        assert {c.kwargs["PolicyName"] for c in call.call_args_list} == {"BlackboxBenchmarkTest", "BlackboxQuarantineDeny"}
    assert all(c.kwargs.get("RoleName") == "blackbox-target-role" for c in live.iam.delete_role_policy.call_args_list)
    live.iam.detach_user_policy.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "Detach")
    assert not generator.reset()
    assert generator.failures == ["detach admin: AccessDenied"]


def test_access_key_secret_is_discarded():
    live = live_stub()
    live.iam.create_access_key.return_value = {"AccessKey": {"AccessKeyId": "AKIA1", "SecretAccessKey": "s"},
                                               "ResponseMetadata": {"RequestId": "req-1"}}
    assert benchmark.EventGenerator(live).create_access_key() == ("req-1", "AKIA1")


def test_eventbridge_permission_restored_when_measurement_fails():
    live = live_stub()
    live.events.describe_rule.return_value = {"Arn": "arn:aws:events:eu-north-1:1:rule/blackbox-identity-writes"}
    live.iam.put_user_policy.return_value = {"ResponseMetadata": {"RequestId": "req"}}
    generator = benchmark.EventGenerator(live, settle=lambda seconds: None)
    measurer = Mock()
    measurer.wait_dlq.side_effect = [set(), RuntimeError("poll failed")]
    with pytest.raises(RuntimeError):
        benchmark.suite_failure_injection(live, generator, measurer, 1, 2, 5, log=lambda *_: None)
    live.lam.remove_permission.assert_called_once_with(FunctionName="blackbox-responder",
                                                       StatementId="AllowBlackboxEventBridge")
    live.lam.add_permission.assert_called_once()
    assert live.lam.add_permission.call_args.kwargs["SourceArn"].endswith("rule/blackbox-identity-writes")
    malformed = json.loads(live.lam.invoke.call_args.kwargs["Payload"])
    assert "eventID" not in malformed["detail"]


def test_duplicate_suite_requires_single_attempt():
    live = live_stub()
    statuses = iter([b'{"status": "NO_VIOLATION"}', b'{"status": "SKIPPED_DUPLICATE"}'])
    live.lam.invoke.side_effect = lambda **kwargs: {"Payload": Mock(read=Mock(return_value=next(statuses)))}
    live.table.get_item.return_value = {"Item": {"attempt_count": 1}}
    generator = benchmark.EventGenerator(live, settle=lambda seconds: None)
    [result] = benchmark.suite_duplicates(live, generator, 1, log=lambda *_: None)
    assert result["passed"] and result["second"] == "SKIPPED_DUPLICATE"


def test_policy_edge_cases_cover_fifteen_canary_scenarios():
    cases = benchmark.policy_edge_cases(live_stub())
    assert len(cases) == 15 and len({name for name, _, _ in cases}) == 15
    assert {expected for _, expected, _ in cases} == {"VERIFIED_CONTAINED", "NO_VIOLATION", "SKIPPED_SCOPE", "SKIPPED_SELF"}


def test_run_live_cleans_up_after_failure_and_main_skips_export(monkeypatch, tmp_path, capsys):
    live = live_stub()
    monkeypatch.setattr(benchmark, "preflight", lambda session, account: (USER, ROLE))
    monkeypatch.setattr(benchmark, "Live", lambda *args: live)
    monkeypatch.setattr(benchmark, "verify_target_isolation", lambda live: True)
    monkeypatch.setattr(benchmark.time, "sleep", lambda seconds: None)
    live.iam.create_access_key.side_effect = RuntimeError("boom")
    args = SimpleNamespace(expected_account=ACCOUNT, mode="quick", timeout=1)
    with pytest.raises(RuntimeError):
        benchmark.run_live(Mock(region_name="eu-north-1"), args, log=lambda *_: None)
    assert live.iam.list_access_keys.call_count >= 2

    monkeypatch.setattr(benchmark, "ROOT", tmp_path)
    monkeypatch.setattr(benchmark.boto3, "Session", Mock(return_value=Mock(region_name="eu-north-1")))
    monkeypatch.setattr(benchmark, "run_live", lambda session, args: {
        "functional": [{"passed": True}], "cleanup_complete": False, "cleanup_failures": ["x"]})
    assert benchmark.main(["--mode", "quick", "--confirm", "--expected-account", ACCOUNT]) == 1
    assert "artifacts were not exported" in capsys.readouterr().out
    assert not (tmp_path / "docs").exists()


def test_timing_samples_feed_public_metrics(tmp_path):
    report = {"functional": [{"expected": "VERIFIED_CONTAINED", "observed": "VERIFIED_CONTAINED", "total_latency_ms": 900,
                              "event_delivery_ms": None, "request_id": "private"},
                             {"expected": "NO_VIOLATION", "observed": "NO_VIOLATION"}],
              "containment": [{"observed": "VERIFIED_CONTAINED", "total_latency_ms": 800, "event_delivery_ms": 300},
                              {"observed": "SKIPPED_SCOPE"}]}
    samples = benchmark.timing_samples(report)
    assert samples == [{"status": "VERIFIED_CONTAINED", "total_latency_ms": 800, "event_delivery_ms": 300},
                       {"status": "MISSED"}]
    output = tmp_path / "benchmark_results.json"
    benchmark.export_metrics(samples, output, source="AWS LIVE BENCHMARK (FULL)")
    assert json.loads(output.read_text())["source"] == "AWS LIVE BENCHMARK (FULL)"
