import importlib
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

benchmark = importlib.import_module("scripts.benchmark")
docs = Path(__file__).resolve().parents[1] / "docs"


def test_static_dashboard_uses_only_same_origin_artifacts():
    html = (docs / "index.html").read_text()
    config = (docs / "config.js").read_text()
    js = (docs / "app.js").read_text()
    assert "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'" in html
    assert "AWS SNAPSHOT" in html and "BROWSER ONLY / SIMULATED" in html
    assert "innerHTML" not in js and ".textContent" in js
    assert "mode: \"same-origin\", redirect: \"error\"" in js
    assert "http" not in config and ".on.aws" not in html + js
    assert "./incidents_snapshot.json" in config and "./benchmark_results.json" in config


def test_committed_artifacts_are_public_and_honest():
    snapshot = json.loads((docs / "incidents_snapshot.json").read_text())
    metrics = json.loads((docs / "benchmark_results.json").read_text())
    assert snapshot["source"] == "AWS SNAPSHOT"
    assert len(snapshot["incidents"]) <= 20
    assert all(item == benchmark.read_api.public_incident(item) for item in snapshot["incidents"])
    assert not snapshot["incidents"] or snapshot["captured_at"]
    assert isinstance(metrics["n"], int) and metrics["n"] >= 0
    assert metrics["n"] or not metrics["stages"]


def test_export_never_includes_internal_fields(tmp_path):
    table = Mock()
    table.query.return_value = {"Items": [{"incident_id": str(i), "status": "NO_VIOLATION",
                                          "pk": "INCIDENT", "sk": "unused", "actor_arn": "private",
                                          "evidence_s3_key": "private"} for i in range(21)]}
    output = tmp_path / "snapshot.json"
    assert benchmark.export_snapshot(table, output, lambda: datetime(2026, 5, 20, tzinfo=timezone.utc)) == 20
    snapshot = json.loads(output.read_text())
    assert snapshot["captured_at"] == "2026-05-20T00:00:00Z"
    assert snapshot["incidents"][0] == {"incident_id": "0", "status": "NO_VIOLATION"}
    assert table.query.call_args.kwargs["IndexName"] == "GSI_Chronological"
    assert table.query.call_args.kwargs["Limit"] == 20


def test_unconfirmed_or_mixed_modes_never_open_a_session(monkeypatch):
    session = Mock()
    monkeypatch.setattr(benchmark.boto3, "Session", session)
    for args in (["--export-only"], ["--export-only", "--confirm", "--mode", "full"]):
        with pytest.raises(SystemExit) as error:
            benchmark.main(args)
        assert error.value.code == 2
    session.assert_not_called()
