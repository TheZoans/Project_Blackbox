#!/usr/bin/env python3
import argparse
import importlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
read_api = importlib.import_module("lambda.read_api.read_api")


def export_snapshot(table, output, clock=lambda: datetime.now(timezone.utc)):
    snapshot = {
        "source": "AWS SNAPSHOT",
        "captured_at": clock().isoformat(timespec="seconds").replace("+00:00", "Z"),
        "incidents": read_api.newest_incidents(table, limit=20),
    }
    output.write_text(json.dumps(snapshot, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return len(snapshot["incidents"])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Export a sanitized Blackbox snapshot from the chronological index.")
    parser.add_argument("--export-only", action="store_true", required=True)
    parser.add_argument("--confirm", action="store_true", help="Authorize this live AWS read only.")
    parser.add_argument("--profile", help="Use an existing AWS CLI profile; defaults to the SDK credential chain.")
    parser.add_argument("--region", default="eu-north-1")
    args = parser.parse_args(argv)
    if not args.confirm:
        parser.error("Live AWS reads require --confirm.")
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        table = session.resource("dynamodb").Table("blackbox-incidents")
        count = export_snapshot(table, ROOT / "docs" / "incidents_snapshot.json")
    except Exception as exc:
        parser.exit(1, f"Snapshot export failed ({type(exc).__name__}).\n")
    print(f"Exported {count} incidents to docs/incidents_snapshot.json. Review before publishing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
