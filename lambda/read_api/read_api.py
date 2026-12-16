import json
import os
import re
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key


PUBLIC_FIELDS = (
    "incident_id", "detected_at", "contained_at", "total_latency_ms", "api_event",
    "incident_summary", "evidence_sha256", "policy_version", "status",
)


def public_incident(item):
    result = {}
    for field in PUBLIC_FIELDS:
        value = item.get(field)
        if field == "total_latency_ms":
            if isinstance(value, (int, Decimal)) and not isinstance(value, bool) and value >= 0 and value == int(value):
                result[field] = int(value)
        elif isinstance(value, str):
            result[field] = value
    return result


def newest_incidents(table, limit=20):
    response = table.query(
        IndexName="GSI_Chronological", KeyConditionExpression=Key("pk").eq("INCIDENT"),
        ProjectionExpression=", ".join("#f" + str(i) for i in range(len(PUBLIC_FIELDS))),
        ExpressionAttributeNames={f"#f{i}": field for i, field in enumerate(PUBLIC_FIELDS)},
        ScanIndexForward=False, Limit=limit,
    )
    return [public_incident(item) for item in response.get("Items", [])[:limit]]


def _response(status, body, **headers):
    return {"statusCode": status, "headers": {"Content-Type": "application/json", **headers},
            "body": json.dumps(body, separators=(",", ":"))}


def handler(event, context, *, table=None):
    try:
        method = ((event.get("requestContext") or {}).get("http") or {}).get("method") or event.get("httpMethod")
        if method != "GET":
            return _response(405, {"error": "Method not allowed"}, Allow="GET")
        raw = (event.get("queryStringParameters") or {}).get("limit", "20")
        if not isinstance(raw, str) or not re.fullmatch(r"[+-]?[0-9]+", raw):
            return _response(400, {"error": "limit must be an integer"})
        signless = raw.lstrip("+-").lstrip("0") or "0"
        limit = 1 if raw.startswith("-") else min(20, max(1, int(signless[:3])))
        if table is None:
            table = boto3.resource("dynamodb").Table(os.environ["INCIDENTS_TABLE"])
        return _response(200, {"incidents": newest_incidents(table, limit)})
    except Exception:
        return _response(500, {"error": "Internal error"})
