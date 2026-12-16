import importlib
import json
from decimal import Decimal
from unittest.mock import Mock

import pytest

api = importlib.import_module("lambda.read_api.read_api")


def test_method_and_allow():
    response = api.handler({"requestContext": {"http": {"method": "POST"}}}, None)
    assert response["statusCode"] == 405
    assert response["headers"]["Allow"] == "GET"


@pytest.mark.parametrize("raw,expected", [(None, 20), ("100", 20), ("-12", 1), ("0", 1), ("0002", 2)])
def test_limits_and_private_fields(raw, expected):
    event = {"httpMethod": "GET"}
    if raw is not None:
        event["queryStringParameters"] = {"limit": raw}
    table = Mock()
    table.query.return_value = {"Items": [{"pk": "INCIDENT", "sk": "today", "incident_id": "safe",
                                          "total_latency_ms": Decimal(2), "actor_arn": "private",
                                          "target_principal": "private", "evidence_s3_key": "private"}]}
    result = api.handler(event, None, table=table)
    assert result["statusCode"] == 200
    assert json.loads(result["body"]) == {"incidents": [{"incident_id": "safe", "total_latency_ms": 2}]}
    kwargs = table.query.call_args.kwargs
    assert kwargs["IndexName"] == "GSI_Chronological"
    assert kwargs["ScanIndexForward"] is False
    assert kwargs["Limit"] == expected


def test_invalid_limit_and_generic_failure():
    table = Mock()
    table.query.side_effect = Exception("private")
    assert api.handler({"httpMethod": "GET", "queryStringParameters": {"limit": "3.1"}},
                       None, table=table)["statusCode"] == 400
    table.query.assert_not_called()
    result = api.handler({"httpMethod": "GET"}, None, table=table)
    assert result["statusCode"] == 500
    assert json.loads(result["body"]) == {"error": "Internal error"}
    malformed = api.handler({"requestContext": "not a request"}, None, table=table)
    assert malformed["statusCode"] == 500
    assert json.loads(malformed["body"]) == {"error": "Internal error"}
