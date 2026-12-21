import fnmatch
import json
import re
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from moto import mock_aws

from tests import test_responder as tr

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "123456789012"
REGION = "eu-north-1"
LAMBDA_BOUNDARY = json.loads((ROOT / "policies/boundaries/blackbox-lambda-execution-boundary.json").read_text())
CANARY_BOUNDARY = json.loads((ROOT / "policies/boundaries/blackbox-canary-boundary.json").read_text())
USER_BOUNDARY = json.loads((ROOT / "policies/boundaries/blackbox-canary-user-boundary.json").read_text())
DEPLOYER = json.loads((ROOT / "policies/deployer/blackbox-deployer-permissions.json").read_text())
OPTIONAL = json.loads((ROOT / "policies/deployer/blackbox-deployer-optional.json").read_text())
TRUST = json.loads((ROOT / "policies/deployer/blackbox-deployer-trust.json").read_text())
IAM_TF = (ROOT / "terraform/iam.tf").read_text()

arn = "arn:aws:iam::{}:{}".format
USER, ROLE = arn(ACCOUNT, "user/blackbox-target-user"), arn(ACCOUNT, "role/blackbox-target-role")
RESPONDER_ROLE, READ_ROLE = arn(ACCOUNT, "role/blackbox-responder-execution"), arn(ACCOUNT, "role/blackbox-read-api-execution")
LAMBDA_B, CANARY_B = arn(ACCOUNT, "policy/blackbox-lambda-execution-boundary"), arn(ACCOUNT, "policy/blackbox-canary-boundary")
USER_B = arn(ACCOUNT, "policy/blackbox-canary-user-boundary")
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ADMIN_DOCUMENT = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:blackbox-"
TABLE = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/blackbox-incidents"
BUCKET = f"blackbox-records-{ACCOUNT}-{REGION}"


def _list(value):
    return value if isinstance(value, list) else [value]


def _render(text, account):
    return text.replace("${aws:PrincipalAccount}", account).replace("ACCOUNT_ID", account)


def _condition(block, context):
    for operator, keys in (block or {}).items():
        for key, expected in keys.items():
            expected, actual = _list(expected), context.get(key)
            if operator in ("StringEquals", "ArnEquals"):
                ok = actual in expected
            elif operator in ("StringLike", "ArnLike"):
                ok = actual is not None and any(fnmatch.fnmatchcase(actual, e) for e in expected)
            elif operator == "StringNotEquals":
                ok = actual is None or actual not in expected
            else:
                raise AssertionError(f"unsupported operator {operator}")
            if not ok:
                return False
    return True


def _matches(statement, key, value, *, insensitive=False):
    inverse = f"Not{key}" in statement
    patterns = _list(statement[f"Not{key}" if inverse else key])
    if insensitive:
        value, patterns = value.lower(), [pattern.lower() for pattern in patterns]
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns) != inverse


def decide(policy, action, resource, context=None, account=ACCOUNT, principal=None):
    context = {"aws:RequestedRegion": REGION, **(context or {})}
    decision = "implicitDeny"
    for statement in json.loads(_render(json.dumps(policy), account))["Statement"]:
        if not _matches(statement, "Action", action, insensitive=True):
            continue
        if ("Resource" in statement or "NotResource" in statement) and not _matches(statement, "Resource", resource):
            continue
        if principal is not None:
            grants = statement.get("Principal")
            if grants != "*" and principal not in _list(grants.get("AWS") if isinstance(grants, dict) else grants):
                continue
        if not _condition(statement.get("Condition"), context):
            continue
        if statement["Effect"] == "Deny":
            return "explicitDeny"
        decision = "allowed"
    return decision


def effective(identity_documents, boundary, action, resource="*", *, principal=None, session=None, resource_policies=()):
    """Model same-account direct AWS principals and boundary effects, not full IAM."""
    decisions = [decide(doc, action, resource) for doc in identity_documents]
    boundary_decision = decide(boundary, action, resource)
    principal_decisions = [decide(doc, action, resource, principal=principal) for doc in resource_policies if principal]
    session_decisions = [decide(doc, action, resource, principal=session) for doc in resource_policies if session]
    if "explicitDeny" in [boundary_decision, *decisions, *principal_decisions, *session_decisions]:
        return "explicitDeny"
    if ("allowed" in session_decisions or
            ("allowed" in principal_decisions and (":user/" in (principal or "") or boundary_decision == "allowed")) or
            ("allowed" in decisions and boundary_decision == "allowed")):
        return "allowed"
    return "implicitDeny"


def allowed(policy, action, resource, context=None):
    return decide(policy, action, resource, context) == "allowed"


def _resource(service, operation, params):
    if service == "iam":
        if "UserName" in params:
            return arn(ACCOUNT, "user/" + params["UserName"])
        if "RoleName" in params:
            return arn(ACCOUNT, "role/" + params["RoleName"])
        return params["PolicySourceArn"]
    if service == "dynamodb":
        return TABLE + (f"/index/{params['IndexName']}" if "IndexName" in params else "")
    if service == "s3":
        return f"arn:aws:s3:::{BUCKET}/{params['Key']}"
    raise AssertionError(service)


def _record(client, calls):
    service = client.meta.service_model.signing_name

    def hook(model, params, **_):
        calls.append((f"{service}:{model.name}", _resource(service, model.name, params)))
    client.meta.events.register("before-parameter-build", hook)


@pytest.fixture
def recorded(monkeypatch):
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        table = boto3.resource("dynamodb", region_name=REGION).create_table(
            TableName="blackbox-incidents", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "incident_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "incident_id", "AttributeType": "S"}])
        iam = boto3.client("iam", region_name=REGION)
        user = iam.create_user(UserName="blackbox-target-user")["User"]["Arn"]
        role = iam.create_role(RoleName="blackbox-target-role", AssumeRolePolicyDocument="{}")["Role"]["Arn"]
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket="blackbox-test", CreateBucketConfiguration={"LocationConstraint": REGION})
        config = {"targets": {user, role}, "excluded": set(), "bucket": "blackbox-test", "region": REGION}
        calls = []
        for client in (iam, s3, table.meta.client):
            _record(client, calls)
        simulator = Mock(side_effect=tr.deny)
        monkeypatch.setattr(iam, "simulate_principal_policy", simulator)
        yield (table, iam, s3, config), calls, simulator


def _role_event(event_id):
    payload = tr.event(event_id)
    payload["detail"].update(eventName="PutRolePolicy", requestParameters={
        "roleName": "blackbox-target-role", "policyName": "x",
        "policyDocument": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})})
    return payload


def test_responder_calls_fit_inside_lambda_boundary(recorded):
    world, calls, simulator = recorded
    table, iam, *_ = world
    key = iam.create_access_key(UserName="blackbox-target-user")["AccessKey"]["AccessKeyId"]
    iam.put_role_policy(RoleName="blackbox-target-role", PolicyName="x", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    calls.clear()
    user_event = tr.event("event-user")
    user_event["detail"]["responseElements"] = {"accessKey": {"accessKeyId": key}}
    assert tr.run(world, user_event)["status"] == "VERIFIED_CONTAINED"
    assert tr.run(world, _role_event("event-role"))["status"] == "VERIFIED_CONTAINED"
    simulator.side_effect = lambda **_: {"EvaluationResults": []}
    with pytest.raises(tr.r.ContainmentVerificationError):
        tr.run(world, tr.event("event-retry"))
    assert table.get_item(Key={"incident_id": "event-retry"})["Item"]["status"] == "CONTAINMENT_FAILED"
    simulator.side_effect = tr.deny
    assert tr.run(world, tr.event("event-retry"))["status"] == "VERIFIED_CONTAINED"
    for call in simulator.call_args_list:
        calls.append(("iam:SimulatePrincipalPolicy", call.kwargs["PolicySourceArn"]))
    actions = {action for action, _ in calls}
    assert {"iam:PutUserPolicy", "iam:PutRolePolicy", "iam:UpdateAccessKey", "s3:PutObject",
            "dynamodb:PutItem", "dynamodb:UpdateItem", "iam:SimulatePrincipalPolicy"} <= actions
    denied = [c for c in calls if not allowed(LAMBDA_BOUNDARY, *c)]
    assert denied == []
    assert "BlackboxQuarantineDeny" in iam.list_role_policies(RoleName="blackbox-target-role")["PolicyNames"]
    assert iam.list_user_policies(UserName="blackbox-target-user")["PolicyNames"] == ["BlackboxQuarantineDeny"]


def test_read_api_query_fits_inside_lambda_boundary():
    assert allowed(LAMBDA_BOUNDARY, "dynamodb:Query", TABLE + "/index/GSI_Chronological")
    assert not allowed(LAMBDA_BOUNDARY, "dynamodb:Scan", TABLE)


def _identity_actions(resource_name):
    block = IAM_TF.split(f'resource "aws_iam_role_policy" "{resource_name}"', 1)[1].split("\nresource ", 1)[0]
    return set(re.findall(r'"([a-z0-9]+:[A-Za-z]+)"', block))


@pytest.mark.parametrize("name", ["responder", "read_api"])
def test_boundary_does_not_cut_any_terraform_identity_grant(name):
    granted = {a for s in LAMBDA_BOUNDARY["Statement"] for a in _list(s["Action"])}
    assert _identity_actions(name) <= granted


def test_lambda_boundary_cannot_reach_beyond_blackbox():
    for action, resource in [("iam:CreateUser", USER), ("iam:PutRolePolicy", RESPONDER_ROLE),
                             ("iam:PutUserPolicy", arn(ACCOUNT, "user/admin")), ("s3:GetObject", f"arn:aws:s3:::{BUCKET}/exports/x"),
                             ("secretsmanager:GetSecretValue", "*"), ("iam:PassRole", RESPONDER_ROLE)]:
        assert not allowed(LAMBDA_BOUNDARY, action, resource)
    for statement in LAMBDA_BOUNDARY["Statement"]:
        assert "*" not in _list(statement["Resource"]) and not any(a.endswith("*") for a in _list(statement["Action"]))


def test_canary_boundary_keeps_benchmark_semantics():
    assert decide(CANARY_BOUNDARY, "s3:GetObject", "*") == "explicitDeny"
    assert allowed(DEPLOYER, "iam:PutRolePolicy", ROLE, {"iam:PermissionsBoundary": CANARY_B})
    assert allowed(DEPLOYER, "iam:DeleteRolePolicy", ROLE, {"iam:PermissionsBoundary": CANARY_B})


def test_terraform_attaches_the_reviewed_boundaries():
    user = IAM_TF.split('resource "aws_iam_user" "target"', 1)[1].split("\nresource ", 1)[0]
    assert "permissions_boundary = data.aws_iam_policy.canary_user_boundary.arn" in user
    for role, data in [("responder", "lambda_boundary"), ("read_api", "lambda_boundary"), ("target", "canary_boundary"),
                       ("iam_event_relay", "lambda_boundary")]:
        block = IAM_TF.split(f'resource "aws_iam_role" "{role}"', 1)[1].split("\nresource ", 1)[0]
        assert f"permissions_boundary = data.aws_iam_policy.{data}.arn" in block
    assert IAM_TF.count("precondition") == 4


def test_deployer_requires_and_protects_boundaries():
    for role, good, bad in [(RESPONDER_ROLE, LAMBDA_B, CANARY_B), (READ_ROLE, LAMBDA_B, CANARY_B), (ROLE, CANARY_B, LAMBDA_B)]:
        for action in ("iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DeleteRole", "iam:PutRolePermissionsBoundary"):
            assert allowed(DEPLOYER, action, role, {"iam:PermissionsBoundary": good})
            assert not allowed(DEPLOYER, action, role, {"iam:PermissionsBoundary": bad})
            assert not allowed(DEPLOYER, action, role, {})
        assert decide(DEPLOYER, "iam:DeleteRolePermissionsBoundary", role) == "explicitDeny"
        assert decide(DEPLOYER, "iam:UpdateAssumeRolePolicy", role, {"iam:PermissionsBoundary": good}) == "explicitDeny"
        assert decide(DEPLOYER, "sts:AssumeRole", role) == "explicitDeny"
    for policy in (LAMBDA_B, CANARY_B, USER_B):
        assert allowed(DEPLOYER, "iam:GetPolicy", policy)
        for action in ("iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicy"):
            assert decide(DEPLOYER, action, policy) == "explicitDeny"
    assert not allowed(DEPLOYER, "iam:CreateRole", arn(ACCOUNT, "role/other"), {"iam:PermissionsBoundary": LAMBDA_B})
    assert not any(a == "iam:AttachRolePolicy" for s in DEPLOYER["Statement"] for a in _list(s["Action"]))


def test_responder_invoke_grant_is_owner_managed():
    for function in ("responder", "responder:alias"):
        for action in ("lambda:AddPermission", "lambda:RemovePermission"):
            assert decide(DEPLOYER, action, FUNCTION + function, {"lambda:Principal": "events.amazonaws.com"}) == "explicitDeny"
    eventbridge = (ROOT / "terraform/eventbridge.tf").read_text()
    assert 'resource "aws_lambda_permission"' not in eventbridge


def test_optional_function_url_permission_requires_public_url_context():
    assert not allowed(DEPLOYER, "lambda:AddPermission", FUNCTION + "read-api", {"lambda:Principal": "events.amazonaws.com"})
    url = {"lambda:Principal": "*", "lambda:FunctionUrlAuthType": "NONE"}
    assert allowed(OPTIONAL, "lambda:AddPermission", FUNCTION + "read-api:public-test", url)
    assert not allowed(OPTIONAL, "lambda:AddPermission", FUNCTION + "responder", url)
    assert not allowed(OPTIONAL, "lambda:AddPermission", FUNCTION + "read-api", {"lambda:Principal": "*"})


def test_budget_lifecycle_uses_modify_budget():
    budget = f"arn:aws:budgets::{ACCOUNT}:budget/blackbox-monthly-cost-watch"
    for action in ("budgets:ModifyBudget", "budgets:ViewBudget", "budgets:TagResource"):
        assert allowed(DEPLOYER, action, budget)
    assert not allowed(DEPLOYER, "budgets:ModifyBudget", f"arn:aws:budgets::{ACCOUNT}:budget/other")


BENCHMARK_CALLS = [
    ("iam:GetUser", USER), ("iam:GetRole", ROLE), ("iam:GetRole", RESPONDER_ROLE), ("iam:GetRolePolicy", RESPONDER_ROLE),
    ("iam:ListAccessKeys", USER), ("iam:CreateAccessKey", USER), ("iam:DeleteAccessKey", USER),
    ("iam:SimulatePrincipalPolicy", USER),
    ("iam:GetUserPolicy", USER), ("iam:GetRolePolicy", ROLE),
    ("iam:SimulatePrincipalPolicy", ROLE), ("lambda:GetFunctionConfiguration", FUNCTION + "responder"),
    ("lambda:GetFunctionConcurrency", FUNCTION + "read-api"), ("lambda:GetFunctionEventInvokeConfig", FUNCTION + "responder"),
    ("lambda:InvokeFunction", FUNCTION + "responder"),
    ("sqs:GetQueueUrl", f"arn:aws:sqs:{REGION}:{ACCOUNT}:blackbox-eventbridge-dlq"),
    ("sqs:GetQueueAttributes", f"arn:aws:sqs:{REGION}:{ACCOUNT}:blackbox-lambda-failure-dlq"),
    ("sqs:ReceiveMessage", f"arn:aws:sqs:{REGION}:{ACCOUNT}:blackbox-lambda-failure-dlq"),
    ("sqs:DeleteMessage", f"arn:aws:sqs:{REGION}:{ACCOUNT}:blackbox-eventbridge-dlq"),
    ("dynamodb:GetItem", TABLE), ("dynamodb:Scan", TABLE),
]


@pytest.mark.parametrize("action,resource", BENCHMARK_CALLS)
def test_benchmark_calls_still_allowed(action, resource):
    assert allowed(DEPLOYER, action, resource)


def test_benchmark_boundary_conditioned_and_admin_calls():
    canary = {"iam:PermissionsBoundary": CANARY_B}
    assert allowed(DEPLOYER, "iam:PutRolePolicy", ROLE, canary)
    assert allowed(DEPLOYER, "iam:DeleteRolePolicy", ROLE, canary)
    user = {"iam:PermissionsBoundary": USER_B}
    assert allowed(DEPLOYER, "iam:PutUserPolicy", USER, user)
    assert allowed(DEPLOYER, "iam:DeleteUserPolicy", USER, user)
    admin = {"iam:PolicyARN": ADMIN, **user}
    assert allowed(DEPLOYER, "iam:AttachUserPolicy", USER, admin)
    assert allowed(DEPLOYER, "iam:DetachUserPolicy", USER, admin)
    assert not allowed(DEPLOYER, "iam:AttachUserPolicy", USER, {"iam:PolicyARN": ADMIN})
    assert not allowed(DEPLOYER, "iam:AttachUserPolicy", arn(ACCOUNT, "user/other"), admin)
    assert decide(DEPLOYER, "iam:UpdateAccessKey", USER) == "explicitDeny"


def test_benchmark_source_uses_only_reviewed_operations():
    source = (ROOT / "scripts/benchmark.py").read_text()
    used = set(re.findall(r"\.(?:iam|lam|functions|sqs|events|table)\.([a-z_]+)\(", source))
    used |= set(re.findall(r"\b(?:iam|functions|sqs)\.([a-z_]+)\(", source))
    reviewed = {"get_user", "get_role", "get_user_policy", "get_role_policy", "list_access_keys", "create_access_key", "delete_access_key",
                "put_user_policy", "delete_user_policy", "put_role_policy", "delete_role_policy", "attach_user_policy",
                "detach_user_policy", "simulate_principal_policy", "get_function_configuration", "get_function_concurrency",
                "get_function_event_invoke_config", "invoke", "get_queue_url",
                "get_queue_attributes", "receive_message", "delete_message", "get_item", "scan",
                "get_caller_identity", "client", "resource", "Table"}
    assert used <= reviewed, used - reviewed


@pytest.mark.parametrize("principal,ok", [
    (arn(ACCOUNT, "role/managed/AccountFullAccessRole"), True),
    (arn(ACCOUNT, "role/AccountFullAccessRole"), False),
    (arn(ACCOUNT, "role/managed/AccountFullAccessRole2"), False),
    (arn(ACCOUNT, "role/managed/OtherRole"), False),
    (arn(ACCOUNT, "role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123abcd"), False),
    (arn(ACCOUNT, "user/managed/AccountFullAccessRole"), False),
    (arn(ACCOUNT, "root"), False),
    (arn("999999999999", "role/managed/AccountFullAccessRole"), False),
])
def test_trust_policy_allows_only_account_full_access_role(principal, ok):
    trust = json.loads(json.dumps(TRUST).replace("ACCOUNT_ID", ACCOUNT))
    context = {"aws:PrincipalArn": principal, "sts:RoleSessionName": "blackbox-deploy-1"}
    assert allowed(trust, "sts:AssumeRole", "*", context) is ok
    assert not allowed(trust, "sts:AssumeRole", "*", {**context, "sts:RoleSessionName": "other"})
    assert not allowed(trust, "sts:AssumeRole", "*", {"sts:RoleSessionName": "blackbox-deploy-1"})


def test_policy_sizes_fit_iam_limits():
    compact = lambda doc: len(json.dumps(doc, separators=(",", ":")).replace("ACCOUNT_ID", ACCOUNT))
    assert compact(DEPLOYER) <= 10240 and compact(OPTIONAL) <= 10240 and compact(TRUST) <= 2048
    assert all(compact(doc) <= 6144 for doc in (LAMBDA_BOUNDARY, CANARY_BOUNDARY, USER_BOUNDARY))


def test_deployer_requires_and_protects_canary_user_boundary():
    for action in ("iam:CreateUser", "iam:PutUserPermissionsBoundary"):
        assert allowed(DEPLOYER, action, USER, {"iam:PermissionsBoundary": USER_B})
        for wrong in ({"iam:PermissionsBoundary": CANARY_B}, {"iam:PermissionsBoundary": LAMBDA_B}, {}):
            assert decide(DEPLOYER, action, USER, wrong) == "explicitDeny"
        assert not allowed(DEPLOYER, action, arn(ACCOUNT, "user/other"), {"iam:PermissionsBoundary": USER_B})
    assert decide(DEPLOYER, "iam:DeleteUserPermissionsBoundary", USER, {"iam:PermissionsBoundary": USER_B}) == "explicitDeny"
    assert decide(DEPLOYER, "iam:PutUserPolicy", USER, {}) == "implicitDeny"


@pytest.mark.parametrize("action", ["s3:GetObject", "secretsmanager:GetSecretValue", "iam:CreateUser", "ec2:RunInstances",
                                    "iam:CreateAccessKey", "iam:AttachUserPolicy", "sts:AssumeRole", "organizations:LeaveOrganization"])
def test_administrator_access_grants_canary_user_nothing(action):
    assert decide(ADMIN_DOCUMENT, action, "*") == "allowed"
    assert effective([ADMIN_DOCUMENT], USER_BOUNDARY, action) == "explicitDeny"
    assert effective([ADMIN_DOCUMENT], USER_BOUNDARY, "sts:GetCallerIdentity") == "allowed"


ROLE_SESSION = f"arn:aws:sts::{ACCOUNT}:assumed-role/blackbox-target-role/test-session"


@pytest.mark.parametrize("principal,session,grantee,boundary,before", [
    (USER, None, USER, USER_BOUNDARY, "allowed"),
    (ROLE, ROLE_SESSION, ROLE, CANARY_BOUNDARY, "implicitDeny"),
    (ROLE, ROLE_SESSION, ROLE_SESSION, CANARY_BOUNDARY, "allowed"),
])
@pytest.mark.parametrize("action,resource", [
    ("s3:GetObject", f"arn:aws:s3:::{BUCKET}/forensics/test.json"),
    ("sqs:ReceiveMessage", f"arn:aws:sqs:{REGION}:{ACCOUNT}:blackbox-eventbridge-dlq"),
])
def test_resource_policy_cannot_bypass_explicit_canary_boundary(principal, session, grantee, boundary, before, action, resource):
    grant = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": grantee}, "Action": action, "Resource": resource}]}
    previous = {"Statement": [statement for statement in boundary["Statement"] if statement["Effect"] == "Allow"]}
    kwargs = {"principal": principal, "session": session, "resource_policies": [grant]}
    assert effective([], previous, action, resource, **kwargs) == before
    assert effective([], boundary, action, resource, **kwargs) == "explicitDeny"


def test_admin_attach_is_still_detected_and_contained_under_boundary(recorded):
    world, calls, simulator = recorded
    table, iam, *_ = world
    iam.attach_user_policy(UserName="blackbox-target-user", PolicyArn=ADMIN)

    def simulate(PolicySourceArn, ActionNames, ResourceArns=("*",), PermissionsBoundaryPolicyInputList=None):
        name = PolicySourceArn.rsplit("/", 1)[-1]
        documents = [ADMIN_DOCUMENT] + [iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"]
                                        for p in iam.list_user_policies(UserName=name)["PolicyNames"]]
        boundary = json.loads(PermissionsBoundaryPolicyInputList[0]) if PermissionsBoundaryPolicyInputList else USER_BOUNDARY
        return {"EvaluationResults": [{"EvalActionName": a, "EvalResourceName": ResourceArns[0],
                                       "EvalDecision": effective(documents, boundary, a, ResourceArns[0])}
                                      for a in ActionNames]}

    before = simulate(USER, ["s3:GetObject", "iam:CreateUser"])["EvaluationResults"]
    assert {r["EvalDecision"] for r in before} == {"explicitDeny"}
    unquarantined = simulate(USER, ["s3:GetObject", "iam:CreateUser"],
                             PermissionsBoundaryPolicyInputList=[tr.r.SIMULATION_BOUNDARY])["EvaluationResults"]
    assert {r["EvalDecision"] for r in unquarantined} == {"allowed"}
    simulator.side_effect = simulate
    calls.clear()
    payload = tr.event("event-admin")
    payload["detail"].update(eventName="AttachUserPolicy",
                             requestParameters={"userName": "blackbox-target-user", "policyArn": ADMIN})
    assert tr.run(world, payload)["status"] == "VERIFIED_CONTAINED"
    assert iam.list_user_policies(UserName="blackbox-target-user")["PolicyNames"] == ["BlackboxQuarantineDeny"]
    item = table.get_item(Key={"incident_id": "event-admin"})["Item"]
    assert item["status"] == "VERIFIED_CONTAINED" and item["evidence_sha256"]
    assert simulator.call_count == 4
    assert all(allowed(LAMBDA_BOUNDARY, *c) for c in calls)
