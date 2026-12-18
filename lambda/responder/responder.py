import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
from uuid import uuid4

import boto3
from botocore.exceptions import ClientError

if __package__:
    from . import policy_engine
else:
    import policy_engine


class LeaseLostError(RuntimeError):
    pass


class ContainmentVerificationError(RuntimeError):
    pass


LEASE_SECONDS = 90
QUARANTINE = "BlackboxQuarantineDeny"
QUARANTINE_DOCUMENT = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
SIMULATION_BOUNDARY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
IAM_EVENTS = {
    "CreateAccessKey": ("user", "userName"),
    "DeleteAccessKey": ("user", "userName"),
    "UpdateLoginProfile": ("user", "userName"),
    "PutUserPolicy": ("user", "userName"),
    "PutRolePolicy": ("role", "roleName"),
    "AttachUserPolicy": ("user", "userName"),
    "AttachRolePolicy": ("role", "roleName"),
}
COLD = True


def _now():
    return datetime.now(timezone.utc)


def _iso(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _error(exc, *codes):
    return isinstance(exc, ClientError) and exc.response["Error"]["Code"] in codes


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False, default=_encode)


def _encode(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError("Unsupported evidence value")


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise policy_engine.PolicyError("Duplicate JSON field")
        result[key] = value
    return result


def load_policy():
    with (Path(__file__).parent / "policies" / "containment_rules.json").open(encoding="utf-8") as handle:
        return policy_engine.validate(json.load(handle, object_pairs_hook=_unique_pairs))


def _dict(value):
    return value if isinstance(value, dict) else {}


def actor_arn(detail):
    identity = _dict(detail.get("userIdentity"))
    issuer = _dict(_dict(identity.get("sessionContext")).get("sessionIssuer"))
    raw = issuer.get("arn") or identity.get("arn") or ""
    if not isinstance(raw, str):
        return ""
    match = re.fullmatch(r"arn:([^:]+):sts::([0-9]{12}):assumed-role/(.+)/[^/]+", raw)
    return f"arn:{match[1]}:iam::{match[2]}:role/{match[3]}" if match else raw


def target_arn(detail, actor, targets):
    event = detail.get("eventName")
    source = detail.get("eventSource")
    params = _dict(detail.get("requestParameters"))
    if event == "ConsoleLogin" and source == "signin.amazonaws.com":
        return actor if actor in targets else None
    if event not in IAM_EVENTS or source != "iam.amazonaws.com":
        return None
    kind, field = IAM_EVENTS[event]
    candidates = {arn for arn in targets if f":{kind}/" in arn}
    name = params.get(field)
    if name is not None:
        return next((arn for arn in candidates if name == arn.rsplit("/", 1)[-1]), None)
    resources = detail.get("resources") or []
    if isinstance(resources, list):
        identified = {_dict(item).get("ARN") or _dict(item).get("arn") for item in resources if
                      isinstance(_dict(item).get("ARN") or _dict(item).get("arn"), str)}
        principals = {arn for arn in identified if f":{kind}/" in arn and policy_engine.PRINCIPAL.fullmatch(arn)}
        if principals:
            return next(iter(principals)) if len(principals) == 1 and principals <= candidates else None
    if event in {"CreateAccessKey", "DeleteAccessKey", "UpdateLoginProfile"} and actor in candidates:
        return actor
    return None


class Lease:
    def __init__(self, table, incident_id, clock):
        self.table = table
        self.key = {"incident_id": incident_id}
        self.owner = str(uuid4())
        self.clock = clock

    def acquire(self):
        now = self.clock()
        try:
            self.table.update_item(
                Key=self.key,
                ConditionExpression="#s IN (:received, :failed) OR (#s = :analyzing AND lease_expires_at <= :now)",
                UpdateExpression="SET #s = :analyzing, lease_owner = :owner, lease_expires_at = :expires, "
                                 "processing_started_at = :time, last_attempt_at = :time ADD attempt_count :one",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":received": "RECEIVED", ":failed": "CONTAINMENT_FAILED",
                                           ":analyzing": "ANALYZING", ":owner": self.owner,
                                           ":now": int(now.timestamp()), ":expires": int(now.timestamp()) + LEASE_SECONDS,
                                           ":time": _iso(now), ":one": 1},
            )
        except ClientError as exc:
            if _error(exc, "ConditionalCheckFailedException"):
                return False
            raise
        return True

    def update(self, **fields):
        names = {"#s": "status"}
        values = {":analyzing": "ANALYZING", ":owner": self.owner, ":now": int(self.clock().timestamp())}
        assignments = []
        for i, (name, value) in enumerate(fields.items()):
            names[f"#f{i}"] = name
            values[f":v{i}"] = value
            assignments.append(f"#f{i} = :v{i}")
        try:
            self.table.update_item(
                Key=self.key,
                ConditionExpression="#s = :analyzing AND lease_owner = :owner AND lease_expires_at > :now",
                UpdateExpression="SET " + ", ".join(assignments),
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
            )
        except ClientError as exc:
            if _error(exc, "ConditionalCheckFailedException"):
                raise LeaseLostError("Incident lease lost") from None
            raise

    def heartbeat(self):
        self.update(lease_expires_at=int(self.clock().timestamp()) + LEASE_SECONDS)


def _list(iam, operation, field, args):
    return [entry for page in iam.get_paginator(operation).paginate(**args) for entry in page[field]]


def posture(iam, arn):
    kind = "user" if ":user/" in arn else "role"
    args = {f"{kind.title()}Name": arn.rsplit("/", 1)[-1]}
    identity = getattr(iam, f"get_{kind}")(**args)[kind.title()]
    if identity["Arn"] != arn:
        raise ValueError("IAM identity does not match configured target")
    attached = _list(iam, f"list_attached_{kind}_policies", "AttachedPolicies", args)
    names = _list(iam, f"list_{kind}_policies", "PolicyNames", args)
    inline = {name: getattr(iam, f"get_{kind}_policy")(**args, PolicyName=name)["PolicyDocument"] for name in sorted(names)}
    result = {"identity": identity, "attached_policies": sorted(attached, key=lambda p: p["PolicyArn"]),
              "inline_policies": inline}
    if kind == "user":
        result["access_keys"] = sorted(_list(iam, "list_access_keys", "AccessKeyMetadata", args),
                                       key=lambda key: key["AccessKeyId"])
        result["mfa_devices"] = sorted(_list(iam, "list_mfa_devices", "MFADevices", args),
                                       key=lambda dev: dev["SerialNumber"])
    return result


def _privileged(detail, live, arn):
    event = detail["eventName"]
    params = _dict(detail.get("requestParameters"))
    if event.startswith("Attach"):
        partition = arn.split(":")[1]
        watched = {f"arn:{partition}:iam::aws:policy/{name}" for name in ("AdministratorAccess", "IAMFullAccess")}
        policy = params.get("policyArn")
        return policy in watched and any(item["PolicyArn"] == policy for item in live["attached_policies"])
    if event.startswith("Put"):
        document = live["inline_policies"].get(params.get("policyName"))
        if isinstance(document, str):
            document = json.loads(unquote(document), object_pairs_hook=_unique_pairs)
        return document is not None and policy_engine.grants_privilege(document)
    return False


def _evidence(s3, bucket, key, evidence):
    body = _json(evidence).encode("utf-8")
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json", IfNoneMatch="*")
    except ClientError as exc:
        if not _error(exc, "PreconditionFailed", "412"):
            raise
        with s3.get_object(Bucket=bucket, Key=key)["Body"] as stored:
            body = stored.read()
    return hashlib.sha256(body).hexdigest()


def verify(iam, arn, region, pause):
    partition, account = arn.split(":")[1:5:3]
    checks = {
        "s3:GetObject": f"arn:{partition}:s3:::blackbox-verification/object",
        "secretsmanager:GetSecretValue": f"arn:{partition}:secretsmanager:{region}:{account}:secret:blackbox-verification-AbC123",
        "iam:CreateUser": f"arn:{partition}:iam::{account}:user/blackbox-verification",
        "ec2:RunInstances": f"arn:{partition}:ec2:{region}:{account}:instance/i-00000000000000000",
    }
    for delay in (0, 1, 2, 4):
        if delay:
            pause(delay)
        name = arn.rsplit("/", 1)[-1]
        try:
            policy = (iam.get_user_policy(UserName=name, PolicyName=QUARANTINE) if ":user/" in arn else
                      iam.get_role_policy(RoleName=name, PolicyName=QUARANTINE))["PolicyDocument"]
            if isinstance(policy, str):
                policy = json.loads(unquote(policy), object_pairs_hook=_unique_pairs)
        except (ClientError, ValueError, KeyError):
            continue
        if policy != json.loads(QUARANTINE_DOCUMENT):
            continue
        for action, resource in checks.items():
            try:
                response = iam.simulate_principal_policy(
                    PolicySourceArn=arn, ActionNames=[action], ResourceArns=[resource],
                    PermissionsBoundaryPolicyInputList=[SIMULATION_BOUNDARY],
                )
            except ClientError:
                break
            results = response.get("EvaluationResults") or []
            if (response.get("IsTruncated") or len(results) != 1 or
                    any(results[0].get(key) != value for key, value in (
                        ("EvalActionName", action), ("EvalResourceName", resource), ("EvalDecision", "explicitDeny")
                    ))):
                break
        else:
            return
    raise ContainmentVerificationError("Could not verify the attached quarantine policy and all required explicit denies")


def respond(event, *, table, iam, s3, config, clock=_now, policy_loader=load_policy,
            pause=time.sleep, cold=False):
    detail = _dict(event.get("detail"))
    incident_id = detail.get("eventID")
    if not isinstance(incident_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", incident_id):
        raise ValueError("Missing or invalid CloudTrail eventID")
    actor = actor_arn(detail)
    if actor and actor in config["excluded"]:
        return {"status": "SKIPPED_SELF"}
    if detail.get("errorCode"):
        return {"status": "SKIPPED_SCOPE"}
    arn = target_arn(detail, actor, config["targets"])
    if (not arn or not policy_engine.PRINCIPAL.fullmatch(arn) or
            not arn.rsplit("/", 1)[-1].startswith("blackbox-target-")):
        return {"status": "SKIPPED_SCOPE"}
    now = clock()
    detected = _iso(now)
    event_time = policy_engine.timestamp(detail["eventTime"])
    event_name = detail["eventName"]
    item = {
        "incident_id": incident_id, "pk": "INCIDENT", "sk": f"{detected}#{incident_id}",
        "status": "RECEIVED", "detected_at": detected, "received_at": detected,
        "event_delivery_ms": max(0, int((now - event_time).total_seconds() * 1000)),
        "actor_arn": actor, "source_ip": detail.get("sourceIPAddress") or "",
        "user_agent": detail.get("userAgent") or "", "target_principal": arn, "api_event": event_name,
        "request_id": detail.get("requestID") or "", "cold_start": cold, "attempt_count": 0,
    }
    try:
        table.put_item(Item=item, ConditionExpression="attribute_not_exists(incident_id)")
    except ClientError as exc:
        if not _error(exc, "ConditionalCheckFailedException"):
            raise
        detail_item = table.get_item(Key={"incident_id": incident_id}, ConsistentRead=True).get("Item")
        if (not detail_item or detail_item.get("target_principal") != arn or
                detail_item.get("api_event") != event_name):
            raise ValueError("CloudTrail event conflicts with an existing incident") from None
        detected = detail_item["detected_at"]
    lease = Lease(table, incident_id, clock)
    if not lease.acquire():
        return {"status": "SKIPPED_DUPLICATE"}
    started = clock()
    try:
        policy = policy_engine.validate(policy_loader())
        lease.update(policy_version=policy["policy_version"], error_details="")
        live = posture(iam, arn)
        outcome = policy_engine.evaluate(
            policy, event=event_name, principal_arn=arn, detected_at=detected,
            no_mfa=_dict(detail.get("additionalEventData")).get("MFAUsed") == "No",
            privileged_policy=_privileged(detail, live, arn),
        )
        if not outcome["violation"]:
            lease.update(status="NO_VIOLATION", incident_summary=outcome["summary"])
            return {"status": "NO_VIOLATION"}
        key = f"forensics/{incident_id}.json"
        key_id = _dict(_dict(detail.get("responseElements")).get("accessKey")).get("accessKeyId")
        evidence = {
            "schema_version": 1, "captured_at": _iso(clock()), "detected_at": detected,
            "event_time": detail["eventTime"], "incident_id": incident_id, "event_name": event_name,
            "request_id": item["request_id"], "actor_arn": actor, "source_ip": item["source_ip"],
            "user_agent": item["user_agent"], "target_principal": arn, "posture": live,
            "policy_version": policy["policy_version"], "decision": outcome["summary"],
        }
        lease.heartbeat()
        digest = _evidence(s3, config["bucket"], key, evidence)
        lease.update(evidence_s3_key=key, evidence_sha256=digest, incident_summary=outcome["summary"])
        name = arn.rsplit("/", 1)[-1]
        if event_name == "CreateAccessKey" and isinstance(key_id, str) and key_id:
            lease.heartbeat()
            try:
                iam.update_access_key(UserName=name, AccessKeyId=key_id, Status="Inactive")
            except ClientError as exc:
                if not _error(exc, "NoSuchEntity", "NoSuchEntityException"):
                    raise
        lease.heartbeat()
        if ":user/" in arn:
            iam.put_user_policy(UserName=name, PolicyName=QUARANTINE, PolicyDocument=QUARANTINE_DOCUMENT)
        else:
            iam.put_role_policy(RoleName=name, PolicyName=QUARANTINE, PolicyDocument=QUARANTINE_DOCUMENT)
        verify(iam, arn, config["region"], pause)
        finished = clock()
        lease.update(status="VERIFIED_CONTAINED", contained_at=_iso(finished),
                     containment_exec_ms=max(0, int((finished - started).total_seconds() * 1000)),
                     total_latency_ms=max(0, int((finished - event_time).total_seconds() * 1000)))
        return {"status": "VERIFIED_CONTAINED"}
    except LeaseLostError:
        raise
    except Exception as exc:
        lease.update(status="CONTAINMENT_FAILED", error_details=type(exc).__name__)
        raise


def handler(event, context):
    global COLD
    cold, COLD = COLD, False
    config = {
        "targets": {os.environ["TARGET_USER_ARN"], os.environ["TARGET_ROLE_ARN"]},
        "excluded": {os.environ["RESPONDER_ROLE_ARN"], os.environ["READ_API_ROLE_ARN"],
                     *os.getenv("BREAK_GLASS_ARNS", "").split(",")},
        "bucket": os.environ["EVIDENCE_BUCKET"],
        "region": os.environ["AWS_REGION"],
    }
    return respond(event, table=boto3.resource("dynamodb").Table(os.environ["INCIDENTS_TABLE"]),
                   iam=boto3.client("iam"), s3=boto3.client("s3"), config=config, cold=cold)
