import re
from datetime import datetime


class PolicyError(ValueError):
    pass


PRINCIPAL = re.compile(r"arn:(aws(?:-[a-z0-9-]+)?):iam::([0-9]{12}):(user|role)/((?:[\w+=,.@-]+/)*[\w+=,.@-]{1,64})", re.ASCII)
EVENTS = {
    "access_key": {"CreateAccessKey"},
    "no_mfa": {"ConsoleLogin"},
    "privileged_policy": {"PutUserPolicy", "PutRolePolicy", "AttachUserPolicy", "AttachRolePolicy"},
}
ALLOWED_EVENTS = set().union(*EVENTS.values(), {"UpdateLoginProfile", "DeleteAccessKey"})
ID = re.compile(r"[A-Z0-9][A-Z0-9_-]{0,79}")


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value
    ):
        raise PolicyError("Expected a UTC timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PolicyError("Invalid UTC timestamp") from exc


def _events(value, permitted):
    return (isinstance(value, list) and bool(value) and
            all(isinstance(item, str) and item in permitted for item in value) and
            len(value) == len(set(value)))


def _text(value):
    return isinstance(value, str) and bool(value) and value == value.strip() and value.isprintable()


def validate(policy):
    if not isinstance(policy, dict) or set(policy) != {"policy_version", "precedence", "deny_rules", "exceptions"}:
        raise PolicyError("Unexpected policy fields")
    version = policy["policy_version"]
    if not isinstance(version, str) or not re.fullmatch(r"1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
        raise PolicyError("Unsupported policy version")
    if policy["precedence"] != "deny-overrides-allow":
        raise PolicyError("Unsupported precedence")
    if not isinstance(policy["deny_rules"], list) or not policy["deny_rules"] or not isinstance(policy["exceptions"], list):
        raise PolicyError("Invalid rule or exception list")

    ids = set()
    for rule in policy["deny_rules"]:
        if not isinstance(rule, dict) or set(rule) != {"id", "kind", "events", "description"}:
            raise PolicyError("Invalid rule fields")
        kind = rule["kind"]
        if (not isinstance(kind, str) or kind not in EVENTS or not _events(rule["events"], EVENTS[kind])
                or not _text(rule["description"])):
            raise PolicyError("Invalid rule matcher")
        _unique_id(rule["id"], ids)

    required = {"id", "principal_arn", "allowed_events", "justification", "owner", "approved_by"}
    for exception in policy["exceptions"]:
        if not isinstance(exception, dict) or not required <= exception.keys() <= required | {"ticket", "expires_at"}:
            raise PolicyError("Invalid exception fields")
        arn = exception["principal_arn"]
        if (not isinstance(arn, str) or not PRINCIPAL.fullmatch(arn) or
                not arn.rsplit("/", 1)[1].startswith("blackbox-target-") or
                not _events(exception["allowed_events"], ALLOWED_EVENTS) or
                not all(_text(exception[key]) for key in ("justification", "owner", "approved_by"))):
            raise PolicyError("Invalid exception")
        if "ticket" in exception and not _text(exception["ticket"]):
            raise PolicyError("Invalid ticket")
        if "expires_at" in exception:
            timestamp(exception["expires_at"])
        _unique_id(exception["id"], ids)
    return policy


def _unique_id(value, seen):
    if not isinstance(value, str) or not ID.fullmatch(value) or value in seen:
        raise PolicyError("Invalid or duplicate identifier")
    seen.add(value)


def _action_match(pattern, action):
    regex = re.escape(pattern.lower()).replace(r"\*", ".*").replace(r"\?", ".")
    return bool(re.fullmatch(regex, action))


def grants_privilege(document):
    statements = document["Statement"]
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise PolicyError("Missing IAM policy statements")
    for statement in statements:
        if statement["Effect"] != "Allow":
            continue
        actions = statement.get("Action", statement.get("NotAction"))
        actions = [actions] if isinstance(actions, str) else actions
        resources = statement.get("Resource", [])
        resources = [resources] if isinstance(resources, str) else resources
        if (not isinstance(actions, list) or not all(isinstance(a, str) for a in actions) or
                not isinstance(resources, list) or not all(isinstance(r, str) for r in resources)):
            raise PolicyError("Invalid IAM policy statement")
        if "NotAction" in statement:
            if "*" in resources and any(
                not any(_action_match(a, privileged) for a in actions)
                for privileged in ("iam:passrole", "sts:assumerole")
            ):
                return True
            continue
        if any(_action_match(a, "iam:*") for a in actions):
            return True
        if "*" in resources and any(
            _action_match(a, privileged) for a in actions for privileged in ("iam:passrole", "sts:assumerole")
        ):
            return True
    return False


def evaluate(policy, *, event, principal_arn, detected_at, no_mfa=False, privileged_policy=False):
    validate(policy)
    now = timestamp(detected_at)
    exception_ids = sorted(
        item["id"] for item in policy["exceptions"]
        if item["principal_arn"] == principal_arn and event in item["allowed_events"]
        and ("expires_at" not in item or timestamp(item["expires_at"]) > now)
    )
    matches = {
        "access_key": ":user/" in principal_arn and not exception_ids,
        "no_mfa": no_mfa,
        "privileged_policy": privileged_policy,
    }
    rule_ids = sorted(rule["id"] for rule in policy["deny_rules"] if event in rule["events"] and matches[rule["kind"]])
    if rule_ids:
        summary = "Rule matched: " + ", ".join(rule_ids)
        if exception_ids:
            summary += "; overridden exception: " + ", ".join(exception_ids)
    elif exception_ids:
        summary = "Active exception: " + ", ".join(exception_ids)
    else:
        summary = "No containment rule matched."
    return {"violation": bool(rule_ids), "summary": summary}
