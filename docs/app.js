"use strict";

const byId = (id) => document.getElementById(id);
const sampleArn = "arn:aws:iam::000000000000:user/blackbox-target-demo";
const kinds = {
  access_key: ["CreateAccessKey"],
  no_mfa: ["ConsoleLogin"],
  privileged_policy: ["PutUserPolicy", "PutRolePolicy", "AttachUserPolicy", "AttachRolePolicy"]
};
const events = [...Object.values(kinds).flat(), "DeleteAccessKey", "UpdateLoginProfile"];
const presetPolicy = {
  policy_version: "1.0.0",
  precedence: "deny-overrides-allow",
  deny_rules: [
    {id: "DENY-UNAPPROVED-ACCESS-KEY", kind: "access_key", events: kinds.access_key, description: "New keys require an active exception."},
    {id: "DENY-NO-MFA-CONSOLE-LOGIN", kind: "no_mfa", events: kinds.no_mfa, description: "Reject console sign-ins without MFA."},
    {id: "DENY-PRIVILEGE-ESCALATION-WRITE", kind: "privileged_policy", events: kinds.privileged_policy, description: "Reject privileged grants."}
  ],
  exceptions: []
};
const mockException = {
  id: "SAMPLE-TEST-ONLY", principal_arn: sampleArn, allowed_events: [],
  justification: "Browser simulation only.", owner: "Demo owner", approved_by: "Not a real approval.",
  expires_at: "2030-01-02T00:00:00Z"
};
const presets = {
  key: ["CreateAccessKey", "iam.amazonaws.com", null, false],
  "no-mfa": ["ConsoleLogin", "signin.amazonaws.com", "No", true],
  exception: ["CreateAccessKey", "iam.amazonaws.com", null, true],
  mfa: ["ConsoleLogin", "signin.amazonaws.com", "Yes", false]
};
const arnPattern = /^arn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}:(?:user|role)\/(?:[\w+=,.@-]+\/)*blackbox-target-[\w+=,.@-]+$/;
const idPattern = /^[A-Z0-9][A-Z0-9_-]{0,79}$/;
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const nonempty = (value) => typeof value === "string" && value.length > 0 && value === value.trim();
const validList = (value, allowed) => Array.isArray(value) && value.length > 0 &&
  new Set(value).size === value.length && value.every((item) => allowed.includes(item));

function utc(value) {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(value)) {
    throw new Error("Use a UTC ISO-8601 timestamp.");
  }
  const time = new Date(value);
  if (Number.isNaN(time.getTime()) || time.toISOString().slice(0, 19) !== value.slice(0, 19)) {
    throw new Error("Use a valid UTC ISO-8601 timestamp.");
  }
  return time.getTime() * 1000 + Number((value.match(/\.(\d+)/)?.[1] || "").padEnd(6, "0").slice(3));
}

function validateMock(policy) {
  if (!isObject(policy) || !/^1\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(policy.policy_version) ||
      policy.precedence !== "deny-overrides-allow" || !Array.isArray(policy.deny_rules) ||
      !policy.deny_rules.length || !Array.isArray(policy.exceptions)) {
    throw new Error("Use a version 1 policy with deny-overrides-allow, deny rules, and an exceptions array.");
  }
  const seen = new Set();
  for (const entry of [...policy.deny_rules, ...policy.exceptions]) {
    if (!isObject(entry) || typeof entry.id !== "string" || !idPattern.test(entry.id) || seen.has(entry.id)) {
      throw new Error("Give every rule and exception a unique policy ID.");
    }
    seen.add(entry.id);
  }
  for (const rule of policy.deny_rules) {
    if (!Object.hasOwn(kinds, rule.kind) || !validList(rule.events, kinds[rule.kind]) || !nonempty(rule.description)) {
      throw new Error("Each deny rule needs a supported kind, matching events, and a description.");
    }
  }
  for (const item of policy.exceptions) {
    if (typeof item.principal_arn !== "string" || !arnPattern.test(item.principal_arn) ||
        !validList(item.allowed_events, events) || ![item.justification, item.owner, item.approved_by].every(nonempty) ||
        (Object.hasOwn(item, "ticket") && !nonempty(item.ticket))) {
      throw new Error("Each exception needs a canary IAM ARN, approved events, justification, owner, and approver.");
    }
    if (Object.hasOwn(item, "expires_at")) utc(item.expires_at);
  }
}

function simulate(detail, policy) {
  validateMock(policy);
  if (!isObject(detail) || !events.includes(detail.eventName)) throw new Error("Select a supported CloudTrail event name.");
  const {eventName, eventSource, userIdentity, requestParameters} = detail;
  const now = utc(detail.eventTime);
  const kind = eventName.endsWith("RolePolicy") ? "role" : "user";
  let target = detail.targetPrincipalArn;
  if (eventName === "ConsoleLogin") target = userIdentity?.arn;
  else if (requestParameters?.[kind + "Name"] !== undefined &&
           requestParameters[kind + "Name"] !== target?.split("/").at(-1)) target = undefined;
  if (detail.errorCode || typeof target !== "string" || !arnPattern.test(target) ||
      eventSource !== (eventName === "ConsoleLogin" ? "signin.amazonaws.com" : "iam.amazonaws.com") ||
      !target.includes(":" + kind + "/")) {
    return ["Outside monitored scope", "The mock event is failed or it does not identify a monitored IAM canary.", "allow"];
  }
  const active = policy.exceptions.filter((item) => item.principal_arn === target &&
    item.allowed_events.includes(eventName) && (!Object.hasOwn(item, "expires_at") || utc(item.expires_at) > now))
    .map((item) => item.id).sort();
  const facts = {
    access_key: active.length === 0,
    no_mfa: detail.additionalEventData?.MFAUsed === "No",
    privileged_policy: detail.mockLivePostureShowsPrivilegedGrant === true
  };
  const matches = policy.deny_rules.filter((rule) => rule.events.includes(eventName) && facts[rule.kind])
    .map((rule) => rule.id).sort();
  if (matches.length) {
    const override = active.length ? " Override: " + active.join(", ") + "." : "";
    return ["SIMULATED / QUARANTINE", matches.join(", ") + " matched." + override +
      " The responder would capture evidence before quarantine and then check for explicit denies.", "deny"];
  }
  const reason = active.length ? "Active exception: " + active.join(", ") + "." : "No containment rule matched.";
  return ["SIMULATED / NO VIOLATION", reason + " No IAM changes would be made.", "allow"];
}

const buttons = [...document.querySelectorAll("[data-preset]")];
function renderVerdict() {
  const state = byId("verdict-state");
  const detail = byId("verdict-detail");
  let result;
  try {
    result = simulate(JSON.parse(byId("event-json").value), JSON.parse(byId("policy-json").value));
  } catch (error) {
    result = ["SIMULATED / INVALID INPUT", error instanceof SyntaxError ? "Correct the JSON syntax and try again." : error.message, "error"];
  }
  [state.textContent, detail.textContent, state.parentElement.dataset.tone] = result;
}

function loadPreset(key, evaluate) {
  const [eventName, eventSource, mfa, exception] = presets[key];
  const detail = {eventName, eventSource, eventTime: "2030-01-01T12:00:00Z"};
  if (mfa) {
    detail.userIdentity = {arn: sampleArn};
    detail.additionalEventData = {MFAUsed: mfa};
  } else {
    detail.requestParameters = {userName: "blackbox-target-demo"};
    detail.targetPrincipalArn = sampleArn;
  }
  byId("event-json").value = JSON.stringify(detail, null, 2);
  const exceptions = exception ? [{...mockException, allowed_events: [eventName]}] : [];
  byId("policy-json").value = JSON.stringify({...presetPolicy, exceptions}, null, 2);
  for (const button of buttons) button.setAttribute("aria-pressed", String(button.dataset.preset === key));
  if (evaluate) renderVerdict();
}

function text(tag, value, className) {
  const element = document.createElement(tag);
  element.textContent = value;
  if (className) element.className = className;
  return element;
}

function renderSnapshot(data) {
  const time = byId("snapshot-time");
  time.textContent = data.captured_at ? "Captured at " + data.captured_at : "Capture time: no AWS export yet.";
  const rows = Array.isArray(data.incidents) ? data.incidents.slice(0, 20) : [];
  const list = byId("incidents");
  if (!rows.length) list.append(text("p", "No published incident records.", "subtle"));
  for (const incident of rows.filter(isObject)) {
    const row = document.createElement("article");
    row.className = "incident";
    row.append(text("h3", incident.status || "Status unavailable"));
    for (const [field, label] of Object.entries({
      api_event: "API event", detected_at: "Detected", contained_at: "Contained", incident_summary: "Summary",
      incident_id: "Incident", policy_version: "Policy", evidence_sha256: "Evidence SHA-256", total_latency_ms: "Latency (ms)"
    })) {
      if (typeof incident[field] === "string" || typeof incident[field] === "number") {
        row.append(text("p", label + ": " + incident[field]));
      }
    }
    list.append(row);
  }
}

function renderBenchmark(data) {
  const n = Number.isSafeInteger(data.n) && data.n > 0 ? data.n : 0;
  byId("benchmark-status").textContent = n ? "PUBLISHED MEASUREMENTS" : "NO MEASUREMENTS";
  byId("benchmark-note").textContent = n ? "Published sample: " + n + (data.captured_at ? " · " + data.captured_at : "") :
    "No benchmark measurements have been published (n = 0).";
  if (!n || !isObject(data.stages)) return;
  for (const [name, stage] of Object.entries(data.stages)) {
    if (!isObject(stage)) continue;
    for (const field of ["p50", "p95"]) {
      if (!Number.isFinite(stage[field]) || stage[field] < 0) continue;
      const card = text("div", name + " / " + field, "metric");
      card.append(text("strong", stage[field] + " ms"));
      byId("metrics").append(card);
    }
  }
}

async function readArtifact(url, render, onError) {
  try {
    const response = await fetch(url, {mode: "same-origin", redirect: "error"});
    if (!response.ok) throw new Error("Artifact unavailable");
    render(await response.json());
  } catch {
    onError();
  }
}

for (const button of buttons) button.addEventListener("click", () => loadPreset(button.dataset.preset, true));
byId("simulator").addEventListener("submit", (event) => {
  event.preventDefault();
  renderVerdict();
});
loadPreset("key", false);
readArtifact(artifacts.incidents, renderSnapshot, () => {
  byId("snapshot-time").textContent = "The committed snapshot could not be read.";
});
readArtifact(artifacts.benchmark, renderBenchmark, () => {
  byId("benchmark-status").textContent = "ARTIFACT UNAVAILABLE";
  byId("benchmark-note").textContent = "The committed measurements could not be read.";
});
