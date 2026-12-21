# Project Blackbox v!

**Policy-driven AWS identity breach containment and forensic capture.** A small,
single-account portfolio prototype that separates the actor who made an IAM
change from the canary that was changed. It captures evidence before mutating
IAM and asks the IAM policy simulator to verify the quarantine.

**Current status: locally verified, not deployed or exercised in AWS.** The
portfolio dashboard has no real incidents or benchmark measurements yet. It is
static and does not need AWS infrastructure. After any authorized Free-plan
exercise and teardown, use the portfolio wording **“AWS-backed system exercised
during the Free period; AWS resources removed before expiry; GitHub Pages
continues to show the last sanitized snapshot”** only when those milestones are
actually complete.

## Architecture

```mermaid
flowchart LR
    IAM[Canary IAM write or console sign-in] --> CT[CloudTrail]
    CT --> S3[Private S3: CloudTrail and forensics]
    CT -. regional event .-> EB[Stockholm default EventBridge bus]
    CT -. global IAM event .-> Relay[Optional Virginia IAM event relay]
    Relay -. enabled and SCP-approved only .-> EB
    EB --> R[Responder Lambda]
    EB --> EDLQ[EventBridge delivery DLQ]
    R --> LDLQ[Lambda async failure DLQ]
    R --> S3
    R --> DDB[DynamoDB: leased state machine]
    R --> SIM[IAM posture, quarantine, policy simulation]
    DDB --> GSI[Public-field chronological index]
    GSI --> API[GET-only read Lambda; public test URL off by default]
    GSI --> CLI[Operator snapshot export]
    CLI --> Pages[GitHub Pages: committed JSON only]
```

The trail is management-write only, with file integrity validation and global
service logging. Storage has TLS-only access, bucket-owner enforcement, versioning,
SSE-S3 and public access blocks. It expires objects after seven days, old
versions after one day, and incomplete multipart uploads after one day. No
evidence object, bucket key, or raw event is included in the public export.
CloudWatch log retention is seven days; the two encrypted terminal queues have
fourteen-day retention.

**Regional delivery is a deployment gate, not a proven capability.** Terraform
defaults to Stockholm (`eu-north-1`), the only approved region for this account.
[CloudTrail records IAM global-service events in `us-east-1`](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html#cloudtrail-concepts-global-service-events).
A multi-region trail lets those events appear in the S3 archive, but that does
not forward them to the Stockholm default EventBridge bus. The optional
`enable_iam_event_relay` flag (default `false`) provisions a `us-east-1`
default-bus rule and forwards only the matched, successful canary IAM writes
to this account's `eu-north-1` default bus. The role can publish only to
that bus. The relay does not forward console sign-ins, whose origin region
can vary, or route relay delivery failures to the Stockholm DLQ. Monitor the
relay separately from downstream delivery in any authorized evaluation.
**The Stockholm-only SCP may block the source rule and target. Keep the
flag disabled and treat automatic IAM delivery as blocked unless the account
owner confirms both the SCP permits the relay and the Free plan covers it.**

## Repository layout

| Path | Responsibility |
| --- | --- |
| `policies/containment_rules.json` | Versioned containment rules and expired synthetic test exception |
| `lambda/responder/` | Policy validation, private evidence capture, lease fencing, containment and verification |
| `lambda/read_api/` | GET-only chronological index reader and shared public serializer |
| `terraform/` | Canary identities, trail, S3, EventBridge, functions, queues, index, IAM policies and budget |
| `scripts/benchmark.py` | Confirmed live canary suite (quick/full), read-only preflight, snapshot export, offline metrics |
| `docs/` | Static UI, browser-only policy playground and public JSON artifacts |
| `tests/`, `.github/workflows/security.yml` | Local/mocked tests and credential-free security workflow |

## Policy and principal resolution

The responder loads its policy from `policies/containment_rules.json` **inside
its ZIP**, never from the network. The version 1 validator rejects malformed
structures, unknown rule kinds, duplicate JSON fields and IDs, invalid ARN or
event formats, and non-UTC/invalid exception expiry. Exception records require
a principal, allowed events, justification, owner and approver; ticket and expiry
are optional. At `expires_at <= detected_at` an exception no longer applies.
The checked-in sample is synthetic, expired, and not an authorization.

Rules cover unapproved canary access-key creation, canary console sign-in with
`MFAUsed == "No"`, and especially broad inline permission writes or the AWS
`AdministratorAccess`/`IAMFullAccess` managed policy attachments. A key rule
is explicitly written to match only **unapproved** creation, so an active key
exception prevents that rule from matching. After matching, deny takes
precedence: other matching denies are never bypassed by an exception, and
overridden exception IDs appear in public incident summaries. An otherwise
unmatched action means no rule matched, not “safe for production.”

The actor comes from the session issuer ARN or falls back to the identity ARN.
Assumed-role actor ARNs are normalized to IAM role ARNs where the issuer is
absent. The two Lambda roles and explicitly configured break-glass actors
return `SKIPPED_SELF` without writes. The target instead comes from event-specific
`userName`/`roleName` parameters or resource ARNs. For a console sign-in the
user is the target; self-directed IAM events without a named target can use
the matching canary identity. Both the configured exact canary ARNs and the
`blackbox-target-` prefix are required. Neither function provisions canary
credentials and the role has no baseline permissions.

## Responder and recovery

1. An accepted CloudTrail `eventID` is the incident ID; missing IDs fail rather
   than inventing one. A conditional DynamoDB put creates `RECEIVED`.
2. A conditional claim enters `ANALYZING`, records a UUID lease owner and a
   90-second lease, and increments `attempt_count`. Failed work and expired
   analysis can be reclaimed. Terminal successes, no-violation decisions, and
   active leases return `SKIPPED_DUPLICATE`. Updates and heartbeats are fenced
   by owner, status and unexpired lease.
3. Read live IAM posture: attached and inline policies, the user/role itself,
   and access-key metadata and MFA devices for users. Invalid policy leaves IAM
   unchanged and raises after recording `CONTAINMENT_FAILED` when possible.
4. On violation, write canonical UTF-8 JSON to
   `forensics/<incident_id>.json`. Fields include schema version, incident and
   request IDs, event/decision metadata, capture and detection times, and the
   pre-change live posture. Do not capture raw CloudTrail response payloads or
   credential material. Store SHA-256 over the bytes actually stored. A
   conditional S3 create preserves the first capture across retries; the
   responder has read access to this prefix for reuse after interruption.
5. Renew the lease immediately before each mutation. Deactivate an identified
   newly created key when present; an already absent key needs no action.
   Set the canary’s `BlackboxQuarantineDeny` inline deny-all policy. A lost
   fence raises `LeaseLostError` without another IAM mutation.
6. Read back the named `BlackboxQuarantineDeny` inline policy and require the
   exact deny-all document. Retry simulation for `s3:GetObject`,
   `secretsmanager:GetSecretValue`, `iam:CreateUser` and `ec2:RunInstances`
   on representative ARNs. The simulator uses an allow-all boundary override
   **only for the simulation** so the standing boundary cannot supply the deny.
   A missing or wrong quarantine policy, API error, incomplete result, implicit
   deny, or allow cannot yield `VERIFIED_CONTAINED`. On exhaustion, persist
   `CONTAINMENT_FAILED` and raise `ContainmentVerificationError`.

If a canary must be recovered, confirm the exact account and target ARN, preserve
the incident and evidence digest, have the operator independently remediate the
original risky change, and verify the canary’s posture. Then remove only inline
policy `BlackboxQuarantineDeny` from that canary, e.g.
`aws iam delete-user-policy --user-name blackbox-target-user --policy-name BlackboxQuarantineDeny --profile "$PROFILE"`
(or `delete-role-policy --role-name blackbox-target-role`). This is a live IAM
mutation; execute it only with explicit operator approval. Do not reactivate a
neutralized access key as a recovery step. The quarantine is a policy denial,
not general credential revocation; no `aws:TokenIssueTime` condition is used.

## Read API, snapshot export and publishing

The read Lambda accepts GET only. `limit` defaults to 20, clamps integer values
to 1–20, and rejects non-integers. It queries descending by
`detected_at#incident_id` in `GSI_Chronological`. DynamoDB projects the
`incident_id` table key automatically, so the INCLUDE list contains only the
remaining public attributes. The handler and export use the same whitelist;
neither exposes internal keys, actor, source IP, user agent, target, evidence
objects, error details or credentials. The API role has `dynamodb:Query` on the
index ARN only (plus its own logging permissions).

The optional Function URL is disabled by default. Only for explicitly authorized
temporary testing, set `enable_read_api_function_url = true` and retrieve
`read_api_function_url` from Terraform. It uses the dedicated `public-test`
alias, `AuthType = "NONE"`, and GET-only CORS for `github_pages_origin`.
The pinned AWS provider adds both `lambda:InvokeFunctionUrl` (conditioned on
auth type `NONE`) and `lambda:InvokeFunction` (conditioned on invocation via
Function URL). The handler still rejects non-GET requests. Anyone holding the
URL can invoke it: CORS is not authorization and does not control spend.
Do not put the endpoint in the static dashboard or commit it. Disable the
flag after testing to remove the URL and its dedicated alias. Both functions default
to unreserved concurrency (`-1`) so they can work under the account’s ten-slot
quota. Unreserved concurrency is neither isolation nor a cost control; contention
can throttle the responder or cause retries. In this account there may be no
capacity to reserve without a quota change; do not change quotas to run this.

The dashboard only requests `incidents_snapshot.json` and
`benchmark_results.json` from its own origin. The committed empty artifacts
accurately report “no AWS export” and `n = 0`. The browser playground’s
editable examples are mock data, separate from the incident feed, and cannot
act on IAM. It uses simplified mock live-posture facts for privileged-policy
scenarios rather than querying AWS.

After the operator independently approves a **live read** and verifies their
profile/account/region, export without generating events or changing anything in AWS:

```sh
python scripts/benchmark.py --export-only --confirm --profile my-profile
# The region defaults to eu-north-1; --region is available for authorized accounts.
git diff -- docs/incidents_snapshot.json
```

The command queries the index directly and writes a local snapshot of up to
20 sanitized records with its capture time. It does not invoke Lambda, run
containment scenarios, collect credentials from arguments, or publish. Review
even whitelisted data before committing. Configure GitHub Pages to serve
`main` / `docs`; publication is a separate Git commit and does not require
AWS. The last committed export stays available after teardown.

## Cost guardrails and Free-plan preflight

**No deployment or live test is authorized in this turn.** This stack is
not a promise of zero spend. Before ever applying it, the operator must:

1. In AWS Billing, manually confirm the plan is **Free** (not Paid), record the
   exact expiry and remaining credits, and confirm that the account will not
   be upgraded or billed to run the project. The expected expiry is the end of
   May 2027; use Billing’s exact timestamp, not an assumption.
2. Check eligibility, available quotas and free usage for IAM/STS, one CloudTrail
   management trail (avoid duplicate management-event copies), private
   versioned S3, default EventBridge delivery/retries, both Lambdas and log
   groups, on-demand DynamoDB and its GSI, both SQS queues, and AWS Budgets.
   Include storage, write/read requests, ingress/egress, retry amplification
   and other workloads drawing from the same credits. Stop if eligibility or
   no-spend operation is unclear, or the account requires a plan upgrade.
3. Validate regional event routing with the account owner. Leave the Virginia
   relay disabled unless the applicable SCP permits it and inter-region
   forwarding is confirmed eligible for no-spend operation. Otherwise the
   Stockholm/IAM global-event mismatch remains a deployment blocker.
   Check the intended account and exact canary/resource names and confirm no
   pre-existing resources will be replaced. Use the existing local CLI
   credential chain only; never write credentials to a repo, state parameters,
   fixtures, logs, CI or `.tfvars`.
4. Configure the alert email. The $0.50 actual and $0.50 forecasted notifications
   are **alerts, not caps**; delays and consumption can occur before they fire.
   Monitor Billing and credits independently; stop evaluation on unexpected
   usage. No EC2, NAT, VPC endpoints, customer-managed KMS, GuardDuty,
   CloudTrail Insights, SNS, CloudWatch Alarms or external paid systems.
5. Schedule final export and teardown **at least one week before the exact
   Free-plan expiry**. Keep the deployed period short; do not depend on account
   closure to clean anything up.

Only after those gates and separate explicit deployment authorization: use a
local existing profile, set `TF_VAR_budget_alert_email` and
`TF_VAR_aws_region=eu-north-1`, inspect the caller identity
(`aws sts get-caller-identity --profile "$PROFILE"`), initialize Terraform and
review a saved `terraform -chdir=terraform plan -out=blackbox.tfplan`. Apply
only that reviewed plan under fresh authorization. Keep local state and plans
private. This repository does not attempt these steps in CI.

### Owner-managed EventBridge invoke permission

After an authorized apply, the account owner installs the responder grant from
their own profile, before testing delivery. The deployer cannot add or remove
permissions on the responder, including aliases and versions. Terraform does
not manage this grant: `lambda:Principal` can constrain the service principal,
but is not a source restriction and `AddPermission` has no
`lambda:SourceArn` IAM condition key.

```sh
RULE_ARN="$(terraform -chdir=terraform output -raw eventbridge_rule_arn)"
ACCOUNT_ID="$(aws sts get-caller-identity --profile "$OWNER_PROFILE" --query Account --output text)"
test "$RULE_ARN" = "arn:aws:events:eu-north-1:${ACCOUNT_ID}:rule/blackbox-identity-writes" &&
  aws lambda add-permission --profile "$OWNER_PROFILE" --region eu-north-1 \
    --function-name blackbox-responder --statement-id AllowBlackboxEventBridge \
    --action lambda:InvokeFunction --principal events.amazonaws.com \
    --source-arn "$RULE_ARN" --source-account "$ACCOUNT_ID"
```

Verify the responder's policy has both source conditions and no broader
EventBridge grant before running benchmarks. If an older Terraform state
already tracks `aws_lambda_permission.events`, have the owner migrate the
grant and verify its scope before the next deployer apply; do not authorize a
deployer plan that tries to remove the old statement. Reinstall the grant after
replacing the responder function.

## DLQ inspection and replay

EventBridge retries failed delivery up to three times over 15 minutes. Its DLQ
indicates the event could not reach Lambda. Lambda’s separate async destination
receives an invocation record after handler retries are exhausted; inspect
`requestPayload` and status before treating one as retryable. Use an approved
operator profile to inspect the stated queue with `aws sqs receive-message`
and message attributes; do not paste bodies into logs, Git or public artifacts.
Receiving messages temporarily hides them, so coordinate first. Diagnose
resource policy/routing problems for delivery failures and policy, IAM,
evidence write, fencing or simulation issues for handler failures.

With explicit replay authorization, first confirm the original payload is an
authentic in-scope canary event with its original `eventID`. Locate the
incident, check its status and lease, then replay the unchanged original event
through an authorized operator invocation. Never fabricate a missing ID,
reuse a different event’s ID, bypass an active lease, or redrive a
non-canary event. Verify the incident and queue outcome before acknowledging
or deleting the message. Terminal incidents remain duplicates, not new runs.

## Benchmark methodology and safety

No live benchmark has been run yet. `scripts/benchmark.py` ships the live
canary suite, the read-only preflight, snapshot export and offline metrics.
Every live action refuses to start without `--confirm` and an exact
`--expected-account`, and only runs in `eu-north-1`.

```sh
# Live reads only: verify account, region, canaries, functions, DLQs.
python scripts/benchmark.py --preflight-only --confirm --expected-account 111122223333 --profile my-profile
# Live canary suite: 5 functional scenarios plus infrastructure assertions.
python scripts/benchmark.py --mode quick --confirm --expected-account 111122223333 --profile my-profile
# Practice run of the intensive suite with a smaller containment loop.
python scripts/benchmark.py --mode full --iterations 5 --confirm --expected-account 111122223333 --profile my-profile
# Automated full suite: 100 containments, 15 policy edges, 10 duplicates, 5 failure injections.
python scripts/benchmark.py --mode full --confirm --expected-account 111122223333 --profile my-profile --report run.json
# Completely local: aggregate measurements already recorded by the operator.
python scripts/benchmark.py --metrics-from recorded-timings.json
```

**Safety checks before any write.** The suite first runs the preflight:
caller account and partition, region, exact ARNs of `blackbox-target-user`
and `blackbox-target-role`, responder function ARN and canary environment,
default unreserved concurrency on both functions, both DLQs' ARN, 14-day
retention and SSE-SQS, and the responder's asynchronous retry (2) / max age
(900 s) / failure destination. It then reads the responder's inline policy and
refuses to continue unless every IAM write permission names only the two
canaries. It prints the account, region, canary ARNs and resource names it
verified.

**Separation of roles.** `EventGenerator` performs the only writes, and only
against the two canaries: create an access key, put a test inline policy
(`BlackboxBenchmarkTest`), or attach `AdministratorAccess` to the canary
user. Secret access keys are discarded immediately and never printed.
Between every scenario `reset()` deletes canary access keys, test policies,
the admin attachment and `BlackboxQuarantineDeny`, then waits for IAM
propagation. `Measurer` only reads: it polls DynamoDB for the incident
correlated by CloudTrail `requestID` (or `eventID` for synthetic events),
uses the responder's quarantine readback and simulation checks, and drains
matching DLQ messages.

**Quick mode** runs three violations (unapproved access key, wildcard role
inline policy, admin managed policy on the user) expecting
`VERIFIED_CONTAINED` plus independent quarantine verification, and two allowed changes
(scoped user and role inline policies) expecting `NO_VIOLATION`. The packaged
policy has no active exception, so the allowed cases exercise the no-match
path; the exception path is covered by local tests and the playground.

**Full mode** adds `--iterations` sequential real containments (default 100),
15 policy edge cases delivered as synthetic CloudTrail events by synchronous
invoke (MFA/no-MFA sign-ins, name/self-service/resource-based key targets,
ambiguous and non-canary targets, errored calls, the responder as actor,
unmonitored events and sources, a non-live admin attach), 10 duplicate tests
(the second delivery must be `SKIPPED_DUPLICATE` with `attempt_count == 1`),
and 5 asynchronous events without `eventID` must reach
`blackbox-lambda-failure-dlq` (`--failures` controls their count).
`--dlq-timeout` defaults to 1200 s. The separate five-case EventBridge
delivery-loss check is marked **not run** in full-mode output because the
deployer cannot remove or restore the owner-managed permission.

For that check, the owner schedules an authorized maintenance window when
no other benchmark or canary activity is running. Prepare the exact
restoration command above before removing only `AllowBlackboxEventBridge`
from `blackbox-responder`. With invocation blocked, send five benign canary
policy writes, correlate their request IDs in `blackbox-eventbridge-dlq`, and
record the results privately. Delivery failures can take up to 15 minutes.
Whether the check passes, fails, or is interrupted, the owner must restore
the source-scoped grant with the command above, verify both source conditions,
and rerun quick-mode delivery verification. Do not resume other canary activity
until restoration is verified.

**Cleanup and artifacts.** A final `reset()` always runs in `finally`; any
canary cleanup it could not complete is printed and recorded, and in that case
no artifacts are exported. When cleanup is complete the script writes
`docs/benchmark_results.json` (status and timing fields only, source
`AWS LIVE BENCHMARK (QUICK|FULL)`) and refreshes
`docs/incidents_snapshot.json`. Both are local files: review and commit them to
publish. `--report` writes per-case detail (including request IDs) for the
operator only; do not commit it. Synthetic test incidents carry a
`blackbox-synthetic-` event ID prefix. The exit code is non-zero when any case
failed or cleanup was incomplete.

These live runs make real IAM changes, generate CloudTrail events and invoke
Lambda; run them only after the Free-plan preflight, and keep full runs rare.

## Permissions boundaries and deployer role

Before the first `terraform apply`, the account owner creates three customer-managed policies from the reviewed files, under exactly these names. The deployer never creates or edits them, so a deployer session cannot raise its own ceiling:

| Policy name | Source | Attached by Terraform to |
| --- | --- | --- |
| `blackbox-lambda-execution-boundary` | `policies/boundaries/blackbox-lambda-execution-boundary.json` | `blackbox-responder-execution`, `blackbox-read-api-execution`, optional `blackbox-iam-event-relay` |
| `blackbox-canary-boundary` | `policies/boundaries/blackbox-canary-boundary.json` | `blackbox-target-role` |
| `blackbox-canary-user-boundary` | `policies/boundaries/blackbox-canary-user-boundary.json` | `blackbox-target-user` |

The boundary files use `${aws:PrincipalAccount}` so they can be pasted unchanged. Terraform reads all three and stops at plan time if any one differs from the reviewed file.

Both canary boundaries explicitly deny actions other than
`sts:GetCallerIdentity`. An implicit boundary deny could be bypassed by
same-account resource policies granting directly to the user ARN or an assumed
role session ARN; an explicit deny takes precedence. A grant to the role ARN
itself remains subject to the boundary even under the old allow-only policy.
Offline tests model these cases for S3 and SQS and verify that attaching
`AdministratorAccess` does not grant the canary user administrative
permissions. They do not validate real AWS policy evaluation.

`policies/deployer/` holds the deployment role's trust policy, inline permissions policy and the opt-in policy for the Function URL and us-east-1 relay (replace `ACCOUNT_ID`; the trust policy admits only sessions of `role/managed/AccountFullAccessRole` named `blackbox-*`). If needed, attach the opt-in policy as a separate customer-managed policy; the two documents together exceed the role's aggregate inline policy limit. Every Blackbox role write requires the matching boundary. Boundary removal, boundary policy edits, trust-policy rewrites and assuming Blackbox roles are explicitly denied. A trust-policy change therefore needs `terraform apply -replace=<role>` run by the account owner. `tests/test_iam_boundaries.py` checks these rules offline.

## Threat model

| ID | Threat | Control and residual risk |
| --- | --- | --- |
| T1 | Privileged change targets a real identity | Exact name/ARN validation in responder and canary-only IAM scope; not a general remediation system. |
| T2 | Self-triggering containment loop | Exclude execution and configured break-glass actors; source and event allowlists. |
| T3 | Actor and target swapped | Explicit request/resource extraction, canonical actor normalization and independent target scope. |
| T4 | Duplicate or concurrent event delivery | Conditional incident creation, owner UUID and fenced updates; IAM side effects are not transactional with DynamoDB. |
| T5 | Invalid or tampered policy | Packaged, validated local JSON and no IAM mutation on validation failure; package integrity still relies on repo/release permissions. |
| T6 | Evidence lost or altered | Versioning, private TLS-only bucket and SHA-256; this is not independent tamper-proof retention. |
| T7 | IAM operation appears to succeed but access remains | Require explicit denies for four simulated actions; simulator results are not live authorization proof. |
| T8 | Sensitive information leaks through publication | Index projection, explicit field whitelist, operator review, S3 isolation and generic public errors. |
| T9 | Stored XSS or browser calls AWS | Static same-origin fetch, CSP, no external scripts, dynamic text rendering. |
| T10 | Misdelivery or failed execution goes unnoticed | Separate DLQs and short retention; operator must inspect them, as there are no paid alarms. |
| T11 | Unauthorized public API usage or spend | Function URL disabled by default, scoped public test alias, bounded index reads and budget alerts; enabling the URL allows anonymous access and alerts cannot cap charges. |
| T12 | Global events miss the regional rule or an operator replays unsafely | Treat routing as a deployment gate, authenticate original events and retain their IDs; a narrow Lambda role does not guarantee delivery. |

## Teardown and post-teardown verification

This runbook is for a future **explicitly authorized destroy** of an already
deployed stack. Never run it on shared resources. Recheck the profile, account,
region and Terraform state before acting.

1. Export the final sanitized snapshot with the confirmed read-only mode.
   Review and commit the artifacts separately. Never commit private evidence.
2. Disable `blackbox-identity-writes` with
   `aws events disable-rule --name blackbox-identity-writes --region "$REGION" --profile "$PROFILE"`.
   If enabled, first disable `blackbox-iam-event-relay` in `us-east-1` under
   the same approved profile to stop cross-region forwarding. Remove the test
   Function URL and alias by turning off their flag if they were enabled.
   Stop CloudTrail using
   `aws cloudtrail stop-logging --name blackbox-management-writes --region "$REGION" --profile "$PROFILE"`.
   Check `aws cloudtrail get-trail-status` for `IsLogging: false`; wait for
   pending delivery/invocations to stop. Inspect both DLQs and resolve or
   record unresolved items without publishing their bodies.
3. Review the canaries, remove only project-owned inline/attached policies and
   delete any project-created test keys with operator consent. Get the dedicated
   bucket name via `terraform -chdir=terraform output -raw evidence_bucket_name`.
   Verify it is the project bucket, not a shared one. Preserve any private records
   the operator must retain off AWS in approved storage.
4. Enumerate the dedicated bucket using `aws s3api list-object-versions --bucket "$BUCKET"`
   (same profile/region on all AWS commands). For **every page**, remove
   **all** versions and delete markers by key **and version ID** using
   `aws s3api delete-object --bucket "$BUCKET" --key "$KEY" --version-id "$VERSION_ID"`.
   Separately use `list-multipart-uploads` and `abort-multipart-upload` for
   any incomplete uploads. Verify that `list-object-versions`,
   `list-objects-v2` and `list-multipart-uploads` are empty. Do not replace
   this with a recursive unversioned delete or enable `force_destroy`.
5. Review `terraform -chdir=terraform plan -destroy` and run
   `terraform -chdir=terraform destroy` only with explicit approval. Check
   `terraform -chdir=terraform state list` is empty. Use `aws s3api head-bucket`,
   `aws cloudtrail describe-trails`, `aws events describe-rule`,
   `aws lambda get-function` for both names, `aws dynamodb describe-table`,
   `aws sqs get-queue-url` for both queues, and
   `aws logs describe-log-groups --log-group-name-prefix /aws/lambda/blackbox-`
   to verify the named resources are gone. Check the two Lambda roles and
   both canaries with IAM's `get-user`/`get-role`. If the optional features
   were enabled, verify the relay rule in `us-east-1`, its forwarding role and
   the read function's `public-test` alias/URL are gone. Check the budget using
   `aws budgets describe-budget --account-id "$ACCOUNT" --budget-name blackbox-monthly-cost-watch`.
   Permission errors are not evidence of resource removal. Record anything
   remaining and check Billing for delayed usage.
6. Confirm the GitHub Pages snapshot and its capture timestamp still load
   without AWS. Document whether the authorized AWS exercise and cleanup
   occurred and what, if anything, remains.

## Local verification and limitations

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt 'checkov>=3.2,<4'
export AWS_EC2_METADATA_DISABLED=true
terraform fmt -check -recursive
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
terraform -chdir=terraform test
tflint --chdir=terraform --init
tflint --chdir=terraform
checkov -d terraform/ --framework terraform --quiet --compact
bandit -r lambda/
pip-audit -r requirements-dev.txt
pytest
python -m http.server 8765 --bind 127.0.0.1 --directory docs
```

CI never receives AWS credentials and never invokes Terraform plan/apply.
Checkov exclusions are documented inline: constraints require SSE-S3/SSE-SQS
instead of customer KMS keys, seven-day logs instead of longer retention,
an IAM canary instead of excluded Identity Center, and no paid backup,
replication, tracing, private networking, or secondary delivery services.
Lambda async destination and terminal DLQs provide the requested failure
handling; no duplicate legacy destinations or nested DLQs are provisioned.
The default Checkov run covers the default-off configuration. Enabling the
Function URL intentionally opts into the exposure described by `CKV_AWS_258`;
the rule is not suppressed. Terraform feature tests use only mocked providers
and do not contact AWS.

This prototype is not a primary IAM protection control. Event delivery and
IAM reads can be delayed or race with later policy changes, and the live
pipeline cannot be verified by local mocks alone. Detection deliberately
does not cover arbitrary privilege-escalation techniques, every IAM write,
or all resource/identity interactions. IAM simulation is limited by its
inputs, interaction with resource policies and org-level controls, conditions,
sessions, and service-specific rules. The forensic window is short,
several writes cannot be atomic across services, and DynamoDB does not
provide evidence that the original event reached the regional rule.
