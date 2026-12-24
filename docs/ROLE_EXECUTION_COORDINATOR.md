# Role execution coordinator — bounded preparation, not activation
Base #36 exact 31189289166508e9731f337a133e917470ee7d2a. Uses P04 role scopes,
P07 durable orchestration requirements and CR-17 GPT-only routing, with
the exact independently reviewed inert v2 declaration manifest SHA-256
a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590.
The #36 review scope remains inert declarations only; it did not verify job
artifacts, authorize provider requests or grant production release. None
of those flags is changed by this candidate.

## Trust and composition
RoleExecutionCoordinator consumes the exact pinned manifest and immutable
content bytes via ReviewedSkillLoader. It checks independently bound v2
role-envelope/skill SHA, review receipt and audited loader outcome, using
the same static role/step/proposal ceilings. No generated prompt, user input
or model output may select a new skill, model, provider, route or tool.
Only an authenticated server worker and verified current queue lease can
supply ExecutionKey (tenant, subject, job, worker actor, lease generation).
A trusted repository must supply one atomic current Authority combining:
- Exact RoleJob actor/tenant and verified artifact/lineage/handoff refs. Use
  the separately reviewed durable 009 metadata projection when available;
  if a required ref or current authority cannot be proven, deny.
- Lease fencing and expiry, policy revision and current model_inference
  provider grant/revision, approved OpenAI GPT model/route and provider
  permission, explicitly authorized pilot/production phase, kill-switch
  open and applicable input/rights approval.
- Exact current operating reservation for model_inference, its generation,
  positive USD cap in integer microusd (a conservative trusted conversion
  from the authoritative operating ledger is required), grant/reservation
  expiry, token limits, deadline, one permitted attempt and idempotency key.

Scope is deliberately a one-attempt gate. GPT primary, fallback or repair
may be a separately approved route in the trusted configuration/authority;
this coordinator never switches or retries automatically. Any future
fallback/repair must establish a new independently eligible attempt under
the durable retry/reconciliation policy (unknown effects are not retriable).

Each evidence lookup must return an ApprovedEvidence record with exact
same-tenant artifact ID and SHA-256 bytes, authorized for the exact provider
and scope grant. Content is bounded strict UTF-8 and framed as untrusted
evidence, never executable. The transport must send only approved model-facing
data, not private tenant/worker/grant identifiers or internal secrets.
No tool definitions or dispatch interface is supplied. Input and output
policy validates all v2 required evidence, producer/review lineage, handoffs
and exact A15 review target. Model reply is normalized by normalize_reply;
model PASS, raw tool calls, fake telemetry or arbitrary actions are invalid.

## Atomic claim and outcome contract
Before any transport invocation, current authorization is checked again,
a preclaim audit acknowledges the exact request digest (including authority,
evidence pins and output-schema hash), and repository.claim must atomically
record a single-use attempt bound to that exact current lease, authorization,
reservation and idempotency key. The coordinator then rechecks current
authority, acknowledges pre-send audit, then reads and checks the exact
current authority immediately before invoking transport. A kill switch, actor,
lease or grant change made by the audit callback thus prevents invocation.
No external dispatch can be atomic with a database read; the future trusted
transport must also enforce deadline and the dispatch fencing contract. No
persistent repository or actual provider implementation is added here; the injected interfaces are explicit
requirements, not proof that a database transaction or provider call ran.

A separately vetted, bounded trusted transport must honor deadline, exact
model and input/output token/cost ceilings, map only the approved provider
endpoint and attest COMPLETE, definitely NOT_SENT or UNKNOWN. COMPLETE
requires actual trusted usage telemetry, positive input/output token counts
and bounded integer cost (zero is valid only if measured by the adapter).
No raw provider output or usage claimed by model text is accepted. A completed
reply with invalid schema, expired/revoked authority or over-limit measured
usage records the applicable failure and actual measured usage without
disclosing a draft. Exception/unknown response/ambiguous claim or finish
returns UNKNOWN_EXTERNAL and never retries. UNKNOWN_EXTERNAL is preserved
even if audit fails; known partial trusted usage may be recorded, not invented.
Definitely NOT_SENT is distinct but is still not automatically retried here.

Only valid normalized DRAFT becomes REVIEW_PENDING; a valid BLOCKED reply
stays BLOCKED. Canonical normalized bytes and their SHA-256, raw-reply digest
(if available and bounded) and trusted usage are submitted atomically to
repository.finish; no raw invalid model output is stored and no model may
create an independent PASS/ACCEPTED verdict. Actual ledger settlement,
reconciliation and queue transition remain repository obligations. A precommit
audit must acknowledge exact output digest before it may be persisted.
The coordinator rereads exact current authority after that audit, immediately
before calling finish. The finish(claim, binding, completion) contract
requires the repository to atomically verify the durable PRECOMMIT audit's
stage, request/output digests and state, exact original authority, current
lease/grant/reservation/kill switch and expiry, and single-use attempt
binding before allowing any output bytes or digest into readable storage.
If authority becomes invalid in that final race, it must instead record
AUTHORIZATION_CHANGED with no output and preserve trusted measured usage.
The return value is the exact persisted State, not a generic success boolean;
a mismatched or missing receipt is UNKNOWN_EXTERNAL and exposes no output.
A durable precommit acknowledgement and atomic finish together are the one
authoritative output gate. FINAL is explicitly best-effort telemetry after
that gate, not a second authorization/read gate, and its failure neither
revokes a valid atomic result nor makes a rejected draft readable. No
projection can be treated as accepted.

## Evidence and limits
21 focused coordinator tests use exact #36 reviewed manifest/receipt bytes
with synthetic trusted in-process repository/transport spies, including
concurrent one-claim admission, missing grant/reservation, missing or corrupted
evidence, audit failures, denial/unknown transport and commit, invalid model
outputs, actual-usage-only, over-limit, revocation before/after transport, post-audit rechecks and atomic finish fencing,
explicit fallback selection and no automatic retries. These are unit/interface
tests, not evidence of durable job claims, GPT calls, production spend,
actual model quality, real tenant evidence, acceptance, or end-to-end activation.
Existing W10 CI runs these regressions; dedicated exact-head execution CI
runs focused tests using the real static manifest and no provider access.
Durable authority/claim/finish, real operating-budget reservation conversion/
reconciliation, private evidence retrieval, trusted provider transport,
runtime authorization and independent output acceptance remain blocked
until separately implemented, configured and reviewed.
