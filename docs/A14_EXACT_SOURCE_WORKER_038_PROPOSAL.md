# Review-only A14 exact source worker 038

**Prerequisites:** exact integrated base through 020, proposals 021–026,
027/030 A01 worker, corrected 034 history intake, and exact 035 A01
bound hold, plus reviewed role-artifact-v2 content contract. This isolated
proposal must be tested with actual PG16 before any operator/adoption
discussion. The fixture applies 021–026 then 027/030/034/035/038 from the
known disposable 026 source fixture; it does not assume a canonical migration
is applied. The host must create the dedicated restricted login roles listed
in the fixture before applying the proposals. This adds new functions and
policies without altering the files or existing definitions of 026 or 034.

## Three-source admission and review

* A14 requires the separate independently accepted 026
  `A13_validated_aggregates` (not the original A13 draft) and two independently
  approved 034 verified inputs `campaign_receipts` / `experiment_definitions`.
  The actual A13 accepted queue job, production-shaped usage/dispatch and
  A15 exact target + independent test receipts, immutable GA4 source lineage,
  active grant/binding, freshness and exact derived digest are reverified by a
  dedicated internal helper following 026's source checks. The derived artifact
  ID is deterministic from the existing 026 digest; producer ID is the real
  accepted A13 producer, never assumed or supplied by model output.
* 034 history pair canonical bytes, version/hash/denominator linking and current
  consent under the same subject advisory lock, actual queue predecessor,
  aggregate handoff expiry and all source expiry bounds. An immutable
  independently authorized seal binds exact three receipt identities and hashes,
  aggregate producer, scope, tenant/subject/job/worker/generation and role-job
  digest. Wrong/missing lineage or revoked either history or GA4 denies all.
* Distinct PLANNED vs RUNNING scoped function/login roles provide the same exact
  three approved bytes for trusted request construction or live role execution.
  Running additionally requires exact active role grant and lease. No raw
  private source is returned to customers. Python verifies role, ACL, strict
  input identities, content digests and schemas; no arbitrary tool fallback.
* A14 independently approved hold intent + exact seal + source fence, current
  budget cap/allocation/vault/ref and actual bound operating reservation in one
  database transaction, copying the 035 reference. Generic unbound holds cannot
  be adopted by a new production A14 grant. No automatic operator approval.
  The exact preapproved lease claim, role-attempt and single consumption/reverify
  of a provider permit retain all A01 checks and add A14 source and deadline
  checks. No database lock across remote I/O; revocation immediately before
  send is reverified by existing transport, but an already-started external
  request cannot be recalled.
* Actual QueueWorker/RoleExecutionCoordinator, opt-in reviewed A14 v2
  bilingual draft, one exact private artifact, atomic REVIEW_PENDING queue
  event, artifact and three immutable source backlinks, verified exact usage
  receipt and precommit/finish audit. This output is not A15 accepted, not
  published and not execution authority. Later GM must recheck current A14
  output source lineage and independently accepted artifact (not yet in 038).
  Budget reconciliation for denied or externally ambiguous attempts remains
  separate, with no unauthorized retries.

## Composition caution

038 intentionally includes shared `budget_apply` based on exact 035, and
`attempt_current_row`, `consume_production_dispatch` and
`reverify_production_dispatch` based on exact 030. It preserves A01 and adds
A14. Before combined A02/GM migration, use an independently reviewed exact
union of role-specific branches; never replace newer A02/GM guard clauses
with this isolated definition. Existing 026 and 034 original helper
definitions remain untouched; dedicated A14 source-core copy is review-only
and its integrity/pins must be included in operator checks if adopted.

## Evidence

Local 4/4 source-plan unit tests and Python syntax pass. Strict actual PG16
matrix: success, history revoke before hold, GA4 revoke before claim, history
revoke before consume, GA4 revoke before reverify, generic unbound hold
conflict. Each scenario uses the existing actual A13 worker with one synthetic
callback, actual A15 and test proof + accepted A13 queue and distinct derived
receipt, exact synthetic historical receipts/definitions (not customer data),
and actual A14 role loop where authorized, at most one synthetic callback.
The success case requires actual review-pending artifact and three exact
backlinks; all denial cases require zero A14 synthetic callbacks. Real PG
results, strict independent security review, canonical restore/operator
integration and actual customer/approved API key remain REQUIRED. No external
provider request, source fetch, spend, ad publication, production activation,
or live migration.
