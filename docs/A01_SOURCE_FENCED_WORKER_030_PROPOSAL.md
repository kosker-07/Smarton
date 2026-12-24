# Review-only A01 source-fenced worker 030

Prerequisites: exact 027 public input proposal from
3b8dcb675ae317be11187ae9d27c143d3eb48daf, SHA256
f2736687edab3c04d6ec6a9541aba5a6dbd89bccd33b47b1f99cc950e31bd4ee;
exact 023 claim / 024 base and reviewed role-artifact-v2 contract.
No canonical adoption or production activation. No external fetch/provider call.

## Actual product contracts

* Two independent, typed current evidence receipts from 027, exact A01
  planned job, tenant/subject/worker/generation, role-job SHA and model scope
  grant. Dedicated planned-only reader sees exact content only before claim;
  it cannot execute a model or mutate queue/budget. Existing running reader
  remains separately least-privileged.
* Source pair readiness is an explicit prerequisite before creating the
  operating hold, and is rechecked inside the precise preapproved lease
  transaction. A01 vault readiness uses the same owner/cap/held-budget/key
  checks as A13, with A01's exact role/source fence, not an A13 bypass.
  This review candidate does not replace the shared budget reservation
  mechanism: the pre-reserve enabled guard is a preceding check, not a
  single source+hold transaction. If revocation races the hold, claim/send
  still deny; an independently authorized hold reconciler remains necessary.
* Existing generic attempt_current_row receives A01 production-only
  source check. The existing consume/reverify functions retain prior role
  logic, add A01 source expiration to permit deadline, and fail closed on
  revoked source. 027 receipt locks serialize current read/revoke.
  Existing finish reconciliation records verified usage even if source
  authorization has changed, and must not publish revoked output.
  No database lock is held over network I/O; dispatch immediately re-verifies
  before send, so no claim of atomicity across an already-started external call.
* build_a01_source_worker composes actual QueueWorker, exact production
  repository, typed source plan, reviewed A01 role coordinator,
  actual transport, exact private content store and dedicated promoter.
  No uncontrolled provider or plugin fallback. It does not activate a
  deployed runner: future isolated package/operator review is required.
* Atomic promotion uses exact committed attempt/usage/audit/held-budget
  proof and two immutable source backlinks. Result is distinct
  A01_competitor_profile AGENT_ARTIFACT, REVIEW_PENDING, not accepted or
  published. A15 independent review and a downstream source-lineage
  revocation fence for use of already-approved A01 outputs remain separate.
* 030 intentionally does not alter A01/GM reviewed contracts or prior SQL
  files. The new SQL proposal replaces three shared function definitions
  with narrowly A01-specific clauses. Earlier canonical 024 verifier must
  fail closed on these unadopted schema changes; adoption needs independent
  review, exact pins and canonical ledger operator.

## Evidence

Actual hosted workflow matrix (pending): success, source revoked before
reserve, before claim, before consuming dispatch permit, before final
reverification. Success uses real PostgreSQL16, actual preapproved queue
worker, exact vault key resolution of synthetic key, one in-process provider
callback, real receipt/usage/audit and role-artifact-v2 bilingual meaningful
observed classifications; two source receipt backlinks and private digest.
Revoked scenarios must have no provider callback or promoted artifact.
No customer/live credentials, ad publication, marketing spend or deployment.

Local 4 source-plan/claim tests and all 5 existing reviewed role-artifact
tests pass. Actual PostgreSQL16 hosted execution must independently pass
on exact candidate; this local executor has no docker/pg16 tooling.
