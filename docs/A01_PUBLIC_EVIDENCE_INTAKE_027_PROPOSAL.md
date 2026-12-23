# A01 typed public evidence intake 027 — review only

A01's unchanged reviewed envelope requires two distinct PUBLIC_EVIDENCE kinds:
`dated_public_source_snapshot` and `lawful_ad_library_observations`.
This proposal supplies immutable typed observations, not fabricated lookup
results or one receipt aliased to two roles. No network or provider calls
are made; no production deployment or canonical ledger change.

## Contract

- Exact tenant/subject and distinct receipt IDs, exact typed observation,
  exact query-free HTTPS source URL, UTC capture epoch, content SHA256.
  Public commercial web and named official ad transparency domains only;
  URL syntax is deliberately conservative. No raw page contents, prompt,
  credentials, demographic fields, free text or child-targeting inputs.
  A trusted human approver must independently verify actual lawful public
  commercial business source, adult/general context and **no personal data
  in the observed URL or data**; URL syntax by itself cannot prove that.
- Approval pins source SHA, kind, exact future A01 job/worker, generation,
  scope grant ID/generation, job digest, provider and explicit current
  model-input consent (<=24 hours). Import uses a different scoped login,
  verifies exact normalized bytes and current approval, and is one-time.
  Capture must be no more than seven days old and no later than now.
- Approval, snapshot and revocation append-only; one of each required
  kind per job generation, separate IDs and hashes. No raw documents
  or secrets persisted. Import refuses unless both protected parameter
  logging settings are zero. A future admin operator must set and verify
  persistent protected login settings; no activation here.
- Model-input reader uses fixed role and exact SQL authorization through
  current active viewer, worker, queue, queue grant, A01 role grant,
  reviewed skill and envelope digests, job hash, scope, generation and
  consent. Denied for any mismatch, revocation, expiry or quarantine.
  Read locks serialize with the receipt's explicit revocation. No direct
  table privilege or cross-tenant read. Returned Python ArtifactInput and
  ApprovedEvidence fit current coordinator types, without edits to A01/GM.
- Reader proves current consent **at read time only**. Any subsequent real
  provider dispatch must reverify both exact evidence receipts with current
  consent and bind the result to dispatch authority; that dispatch integration
  remains separately required and must not claim this source migration as
  a live model call. New execution and customer/source credentials absent.

Fixture is synthetic only, uses actual PostgreSQL16, real queue lease and
budget hold plus an approved-shaped A01 scope grant, not a provider. It tests
two distinct receipts, exact bytes, approval/import/role separation, wrong
digest/tenant/job/worker/generation/scope, expiry with valid remaining lease,
revocation serialization, immutability, and empty model-attempt/dispatch/usage
tables. Earlier canonical 018 ledger is unchanged. A future integration must
review against exact current 024/025/026 combined catalog before adoption.

Local 4/4 normalizer/reader unit tests passed; actual hosted fixture pending.
