# W10 durable single-use role attempt gate — fixture-only foundation

Migration 012 adds a restricted PostgreSQL authority for the exact reviewed
coordinator contract. The existing W07–W11 migration ledger and its hashes
remain intact. No deployment or real model access is enabled.

- The trusted scope is the tenant, subject, queue job, authenticated worker,
  exact generation, reviewed role/skill/envelope/manifest digests, typed role-job
  digest, full authority digest, scope and generation, operating hold and
  idempotency key. The caller's typed job is not itself authority. Database
  membership, lease, queue grant, recovery barrier and expiry must still pass.
- The fixture grant table requires `fixture_only=true` and the literal
  nonexistent model `gpt-fixture-only`. The Python repository is disabled by
  default. No real provider authorization has been created.
- USD unit conversion is exact: 1 cent = 10,000 micro-USD (1 USD =
  1,000,000 micro-USD). Hold cents are converted using PostgreSQL numeric
  arithmetic (no floating point/rounding), bounded by the grant cap, and must
  equal the claim amount. No advertisement hold or spend is authorized.
- Skill-load, preclaim, presend and precommit audits are durable and bound to the
  reviewed pins and request digest. Claim, presend and completion lock and
  revalidate the authority; late revocation or expiry must prevent output.
  Claims are single-use per job/hold/idempotency key. No automatic retries.
- A finish stores only normalized output digest and optional verified usage;
  it stores no raw model/evidence output content and cannot promote queue
  state or independently certify a model-authored result. Unknown external
  effects retain the hold conservatively and block settlement for every bound attempt, even a terminal success or NOT_SENT.
  An independently verified final receipt must be bound to that exact attempt
  and usage by a future trusted reconciliation authority; an unrelated earlier
  receipt cannot release or debit its hold. No payment is initiated here.
- FINAL non-unknown telemetry must match the exact persisted request, terminal
  state and output digest. UNKNOWN_EXTERNAL is conservative telemetry only,
  tied to the same persisted request and never carrying an output digest.
- Seed, runtime, revocation and audit-review fixture roles are distinct;
  runtime has scoped execute privileges only. No secrets, raw provider data,
  network calls or public customer identifiers enter these tables.

The disposable PostgreSQL harness exercises real canonical upgrade and prior
migration ledger preservation, exact coordinator synthetic transport,
concurrent claims/revocation, expiry, authority and audit failure, usage
retention, no retry, recovery quarantine, restricted role mutations and
reservation uniqueness. Actual provider setup, authenticated worker service
composition, private reviewed evidence input and output object stores, actual
billing/reconciliation and independent product acceptance remain HOLD. This
foundation alone is not an operational marketing agent or deployment.
