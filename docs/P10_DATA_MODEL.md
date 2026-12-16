# P10 — Data and transactional model
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
Proposed PostgreSQL 16, Redis optional acceleration, S3-compatible private artifacts, consistent with existing specification. Logical schema only, no migration executed.
| Entity | Key fields / constraints |
|---|---|
| tenants, principals, roles | tenant_id, principal_id, role, status; tenant-scoped unique IDs |
| connections, grants | connector/account/property, secret_ref, scopes, expires_at, revoked_at, policy_version |
| product_facts, fact_versions | source_ref, locale, key/value, status, approval, effective_at, hash; immutable published version |
| evidence, evidence_links | source_ref, observed_at, retrieved_at, type, confidence, content_hash, retention |
| strategies, strategy_versions | objective, hypotheses, evidence refs, priority, version, decision record |
| skills, role_skill_versions | manifest hash, source pin, review status, allowed tools |
| jobs, job_dependencies, attempts | state, role, strategy version, fact version, lease expiry, fencing token, unique tenant/idempotency key |
| artifacts, asset_rights, reviews | immutable object reference, SHA-256, locale, rights, producer, reviewer, policy_version, verdict |
| budgets, grants_spend, reservations, usage | currency, period, approved cap, reserved and settled cost; media/LLM/ads separate; grant expiry |
| external_actions, provider_receipts, outbox | unique logical action key, exact artifact hash, provider ID, state incl UNKNOWN_EXTERNAL, event version |
| aggregate_metrics, reports, experiments | source, window, currency, definition_version, dimensions allowlist, numerator/denominator, status UNKNOWN/MEASURED/SIMULATED |
| audit_events, incidents | trace, actor, action, policy verdict, time, sanitized metadata, append-only permission |
## Invariants
All FK relationships include tenant_id; RLS plus service authorization; no cross-tenant object keys. Money integer minor units or higher precision numeric for API microcost, explicit currency, no float. Transaction locks budget row and inserts reservation/outbox together; reserved + settled must not exceed approved cap. On ambiguous charge hold reservation until reconciled; no automatic top-up. Separate owner grant and action executor. Exact artifact hash required for A15 verdict and publication; changed facts/policy invalidates eligibility. Unique idempotency per external action plus provider reconciliation, not false exactly-once guarantee. Queue lease fencing prevents stale commits. UTC timestamps; locale/time zone for schedules only. Retention and backup restore test after approval. No customer-level child or payment tables.
Acceptance T01/T14/T18–T21/T24/T29–T31/T34/T36.
