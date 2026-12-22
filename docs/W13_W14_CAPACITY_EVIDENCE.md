# W13/W14 bounded platform capacity evidence

Independent evidence candidate on #30 exact 91f07df2b1f66ab2f8c03d64abd44d9b146b2393.
P13 sizing is a hypothesis; P11 recovery safeguards and G7/W14 independent
gate are unchanged. No Bed4Book J6 or foreign SLA threshold is used.
This workload measures actual synthetic platform operations on the disposable
CI PostgreSQL 16 and threaded localhost WSGI process, not production capacity,
provider throughput, model quality, real customer service or VPS sizing.

- Canonical 002–008, two synthetic tenants, four actual restricted signed
  fixture sessions with durable nonce redemption; zero external provider calls.
- Two concurrent HTTP users, then four concurrent HTTP users, three fixed
  rounds per user. Each round reads exact tenant snapshot; Lale user also
  attempts Cam-only snapshot and must get 404. A barrier aligns shared-key
  POST races, distinct POST and same-key replay. Exact outcome counts:
  2-user phase 27 requests / 12 committed jobs / 6 expected 409;
  4-user phase 54 requests / 18 committed jobs / 18 expected 409.
  Real concurrent HTTP overlap is observed; no synthetic latency is assigned.
- At each admission barrier, before workers start, peak PLANNED depth is exact
  for this finite workload (monotonic admissions). Two then four worker slots
  claim one scoped job at a time via SKIP LOCKED, with actual database lease
  and fence. Each job gets a deterministic synthetic artifact hash, finish,
  separate reviewer identity/role and acceptance. No model work occurs.
  Workers synchronize initial dispatch at a barrier outside measurement;
  actual overlapping active queue operations are measured as entry-to-return
  calls (excluding barrier waits), with observed peak at least two required.
  Per-worker dispatch/claim/finish/review counts must reconcile exactly:
  dispatches = claimed + one terminal empty check, claimed = finished = reviewed.
  Every expected (tenant, key) must be claimed once and accepted with exact
  PLANNED/RUNNING/REVIEW_PENDING/ACCEPTED event sequence and generation one.
- Evidence records nearest-rank p50/p95/max HTTP latency per operation,
  request/sec, actual concurrent in-flight HTTP peak, queue depth, admission to
  dispatch lag from DB timestamps, accepted jobs/sec, dispatch/finish/review
  latencies, observed active worker operation peak and per-worker totals,
  scoped workload nonterminal remaining (not global system queue empty),
  actual restricted connection open count/peak/duration/by-role,
  and independent pg_stat_activity backend release after each phase.
  Process peak RSS is for the entire measurement process, not per-worker
  isolated memory. Setup/migration/session issuance is outside timed phases.
- Critical assertions require exact admissions, expected replay conflicts
  and cross-tenant denials, no unexpected errors, no duplicate claims, no
  unreviewed success, all app connections closed and no remaining runtime
  backend sessions. Rate/latency/peak memory are measurements, not invented
  acceptance thresholds. Evidence fails if workload does not actually overlap.

Dedicated exact-head CI prints machine-readable metrics and preserves JSON
in GitHub job summary. Local metrics helper unit tests validate percentile
and connection accounting; actual run requires disposable real PostgreSQL.
No live deploy, real identity provider, provider/token/storage cost benchmark,
sustained/burst load, network latency, recovery/backup RTO, or end-to-end model
execution established. G7 still requires independent review and remaining
dependency/operational decisions; this evidence does not automatically close
W13/W14.
