# P11 — Failure handling and unattended recovery
2026-12-16 | PRE-KICKOFF DESIGN / HOLD. No runtime activation, provisioning, credentials, live campaigns, paid actions or deployment. V1.6 CR-01–16, CR-10A, P04/P05 and existing commercial gates prevail. Proposed engineering defaults must be verified during authorized pilot.
| Failure | Automatic response | When blocked |
|---|---|---|
| Worker crash / lease timeout | expire lease, verify fence, recover durable job and provider state | ambiguous side effect, max attempts reached |
| Model 429/5xx | exponential backoff with jitter, honor Retry-After, circuit breaker; approved fallback | no cap/route or deadline exhausted |
| Invalid output | schema reject, bounded repair, independent review | repeated malformed or unsafe output |
| Media provider timeout | retain reservation, query existing job ID, verify receipt | unknown charge/status: no blind retry |
| Publication timeout | reconcile exact external action key/status | provider cannot prove absent: UNKNOWN_EXTERNAL |
| Revoked credential | disable connector, pause dependent actions, continue unrelated work | reconnect needs authorized owner |
| Budget exhausted | deny new calls, release only confirmed unused reservations | new budget requires explicit approval |
| A15 rejection | bounded revision against reasons; no release until exact new hash passes | repeated failure, safety incident |
| Redis outage | recover wake-ups from durable DB/outbox | DB unavailable: stop new actions |
| Database/object loss | restore encrypted backup in isolated environment, reconcile external receipts before resuming | restore not verified |
Proposed defaults: max 3 total transient attempts, max 2 quality revisions, per-role concurrency 1 for pilot; circuit opens after 5 consecutive transient failures, 5-minute cooldown, half-open probe only with cap. Deadlines, leases and quotas adjusted after measured pilot. No automatic spending or indefinite loops.
Observability: queue lag, attempts, stale leases, blocked jobs, UNKNOWN_EXTERNAL, provider latency/usage, cap balances, artifact acceptance, data freshness; audit event for each transition; alerts inside SMARTon for exceptions. Kill switch enforced at broker on new effects and pending queue; reconcile in-flight actions and costs, never promise remote cancellation. Proposed backup target RPO 24h/RTO 4h subject to hosting and restore evidence. Runbooks and alert contacts in private customer inventory, no new schedules while HOLD.
Acceptance T24/T27/T29/T30/T31/T33/T37: inject faults, restart while customer logged out, verify idempotence, bounded failure, independent work and no unauthorized calls.
