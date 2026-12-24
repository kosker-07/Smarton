# W08 bounded dispatch and deadline sweep

Provisional independent extension on exact #21 9737db6eef6248edfe42e919a3ed37cc39a726c8.
Uses existing canonical queue tables, events and restricted queue runtime/reviewer
roles; no migration/DDL changes. No worker process, provider, model call, customer
data, deployment or paid action is initiated by this module.

The trusted scheduler calls `PostgresQueue.dispatch(tenant, subject, worker,
limit=1, seconds=30)` with already verified server-side identity and explicit
tenant/subject. It claims at most eight work items in one transaction with
row locking and SKIP LOCKED; oldest creation/key ordering selects candidates,
accepted predecessor, current membership and exact grant are mandatory at
statement snapshot, deadline and retry timing enforced. It returns only keys
and generation fences; finish still checks owner/generation/live grant and
independent reviewer must accept exact digest. No callback or execution
automatically follows a claim. An ambiguous commit result must not be blindly
retried or executed; actual orchestration must reconcile before proceeding.

`sweep(tenant, subject, limit=16)` is a separate trusted cleanup action, not
customer-exposed. It locks and transitions at most 32 matching rows atomically:
expired running lease -> UNKNOWN_EXTERNAL; expired deadline, revoked grant
or terminal failed/unknown predecessor -> FAILED for non-running eligible
state. Running work remains running until lease expiry even if grant revoked,
but completion and review deny without live authorization. No grant is required
for trusted cleanup; tenant/subject isolation remains explicit. Unknown outcomes
are terminal; trusted not_sent reconciliation before unknown resolution can
schedule at most one retry with backoff. Repeated sweeps are idempotent after
eligible rows transition. Child failures propagate at subsequent statement
snapshots; a chain may need multiple bounded passes. No multi-parent DAG.
Each state change writes one exact revision event transactionally. Existing
schema CHECK requires clearing producer/draft SHA when review pending becomes
FAILED; event history preserves state/revision, not rejected artifact digest.
No claim of durable tamper-proof artifact history; future retention model
requires explicit migration and separate approval.

Actual disposable PostgreSQL harness covers one predecessor ordering,
independent review and same-worker rejection, disjoint concurrent batches,
bounded limit, tenant/subject isolation, expired review/planned/running,
unknown terminal behavior, dependent failure, retry backoff and next generation,
event-permission rollback, revoked grant cleanup and in-flight fence.
Canonical 002–005 migrations are used unchanged. No production scheduler,
worker authentication provider, per-tenant cap, multi-parent DAG or real
provider reconciliation is proven. A trusted service caller must not reuse
a worker identity across independent reviewer roles.

Additional actual PostgreSQL regression injects a missing event INSERT grant
during sweep and verifies the candidate job/revision/history roll back; after
restoration the same sweep succeeds. A three-way expiry race (sweeper, stale
worker finish and trusted not_sent reconciliation) permits exactly one new
revision/event: either UNKNOWN_EXTERNAL or the explicitly attested RETRY_WAIT,
never a stale finish. The lease/deadline fixtures use longer windows and poll
database statement time with a finite timeout before asserting expiry instead
of depending on a host sleep duration.
