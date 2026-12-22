# W08 bounded durable PostgreSQL strategy-draft queue
Stacked on PR #13 exact 38c85d66eeef68d08b53bc71107b5a5a52d61ece.
004 extends the pinned canonical migration; 002 and 003 unchanged. Separate
NOINHERIT/NOBYPASSRLS queue_runtime and queue_reviewer login roles are provisioned
by the trusted deployer, not by app startup. The grant is explicit and tenant/
subject scoped; only trusted fixture seed/admin provisioning may create it.
Fresh membership and live grant are checked at the admission INSERT statement
snapshot, on claim/finish/review. A simultaneous revocation may serialize after
an already-admitted job; subsequent processing cannot claim on a revoked grant.
The API accepts only an exact server verified Context and draft key. Duplicate
admission is atomic on tenant+subject+key; conflicting dependency replay denies.

Each draft can have at most one immutable, same-subject predecessor that must
already exist. This is a restricted acyclic DAG slice, not arbitrary many-parent
or versioned dependencies. Claim needs accepted predecessor; accept requires
exact artifact SHA and a separately verified internal reviewer distinct from
producer. Trusted server callers supply worker/reviewer identities; these are
not exposed to anonymous transport. Queue roles are trusted service roles,
not a defense against arbitrary SQL executed with their credentials. Transaction-
local tenant binding + FORCE RLS + scoped column grants are enforced. Exact
current-state queue_event FK is deferred to commit, including first submission.
Every adapter transition inserts one new revision and event atomically; events
are append-only for runtime/reviewer. Ambiguous expiry is UNKNOWN_EXTERNAL,
never blindly retried. Verified not_sent may retry at most once; expired or
wrong-generation/owner finishes are denied, no stale mutation. Server database
clock drives leases. No provider call, campaign, spending, external action,
or actual customer grant. No user-facing cancellation or unknown reconciliation.
Deadline sweeper, full multi-parent DAG, trusted IdP, production worker/reviewer
authentication, actual integrated provider reconciliation, per-tenant caps,
backup/restore and deployment remain open; this is not full W08 acceptance.

Local 5 queue contract + 3 migration manifest tests passed. Dedicated real
PostgreSQL CI covers fresh/expired/missing grant, tenant isolation, duplicate
race, one lease, predecessor, independent review, lease expiry/recovery,
unknown terminal, revoke, stale fences and atomic outbox. CI pending.

Every connection must be idle, dedicated to its expected restricted service
identity (no elevated flags or role memberships, no temporary schema or
preexisting tenant binding); the adapter explicitly starts READ COMMITTED,
READ WRITE before querying identity and verifies the resulting settings.
Readiness checks both identities, RLS, schema access, exact mutation-column
grants and the current-state FK shape. Deploy-time canonical catalog drift
verification is still required. Accept refuses an expired job even if it
previously finished successfully; expired review remains pending until the
future deadline sweeper. A revoked grant also refuses finish and review.
The event linkage proves the current state has a matching event at commit,
not tamper-free or complete history against a compromised trusted service.
The disposable upgrade regression executes the pinned historical #13 authority
on 002/003, seeds fixtures, applies only 004 and verifies preserved migration
ledger rows, snapshot data and idempotence; no production state is involved.

004 DDL explicitly schema-qualifies all queue relations and label domain,
maintaining trusted pg_catalog-first search_path without attempting creation
in the privileged catalog schema. First real CI exposed the unqualified CREATE;
the replacement migration pin is updated and the static qualification regression
is covered. The original failed transaction is not a successful migration.
