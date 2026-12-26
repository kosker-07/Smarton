# W11/P11 explicit recovery quarantine — limited foundation, HOLD

Independent candidate based on exact #41 99b1363c357aeab302761453ee5806b996988ea0.
Adds forward canonical 011 only; existing migration bytes and pins unchanged.
New installation begins OPEN with a singleton persistent recovery control.
A restored database must be isolated from all production traffic, and an
explicit authorized operator must invoke quarantine prior to any exposure.
No automatic startup/deployment/restore/open action is implemented.

The independent recovery_operator login has only schema usage and execute
on the fixed SECURITY DEFINER quarantine function; no direct row rights,
digest, session identity or mutable audit output. recovery_auditor reads
only persistent singleton aggregate state, timestamp and mutation counts;
cannot execute/operator mutate. The authority checks exact database,
non-elevated role, no inherited membership, idle transaction, empty tenant
and digest context. Operator invocation is explicit and idempotent.

Quarantine transaction exclusively locks the singleton, sets QUARANTINED,
revokes every unrevoked restored session irrespective of active membership,
and marks every still-pending unredeemed live OIDC challenge invalidated.
Expired or redeemed challenges are safely left unchanged. No session token,
nonce, digest or identity is exposed. Aggregate counts and state commit
atomically; retry of acknowledged quarantine retains original audit record.
No SQL/function allows recovery operator or auditor to reopen.

Persistent restrictive database policies gate session resolver/issuer,
OIDC challenge issue/claim/redeem and queue admission/claim/dispatch/finish/
review/sweep. Real guard takes a shared control-row lock; an in-flight
guarded database operation serializes with the exclusive quarantine before
commit. Queued rows remain durable rather than erased. Queue readiness and
customer composite readiness fail during quarantine; an already revoked
token cannot revive even when membership is restored. Explicit logout
digest revocation remains allowed during quarantine.

**LIMITED SCOPE:** this barrier does not forcibly terminate workers or
external requests that already passed a committed claim; it is not a
provider kill switch. Existing independent budget/artifact/connector methods
are not universally blocked by this migration. Keep all external execution,
provider/marketing publication/spend and service exposure disabled separately,
reconcile source post-dump effects/outbox/UNKNOWN receipts, then obtain a
separately designed and independently reviewed reopening authority. That
authority, production operator provisioning, restore orchestration, audited
reconciliation, fresh identity and deployment remain unimplemented/HOLD.
No production invocation, restore, customer data, spend or credentials.

Actual disposable PostgreSQL verifies prior canonical 010 with historical
sessions/challenges/queue, applies 011 alone preserving ledger, deliberate
late challenge-trigger failure rolls back control and session mutations,
actual quarantine waits for in-flight shared lock, confirmed idempotent
quarantine and counts, old token denied after membership restoration,
pending/claimed challenge unusable while expired/redeemed intact, new session
and queue operations blocked, restricted role denials and strict final
catalog fingerprint idempotence. All prior canonical fixture version tails
and role provisioning extend without relaxing prior assertions.
