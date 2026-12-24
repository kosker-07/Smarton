# W11/P11 disposable PostgreSQL backup restore reliability evidence

Candidate based on #38 exact 1e3bfa65c4b55397b8c2225be0925794a1b2c0b5.
P11 proposed RPO 24h/RTO 4h remain **unverified production targets**. This is
an isolated database-only proof, not production backup, redeployment,
object-store recovery, real provider reconciliation or disaster readiness.

Dedicated CI provisions two independent pinned PostgreSQL 16 service clusters
and verifies distinct system identifiers and distinct loopback ports.
Fixture-only runner guard rejects any other host/admin configuration. Fresh
non-superuser, noinherit, non-bypass roles and no memberships recreated in
each cluster, independently checked before restore. Exact canonical migration
002–010 applies to source and canonical catalog/ledger is revalidated.

Synthetic fixtures cover scoped tenant snapshots, active and digest-revoked
sessions, accepted durable queue job and event, pending dependent work,
terminal UNKNOWN_EXTERNAL queue and budget hold, one-time redeemed OIDC
challenge, immutable artifact receipt + exact test + independent PASS.
No external provider or customer data. Backup is a custom-format pg_dump of
canonical schema with owner and ACL metadata, under an ephemeral directory
0700/file 0600, explicit fixture-only environment and PostgreSQL 16 CLI.
No archive is uploaded, printed or retained; cleanup in finally even on
failure. The archive is not an encrypted production backup and no claim
about production encryption/retention is made.

Source changes after the completed dump: new job and active-session revoke.
Restore to the previously empty target uses pg_restore --exit-on-error
--single-transaction, no --clean, no ACL/owner stripping. Exact counts and
canonical JSON row hashes including ledger are computed inside database;
only aggregate hash/count, size and measured milliseconds are emitted.
Target must match the captured pre-mutation source rows exactly and differs
from subsequently changed source. The target's migration authority must
report idempotent canonical fingerprint match (includes ACLs/RLS/function
definitions). No schema fingerprint is relaxed to make restore pass.

Restored behavior checks active/revoked session, no post-dump job, duplicate
admission, unknown queue no retry or claim, stale generation, exact pending
dependent receipt projection and denial cross-tenant, unknown hold retained
and settlement blocked, challenge replay denied, isolated snapshot and
strict direct SQL ACL denials for each restricted operation family. These
checks occur after exact data comparison; no real work/spend takes place.

CI reports exact-head JSON with dump/restore duration, bytes, table/row count,
aggregate hash and fixed check identifiers. It does not publish raw row data,
session tokens, credentials, dump or detailed driver errors. Local unit
tests cover fixture configuration and aggregate evidence hashing; real
two-cluster execution is required for measured conclusions. Existing
regression thresholds and independent G7 acceptance remain unchanged.

## Mandatory production recovery security HOLD

The intentionally restored pre-dump active session is **not safe to expose**:
the source revoked it after the dump, but the target correctly restores
its older active state. Restored pre-dump challenges may similarly regain
eligibility after a post-dump redemption/revocation. Before any production
network exposure, enforce a separate independently audited recovery gate:
invalidate all restored sessions and outstanding authorization challenges
(including already superseded source-side state), rotate relevant credentials
as required, and require fresh verified customer login. Do not permit a
restored token or challenge to become valid again.

Keep all dispatch, provider and spending capabilities frozen while comparing
the restored point to the authoritative post-dump source/outbox history and
external provider receipts. Reconcile every UNKNOWN and any post-dump
queue/outbox/spend effect before resuming; unresolved effects block release,
never imply zero cost or authorize a blind retry. This disposable workload
deliberately tests that older state is reconstructed, not that it is safe
to resume production. It does not prove production RPO/RTO, encryption,
retention or cross-system recovery.

The canonical fingerprint comparison is a hard unchanged gate. If the
restored ACL text differs only in ordering, it still fails until separately
reviewed semantic evidence establishes equivalence and the canonical
fingerprint contract is explicitly revised. Do not relax either migration
or restore validation merely to obtain a green test.

If the canonical gate rejects a restored catalog, exact existing fingerprint
query rows are captured in memory on each cluster with the identical
search_path. CI prints only schema category, sanitized schema object label,
counts, hashed rows and equality flags. ACL ordering is separately normalized
via pg_catalog aclexplode to compare role names, privilege and grant option
sets; this diagnostic does not alter catalog, ledger or acceptance criteria.
The actual canonical migration verifier still runs and must pass.

Second diagnostic additionally checks byte-identical non-ACL metadata for
each differing row, raw null-vs-explicit ACL flags, and effective relation
privilege sets after substituting PostgreSQL owner-default relation ACL via
acldefault only for NULL. Both catalogs use identical search_path and UTC.
This is diagnostic-only (including hashed effective ACLs and difference
counts); no direct permission changes, no fingerprint or ledger rewrite.

## Narrow disposable restore normalization

Actual PostgreSQL diagnostic established exactly seven owner-only table ACL
representations differed: artifact_receipt, budget, customer_session,
oidc_challenge, outbox, reservation and schema_migrations. Their source
ACLs were explicit and target NULL (implicit owner default); every other
catalog field and effective privilege was equal. The isolated restore
fixture may materialize these explicit defaults as original snapshot_owner
only, after verifying the exact source/ledger and exact approved table set,
source ACL equals PostgreSQL owner default, target ACL is NULL and no
PUBLIC/other principal is included. No permission is granted to any
application principal. Only GRANT ALL on the exact tables TO snapshot_owner
is used; no direct catalog writes or ledger changes. Before commit, full
original fingerprint, exact metadata and effective privilege sets must
match source. Otherwise the transaction rolls back and restore fails.
The original strict migration verifier runs again after commit, and
snapshot row hashes must remain unchanged. A negative fixture injects an
extra queue_runtime grant and requires rejection without remediation,
then rolls that grant back. This is not a general production restore
authority or permission repair tool; production security HOLD remains.

## Composite 011 recovery quarantine

The integrated disposable fixture now applies canonical 002–011 to the
source and restores it to an independent target with exact recovery roles.
The seven-table owner-default normalization allowlist is unchanged; any
new unexpected schema difference halts restore. In addition to the older
snapshot and strict ACL evidence, a challenge remains pending at the dump
point and is redeemed on the source after the dump. Only within the fully
isolated test clusters, historical target reads demonstrate the exact prior
point. Before any hypothetical exposure, the explicit recovery operator
atomically quarantines the target and the separate auditor observes one
session revoked and one pending challenge invalidated. Old retained token,
new session, pending/new challenge, new job, dispatch, and in-flight finish
are denied. Queue event count and unknown held budget are unchanged; strict
canonical migration remains idempotent. No external reconciliation,
production recovery release, verified RPO/RTO, or provider/spend activation
is proved; the production HOLD remains.

## Exact canonical 012 narrow extension

Actual #51 candidate f9b676d620c81f9c2a52e08de078b021e8b20474,
run 51196645900/job 158128977642, independently diagnosed the same seven
ACL representations plus **role_attempt** only. All eight had non-ACL
metadata identical and zero effective privilege differences; each source
ACL was explicit owner-default and target NULL. Every other catalog
category was byte-identical and source fingerprint/target ledger matched.
For the exact reviewed 012 migration pin only, the fixture allowlist now
includes role_attempt. All exact table-set, owner-default, original
fingerprint, role/effective ACL, row-hash and rollback checks remain.
An additional negative grant on role_attempt is rejected unchanged and
rolled back. No other 012 object is added; later unexpected differences
must be separately diagnosed and reviewed. No migration or production
permission changes, no release or external reconciliation.

## Exact canonical 014–016 narrow extensions

Actual #53 candidate 69f229c8bc12d44c99b712d4c2b41cb14f176540
run 51201208894/job 158144462015 diagnosed exactly twelve relation ACL
representations: prior eight plus production_dispatch (014),
ga4_live_observation and ga4_live_ok (015), browser_session_binding (016).
Every source ACL was explicit owner default and target NULL, all non-ACL
fields byte-identical, effective privilege differences zero, all other
catalog categories exact and source fingerprint/target ledger equal.
Only those four additions gated by their exact canonical migration pins
are admitted to the fixture normalization allowlist. No other table or
role is included. The original exact fingerprint, row hashes, effective
ACL checks, original negative grants and rollback stay unchanged;
each new object also must reject a deliberately injected unauthorized
SELECT grant without changing catalog and roll it back. This is isolated
fixture restoration only, not a production permission repair.

### Canonical 018 initial exact #56 diagnostic
Actual c37516ecefe772537d925a082d8f91793cfc3d87 run 51207878342/job
158166859563 rejected relation ACL serialization difference. Full catalog
diagnostic showed exactly 14 owner-only explicit -> NULL representations:
the prior 12 plus 017 customer_api_vault and tenant_model_allocation only.
Source fingerprint bb21a9787d81ab49a9e84e4895241ed291832571faf949acac478d5175645df7;
target f6dfc1d6ad70e4c9b4e4f161200e9d473afc077b3a84a10afa67b643067e57a5;
copied ledger identical, every non-ACL field identical; every category
except relation had zero differences, effective ACL differences zero.
Only those two exact 017 relations were added to the existing pin-gated
owner-default normalization, unchanged exact-table-set and full catalog
fingerprint checks. No 018 allowance. Negative extra-grant rollback runs
against both added relations. Actual fresh rerun required; no production
restore, customer data, or spend was performed.
