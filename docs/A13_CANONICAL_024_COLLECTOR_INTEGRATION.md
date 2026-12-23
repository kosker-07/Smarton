# 024 canonical source lineage + collection lifecycle, isolated review candidate

Base must be the exact populated 024 candidate from the root (branch
`ops/roky-a13-canonical-024-populated`). Collector lifecycle source from
`acf4cefd...` (reviewed 90/94/90 matrix) is added without changing 020,
021, 022, 023 or 024 SQL source bytes, existing 023 verifier, or new 024 migration/operator.

Only preflight overlaps; it preserves both sets of flags and requires explicit
024 selected for production worker collection or re-collection. The exact
migrate dependency is still required, and the restricted collector optionally
requires all three 024 schema markers (owner-only helper, forced lineage RLS,
both projection entrypoints actually invoke the helper) before reading private
files or binding bytes. Production worker and explicit re-collection always
enable that guard; old proposal harnesses retain compatibility only.

Existing collector package isolation preserved: one exact job, no provider
retry on lost acknowledgement, no customer-mounted private files or writer
credential; re-collection database-only with writer credential and read-only
private volume. No changes to release flags, no actual provider connection.

Independent integrated fixture uses canonical 018–024 operator chain on
fresh real PG16 (not SQL proposal without ledger); actual browser HTTPS
and QueueWorker in success/denied/ambiguous scenarios. Before 024 the strict
collector must reject even valid 023. After 024 it verifies exact atomic
lineage, logging denial, successful/ambiguous collection, idempotent
re-collection, revoked GA4 grants before and after projection, denied
customer read/re-collection, immutable projection/lineage, and exact one
synthetic provider call. Browser never calls provider. Existing populated
two-cluster restore workflow also runs for the integrated branch because
its branch pattern covers all 024 branches.

Local observed 21/21 operator/package/runtime tests green; actual integrated
PG16 and Chromium runs are pending on exact hosted commit. No activation.
