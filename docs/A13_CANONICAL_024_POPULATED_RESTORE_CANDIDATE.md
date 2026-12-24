# Review candidate: explicit 023 → 024 source-lineage adoption and populated restore

**No production activation.** Reviewed candidate SQL copied byte-identically from commit
`75b5208de523f50312b735666e4e036dbb5458c4`, SHA256
`b12da4deafba5b48fa7ca586bdf9e84d4237d214e79cee44249b01157c84e4ae`.
Build on the exact 023 review candidate `c15551c6cceff76232edd19695221947539e1d35`.
No previous migration source or 023 verifier is modified.

* Dedicated new operator, admin/CA mounts only, explicit 024 flag, no customer/worker/provider mounts.
* 023 exact ledger and live catalog required before 024; same advisory lock, one transaction,
  pinned SQL, no guessed legacy links, no role creation and no auto-adoption. Idempotent only
  for exact current 024 catalog and ledger. Old verifier refuses 024. Restricted owner verifier
  checks lineage RLS, helper owner-only ACL, and existing exact A13 entrypoint ACLs.
* The existing customer startup verifier selects 024 only on a separate explicit flag with
  existing A13, GA4 and profile authorization. Old/default flag still selects 023 and refuses 024.
* Actual fixture builds two isolated PG16 clusters, uses real QueueWorker preapproved claim,
  reservation, encrypted synthetic key, one synthetic in-process provider callback, real
  transport/parser/usage receipt/promotion/collector and exact artifact file; no API or external
  provider contact. Captures populated projection and source lineage in source before pg_dump.
* Exact counts/digests for every schema table plus ledger/catalog equivalence before quarantine;
  only previous audited owner-default ACL materialization is allowed. Drift must fail closed.
  Target has no customer access until quarantine checks. Old session and exact private bytes
  cannot regain collector/customer authority. Source still serves the exact persisted draft.
* Private artifact copy test uses fixture bytes only, not real provider content, and is separately
  deleted. No private volume is included in the PG archive. DB archive is private and removed.
* Test workflow runs strictly on review branch pattern, distinct clusters, no production access.
  Result contract requires no external provider calls, one synthetic callback, populated actual
  worker evidence, actual pg_dump/restore, exact immutable row checks and quarantine.
* Local evidence: 5 unit tests passed; PG16 + Docker + pg_dump unavailable in this local executor.
  Actual two-cluster result must come from the exact candidate's hosted workflow and must not
  be reported green until that run succeeds.
