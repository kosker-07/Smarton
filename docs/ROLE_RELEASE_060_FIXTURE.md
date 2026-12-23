# 060 review-only actual migration / ledger advancement

Exact accepted 058 commit 3e005c24ea22e2cfc6282d5af3705ed5ae9ce9ff,
run 51315229290, 849/849 (39 roles, 79 tables, 313 populated fixture rows).
Exact accepted 059 commit 0620e41e590d419beececc274b81b624a7716cef,
run 51324085759, 591/591 with separate GM EVIDENCE, PASS, ACCEPT, current
and revoked process authorities. New manifest contains 26 ordered pinned SQL
files, 40 exact restricted roles, updated 62 helper body/owner pins (059
adds source-only reviewer). Prior 058 manifest and all historical canonical
migration verifiers remain unchanged.

The new operator is a **test-only fixture** module; no production entrypoint,
approval flag or final canonical migration is registered. Explicit fixture
environment and local disposable PG ports are mandatory. It first reproduces
exact 058 catalog and effective ACL fingerprints from independently accepted
evidence before applying 059. Two fresh full transactional rollback rehearsals
must reproduce the same new 059-combined candidate catalog/ACL. Invalid
manifest, compiled SQL, missing helper pin, final approval and wrong catalog
are rejected and leave exact 024 ledger, catalog and roles untouched.

A third disposable transaction applies all 26 SQL files, verifies all role
ACLs and 62 exact helper body/owner pins, then advances **only the disposable
test ledger** with sentinel 060_disposable_review_release. Old 024 verifier
must reject the new marker; repeat is idempotent. The final evidence is not
written as an approval or into expected production release manifest fields.
No admin or customer secrets, actual external identity or provider calls.

Real synthetic-session HTTPS customer application starts through actual
verify-full restricted PostgreSQL credential factories. After dump/restore
to distinct PG16 cluster with fresh credentials, every fixture row, schema
catalog, effective ACL, helper pin and fixture ledger must match. Recovery
quarantine denies old sessions and customer readiness; source remains
available. Synthetic identity only, no real customer login or external GPT
output. Existing 058 populated chain and 059 independent process acceptance
are prior evidence, not weakened/rewritten.

## Required independent signoff before a real deployment

1. Independently accept exact final 060 source commit, fresh real fixture
   output, final catalog/ACL and manifest raw hashes, all 058+059 evidence,
   and explicit production migration version/ledger adoption mechanism.
2. Confirm operator-only identity, isolated secrets, production backup,
   tested quarantine/restore, and exact release/rollback decision with owner.
3. Obtain real customer's secure OIDC/MFA configuration, read-only GA4 access
   and approved customer OpenAI API-key mode, encrypted storage and actual
   100 USD adjustable monthly total budget proof. No developer plan or
   synthetic callback substituted for the approved API mode.
4. Real provider/customer login/GA4 and one real GPT draft must pass separately
   with all source and independent review gates; no publishing or ad spending.
5. Actual production domain/HTTPS deployment only after explicit required
   authorization and independently verified end-to-end acceptance.

Do not turn the review manifest into a final approval or deploy the disposable
fixture ledger marker. The actual production migration/operator remains a
separate independently reviewed release task.
