# Fresh customer business-read schema, local business migration boundary (review-only)

This is a separate v3 source/image proposal, not a change to the previously
verified v2 enrollment image, owner database, customer data or a production
migration order. It is an explicit feasible subset: profile read, read-only
GA4 observation/extended report, and operating budget read. All real provider
and payment actions remain closed. No actual customer identity or data is
approved by fixture evidence.

## Why a separate local business-migration phase is required

The existing reviewed `migrate_profile` (019) and `migrate_ga4_customer` (020)
authority requires a dedicated superuser migration login **and absent reader
roles**, whereas the v2 bootstrap precreates those roles and the v2 migration
phase only permits non-superuser snapshot_owner. Do not force role adoption,
rewrite their pinned migration functions or temporarily reopen customer TCP
admin. The separate new profile `business-read-v1` and new persisted phase
marker reject all previous product/owner volumes. An independently approved
fresh volume only, no remote/worker admin:

1. Bootstrap: local postgres OS peer smarton_admin, no TCP. Provision 17 of
   19 customer roles; defer profile_reader and ga4_customer_reader until
   reviewed 019/020. Strict 19 independently generated 64-hex SCRAM secrets
   supplied off-Git, nonce commitment and only **hashes of two deferred**
   password values committed in private root-admin-owned table. Four
   enrollment peers and canonical/model roles retain v2 boundaries;
   ga4_report_approver/writer are additionally dormant (no password/CONNECT).
2. Canonical migration: existing pinned 002–018 under snapshot_owner local
   peer, no TCP and bootstrap admin denied.
3. Business migration: independently explicit
   `SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED=1`. Only a distinct
   fixed local OS `smarton_business_admin` UID/GID 1175 maps to the existing
   smarton_admin for this phase; postgres/bootstrap UID and snapshot_owner
   denied, no TCP. Exact private socket, reviewed image paths/HBA, nonce
   marker, actual role/DB/authentication identity and deferred credential
   commitments verified. Separate operator JSON on stdin: version 1,
   clusterNonce, passwords containing only profile_reader, ga4_customer_reader
   and two distinct temporary migration role credentials profile_writer and
   profile_approver. Never emit or store those values in Git, argv, logs or
   ordinary chat. Invoke unchanged original 019/020 migration authority, then
   explicitly retire the two profile writer/approver passwords and CONNECT
   (no customer-side import/write path). Actual original provisional 019/020
   records use their existing reviewed ledger mechanism; **no change to
   canonical migration plan and no promotion of any SQL proposal**.

   The operator checks exact Git blob hashes of the following five reviewed
   proposals before SQL and applies them in one separate atomic overlay,
   preserving the original canonical ledger exactly. Separate private
   admin-owned review ledger records ordered source pin, source SHA256 and
   actual post-step catalog fingerprint; idempotent recheck verifies exact
   ledger, final catalog fingerprint, role mode/CONNECT and deferred reader
   SCRAM credentials without password rotation or schema reset. The exact
   order is from the reviewed integrated source, retaining relevant GA4
   proof fences rather than the old incomplete receipt format:

   - 046_ga4_extended_reports: `f8f53ad4e074fa96b38ee0775e5d0f520ca0928c`
   - ga4_answer_stream_v1: `da3868185408f9e09b8baf1982bd94671ca4c27c`
   - ga4_setup_proof_v1: `b586f5ecb83cd7c1a60d9839ae9e9fbb3a593de6`
   - ga4_report_proof_v1: `93b2f086cad8b4a8c4cd854d0f6974f268bc2a22`
   - customer_budget_read_v1: `c49943121920c0a2afe1a24614f0166567d81c42`

   This is a review-only isolated subset. Original 020 catalog fingerprint
   remains recorded as its exact pre-overlay ancestor, not overwritten; the
   private review ledger records overlay state, and no proposal versions are
   appended to snapshot_v1.schema_migrations. A future production review,
   signed backup/restore, role/data grants and migration authorization are
   still required. Do not run the original 020 verifier against modified
   overlay and falsely claim zero drift from its pre-overlay fingerprint.
4. Enrollment: four existing independent OS peers only, no business admin,
   migration or TCP; exact 19 reviewed 002–020 ledger rows, five ordered
   overlay pins and dormant writer credentials checked before actors admitted.
5. Runtime: validates same ledger and 19 runtime TLS roles; business admin,
   enrollment actors, migration owner, all worker/model/operator roles closed;
   no reopening or downgrade. Actual business app configures only 14
   customer roles, leaving other five product readers/request roles disabled.

No role or HBA fallback to the owner and no worker/collector/provider
execution, budget-spending, ad write or publication allowed by this package.

## Exact remaining blocked business routes

A13 current projection requires 021 followed by 022 atomic promotion, 023
preapproved model claim (grants role_attempt_runtime) and 024 source lineage
hardening. Do not expose the incomplete 021 reader by skipping its current
lineage gate. GM final view requires 051 final acceptance and 054/059/067;
051 requires the reviewed earlier hold, worker/source/review lineage tables
and functions. gm_accepted_display_v1 and customer_strategy_request_v1 both
explicitly require read_gm_customer_draft(bytea) from 067. Those cannot
legitimately be installed by a read-only subset while skipping/degrading their
worker and model authority dependencies. No stub, fabricated approved draft,
request queue or fake status. They remain closed pending a separately reviewed
complete dependency/admission plan with execution fences.

## Actual fixture target

Use actual isolated new v3 PG16 image and actual customer app, previous
enrollment actor exact approval/apply/revoke/audit for synthetic viewer, real
signed fixture OIDC/PKCE, private mTLS. Read six-source status and actual
enabled profile (five kinds), GA4 current observation and three report types,
current USD operating budget, and reject wrong period/other revoked viewer.
There is **no approved business record/source/budget allocation** in this
fixture, so the correct result is explicitly unavailable/404 and all source
statuses NOT_VERIFIED, not a fabricated result. Actual positive profile import
requires independent approved profile approver/writer and legitimate scoped
session; actual GA4 observations require external source permission and
independent credential/report receipt; budget displays require separate exact
snapshot_owner read approval and authorized budget/allocation/receipt. These
operator/data authorities are NOT created by schema installation. Do not
grant them through customer role or populate arbitrary synthetic rows as
superuser to make a false positive. Real customer data and provider calls remain
unverified. Existing old v2 approval proof and owner service untouched.
