# A13 read-only analysis projection — 021 review candidate, NOT activation

The actual worker only runs A13 marketing-attribution. It stores exact
canonical normalized bytes in a private content-addressed file after the
role attempt commits, then records A13 artifact receipt and transitions the
queue to REVIEW_PENDING. This is analysis, not a GM strategy; never represent
the result as final, executed, published, funded or independently accepted
unless the exact review state says so. ACCEPTED is still A13 analysis only.

## Trust separation

- Separate operator-authorized collector, worker UID, private directory 0700,
  exact file 0600, no symlink/hardlink/path traversal, no file enumeration,
  verified SHA against the committed database attempt. Customer process never
  mounts this volume and never receives raw bytes, hashes, IDs or usage.
- Role a13_projection_writer can execute only fixed binding and publication
  functions. Collector receives ExecutionKey from trusted orchestration,
  never a browser. A collector passes raw normalized bytes as an extended-
  protocol bound parameter; database hashes them again against the committed
  attempt and validates exact receipt/queue/audit lineage before extracting
  finite action codes/confidence/evidence count. It stores no raw bytes.
  PostgreSQL parameter logging must be verified disabled (both limits 0) and
  no raw parameter/audit capture may be present before any collector runs.
  Existing role credentials, operator/migration configuration and database
  verification are not modified in this proposal.
- Reader role a13_customer_reader: fixed opaque 32-byte current customer
  session digest only. No tenant/job/receipt selector. Recovery lock, active
  MFA viewer, current queue grant, exact latest admitted job, worker A13,
  immutable attempt plus provider usage and exact artifact review lineage.
  Missing/incomplete/unverified/rejected is 404 without previous-draft fallback.
  Customer HTTP composition must do actual browser generation/view fence
  before and after read, no bearer/caller-supplied tenant, fixed path and
  no-store. This proposal does NOT wire a customer route.
- Only kind, source, actionCodes, modelConfidence, evidenceCount,
  reviewState, finalStrategy:false go to the customer. Confidence is
  model-provided confidence, not calibrated probability. No fabricated prose.

## Current verifications / holds

Local tests parse actual normalized A13 fixture output using the exact
reviewed contract loader and actual private worker file store.
No PostgreSQL/client, role creation, network, provider or payment call was
made locally. SQL is a **review-only proposal**. Before 021 can be considered,
build an actual PostgreSQL strict test fixture using real production-shaped
approved role attempt, actual 014 usage receipt and 009 artifact registration,
queue transition, and existing 020 migration/role catalog. Inject synthetic
inputs only. Required negatives: fixture-only attempt, mismatched output/raw
SHA, missing usage receipt, mismatched usage, no independent PRECOMMIT/FINISH,
missing draft receipt, wrong subject/tenant, old queue generation, newer
incomplete job, expired or revoked session/grant, recovery quarantine,
unauthorized direct grants, rejected review, malformed projected fields.
Check actual catalog and ACL fingerprints, 020 history untouched, role
provisioning no adoption, atomic migration, backup/restore quarantine,
concurrent grant/session revocation, exact browser stale-response fences.
No automatic migration/activation/export/customer route from this proposal.

## Blocking existing worker lifecycle mismatch

The actual QueueWorker.tick registers artifact receipt before queue.finish.
However migration009 record_artifact_receipt requires queue producer and
draft_sha256 to match the artifact; migration004 queue constraint means
both values are NULL while RUNNING, and only queue.finish writes them when
state becomes REVIEW_PENDING. The worker therefore cannot complete this
sequence on the actual DB. A separate independently reviewed atomic
promotion transaction is necessary. Do not loosen receipt/queue invariants
or claim that a customer-ready draft already exists.

The new PG fixture intentionally proves receipt-before-finish denial,
then separately invokes queue.finish and receipt registration in the
opposite order on a disposable database solely to establish downstream
projection eligibility. This is not a production worker change, no
service is exposed, and the collector must deny the intermediate
queue-finished/missing-receipt state.
