# Review-only A14 historical input intake 034

The exact reviewed marketing-analytics envelope (w10-v1, skill SHA
`2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7`,
envelope SHA `ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169`)
requires three independent inputs. This proposal implements only
`campaign_receipts` and `experiment_definitions`, with provenance
`VERIFIED_JOB_INPUT`, never a replacement or alias for the separately
accepted A13 `A13_validated_aggregates` from proposal 026. No existing
026/A13 source or migration ledger is modified.

## Contract

An independent approver attests source authenticity, opaque non-personal
record identifiers, adult-only aggregate, no PII, consent and exact digest
of a typed batch (1–12 rows). The SQL validator and Python normalizer enforce
the same canonical ASCII format. A distinct record ID and source digest,
version 1–1000, exact source hash and bounded calendar window are required.
The historical campaign is a completed period: its observation follows the
period and cannot be future-dated. It records attested distinct adult cohort
size >=20, impressions >= cohort size, a defined click funnel with unknown
or suppressed clicks/conversions represented by null (positive counts below
20 rejected), nonnegative integer spend in explicitly supported currency
minor units. No estimates, exchange rates, identifiers of individuals, child
attributes, unrestricted text, raw telemetry or publication action are accepted.
These conservative rules may deny valid data outside the bounded schema;
do not infer missing counts, adult cohort size or spend. Amounts are historical
observations, never a budget reservation or authorization to spend.

Experiment definitions are separately approved immutable registered design
records, not observed performance. Their registration predates test start
and cannot be future-dated at intake; they identify a precise approved historical
baseline record ID, version and source hash, explicit metric/denominator and
minimum adult sample. Baseline observation precedes registration, baseline and
test do not overlap, matched-period comparisons have equal durations, historical
denominator and attested adult cohort satisfy minimum sample. Suppressed or
unknown denominators deny. No experiment result or invented metric can enter this
schema. The same independently approved campaign batch must be imported first.

## Scope and current authority

Roles `a14_history_approver`, `a14_history_importer` and
`a14_history_reader` are isolated login roles: no direct row mutation or
table read. Forced RLS and exact SECURITY DEFINER functions bind tenant,
viewer subject, exact A14 job, producer, generation, exact scope grant and
generation, reviewed role/model policy, role-job digest, consent and current
queue/lease/deadline. Consent max 24h. Import requires driver parameter log
suppression and exact approved byte digest. Both receipts must be imported,
current and linked before either is returned; the shared subject advisory
transaction lock serializes revocation of either source with paired read.
Records and append-only revocations remain immutable. Reader checks exact
restricted role/database, ACL, no inherited roles, fixed function search path,
canonical shape and actual digest; returns one exact trusted
`ArtifactInput` and `ApprovedEvidence`. All external reads remain disabled.

Source authenticity still depends on independently authorized human/provider
receipt verification; a hash, ID shape, or successful SQL check cannot
attest real data. This is the restricted input reader, not A14 worker
activation. Running reader requires actual role grant; no planned resolver,
atomic reserve/claim/dispatch integration, read-to-send race closure,
downstream A14 output linkage, A15 acceptance or GM generation is provided
by this proposal. Future worker must recheck both historical inputs plus the
distinct A13 aggregate at appropriate actual source/permit boundaries.
No ad publication, provider dispatch, source fetch, customer data, or actual
spend. No production activation or migration adoption.

## Evidence and prerequisites

Use the exact canonical schema authority through 018 (same fixture as
027) or independently verified integrated candidate. Role names above must
be created restricted before applying the review SQL, with no public or
inherited ACL expansion, and the importer must have parameter logging
disabled. New branch matcher `ops/roky-a14-history-intake*` contains a strict
disposable PG16 workflow matrix for concurrent revocation and independent
expiry. Harness uses clearly synthetic historic receipts and registered
designs with real PostgreSQL, actual queue lease/grant and fixture-only
budget hold; no A13 artifact is fabricated and the synthetic source-only
role job is intentionally not dispatch-valid. Each runs strict malformed
byte, exact cross-link version/hash/window, foreign scope, TTL, paired
revocation, RLS/ACL and no attempt/dispatch/usage checks. Local Python unit
run 4/4; actual PG16 CI required.
