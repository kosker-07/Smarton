# Corrected115 A01 metadata enrollment — exact reusable primitives and next implementation seam

Design-only continuation of the independent metadata enrollment review.
No callback/transport role activation, data modification, grant, credential
material, provider call, main/production deployment, or epoch allocation.

## Confirmed same-catalog native parent

Strict actual launch source `6355bcba7b6eaba732185c0d852131b31d081bb7`,
[run 51878359647 / job 160391608492](https://github.com/kosker-07/Smarton/actions/runs/51878359647/job/160391608492):
260 grouped checks (193 stack, 54 claim/launch, 13 native browser), no failures.
The actual new native signed request, independent START, original five-stage
signed owner manifest, two genuine profile versions, exact A01 mapped job,
canonical hold, derived authority, actual current generation-1 attempt,
independent launch approval, and durable canonical PRESEND/observed request
were verified together. The read-only peer witness held actual current request,
run, manifest, launch, queue, attempt and provider-approval rows. Wrong
tenant/plan/payload/lease and replay cases denied. No prior broker binding,
send enable, broker request, dispatch or usage. Temporary roles retired and
original source remained offline/unchanged; target scratch destroyed. That
historical lease must not be reused.

Important correction: actual durable `manifest_launch_observed` is part of
the proven launch path (see `launch_exact_durable_observed_request`). An
observer must validate that row, not demand its absence. Launch observation is
not broker binding or dispatch. Broker epoch is still absent.

## Reusable native canonical primitives (no repin)

| Existing primitive | Verified decision or responsibility | Limitation |
| --- | --- | --- |
| Native signed request and separate START/POLICY actor scopes, exact immutable run mapping | Browser and independent START receipt; duplicate START denied | The native request is not owner consent to broker enrollment. |
| `snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb)` and matching revoke | Existing independent POLICY owner/START operator/subject separation, exact signed manifest validity, bounded owner cap and expiry; conflict/replay deny | Owner authorizes stage envelope only, not metadata enrollment or a broker actor. |
| `snapshot_v1.prepare_manifest_a01(...)`, independently approved `reserve_a01_operating(...)`, `derive_manifest_a01(...)` | Actual exact prepared source/plan, canonical HELD reservation, generation, provider request commitment and one-shot prepare/derive | Budget hold does not confer provider/metadata/key permission. Reuse its existing ref/generation and current gate, never create a parallel budget. |
| Existing runtime claim/current and A01 claim fence | Actual original queue/attempt, exact worker generation and lease, wrong tenant deny, durable attempt created | No broker metadata or transport authority. |
| `snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)`, matching revoke; `manifest_launch_observe_presend()` | Existing dedicated reviewer, exact plan/request/payload, independent actor and current lease, conflict/replay deny; actual current PRESEND and durable observed attempt | Reviewer login binding is existing offline administrative setup; this verifies launch only, not broker enrollment and not a reusable multi-tenant reviewer workflow. |
| Existing `attest_broker_launch` and `request_broker_launch` | Installed metadata RPC bodies/ACLs measured exact on current115 | Both require a pre-existing exact broker binding with epoch. Historical signed process prerequisite fingerprint differs and stays HOLD. No existing enrollment RPC. |

Source inventory (exact reviewed tree):
`customer_strategy_manifest_v1.proposal.sql` blob
a78d0e8179bcc50a783b703a18a7469ad1ef12de;
`customer_strategy_manifest_a01_openai_derivation.proposal.sql` blob
12694b1963f5f4877ef27075b60994f685a07789;
`035_a01_atomic_hold.proposal.sql` blob
a965fdcf83ca2a5ab6150cf7bdcc40751f8659cb;
`customer_strategy_manifest_a01_openai_runtime.proposal.sql` blob
0984564d9f869abf3be99b28437ce89723d65948;
`customer_strategy_manifest_openai_launch_observation.proposal.sql` blob
e23ff68eb37f366e4496aa8b3c0df5f9bae669af.
Exact actual catalog comparators remain the independently reviewed installed
fingerprints; source blobs alone do not authorize a deployment.

Critical session boundary: existing `manifest_a01_runtime_current` requires
the original runtime session_user and exact worker/tenant scope; existing
`manifest_launch_plan` is constrained to launch reviewer/runtime sessions.
Their exact current guard routines are not a callable authorization API for a
new metadata reviewer or owner. Neither role impersonation nor expanding
historical function grants or setting arbitrary GUCs is a permissible way
to reuse them. The existing PRESEND/observed row proves the earlier canonical
review/current transition but does not prove later current authority. A future
metadata capability must independently revalidate the same current semantics
under its own explicitly reviewed legitimate transaction boundary, or remain
HOLD. The locked read-only root witness is evidence for review, not the
application admission decision.

## Concrete non-activating next seam

The pure `current115_a01_metadata_review_intent` module is a deterministic,
closed review-intent commitment contract. It has no database connector,
provider interface, role/permission API, epoch allocator, authorization flag,
or enrollment action. Unknown fields (including an epoch, raw credential or
payload, provider URL, or send flag) deny. It accepts only a first-slot
fixture review with no observed broker binding or epoch, the exact A01 mapped
job/generation/PRESEND/observed launch, existing held-budget and credential-ref
commitments, exact owner/worker/operator/reviewer/broker identities, current
profile/native request identity, exact distinct metadata-review native approval digest/purpose and scratch identity commitment, and original bounded review windows. The
digest binds those references; every return remains
`HOLD_METADATA_ENROLLMENT_NOT_IMPLEMENTED`. A digest from the caller is not
a verified witness, signature, independent approval, or grant.

The previous prospective launch approval purpose is rejected by this new metadata-review intent. The exact distinct negative/metadata-only root operator scope and nonsecret physical scratch identity recipe (image, volume, private network, readonly approval mount, original immutable source and verified destruction) are missing review prerequisites, not implied by a fixture digest.

For actual use, a separately reviewed root-peer or application read-only
collector must reconstruct the intent under a current locked snapshot from
the existing records, not request parameters. The existing strict native
launch receipt's in-memory witness lacks some intent commitments and must not
be retroactively augmented with synthetic values. Specifically:
* `manifest_launch_approval` / actual `manifest_launch_observed` must supply
  exact plan/source commitments and attempt ID tied to the current request.
* Existing `role_attempt_grant`, canonical A01 hold binding, reservation and
  provider approval must supply the actual reservation identity/generation,
  a reviewed canonical commitment of the held reservation scope and its
  expiry; no additional budget or replacement approval. Define the exact
  nonsecret hold digest recipe during implementation review, including
  current authority/approval lineage and amount/state/expiry. A synthetic
  digest is not sufficient.
* Existing credential reference generation metadata must be committed without
  reading key/ciphertext or storing raw provider credentials. The exact
  nonsecret commitment recipe is a review prerequisite; do not assume one
  from the intent fixture.
* New independent broker-metadata reviewer and proposed broker identities
  require explicit scoped enrollment, current membership and a dedicated
  immutable independent decision over the entire intent. Existing owner
  manifest and launch approval do not satisfy it. The pure intent does not
  authenticate these actors.
* A canonical transaction must allocate, persist and re-read the real broker
  epoch only after approval, with no caller-provided epoch. There is no
  current application RPC and no valid epoch in the launch-only receipt.

## Implementation milestones and release gates

1. Review this closed intent and exact source/current native evidence.
   Decide the missing immutable independent decision record, its actor
   enrollment, and exact nonsecret hold/ref commitment recipes. No existing
   callback or generic table grant changes. No need to repeat historical
   dormant tests merely to re-state the gap.
2. Design an owner-only, default-off enrollment transaction in a distinct
   reviewed capability, restricted to exact dedicated current signed A01
   request/manifest/launch/observed attempt and current independent approval,
   current held budget and scope. Serialize one-shot allocation/revocation;
   actual committed epoch is output, never input. Reject prior slot,
   replay, wrong scope, stale generation, expiry, revoke, or concurrency
   conflict. No key, challenge, send, transport grant, or dispatch. The
   existing historical RLS/session actor constraints are not silently changed.
3. Independently review exact implementation and activation/cleanup boundary.
   At most one fresh disposable native request with legitimate independent
   decision, then prove actual durable metadata enrollment, same-catalog
   current launch and actual epoch, replay/race/tenant and revocation
   negatives. Retire exact temporary roles and scratch, preserve original
   catalog and GM holds; inspect actual cleanup rather than planned code.
4. Normal multi-tenant product support remains a separate required milestone:
   existing A01 broker binding is singleton by broker login, as is historical
   launch reviewer mapping. A first empty-slot review cannot be called a
   multi-tenant application release. A scoped per-run/per-role allocation and
   approved process-role model must receive independent design and migration
   review preserving existing historical routes/denials.
5. Only after actual canonical metadata, separate callback/wire and response
   custody review may be considered. Do not infer successful transport,
   A01 acceptance, further four stages or live-ready from metadata intent or
   enrollment. Current user-facing first-stage milestone is genuine signed
   native launch/PRESEND; product provider/acceptance is still HOLD.

This source-only seam does not replace the existing default-off admission
proposal review or alter the current catalog.
