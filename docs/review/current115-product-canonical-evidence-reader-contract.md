# Current115 normal product canonical evidence reader — HOLD

Scope: source-only interface contract for the independently reviewed normal
product metadata profile. No activation, grants, roles, SQL mutation,
credentials, provider, enrollment, epoch, or transport. The disposable
reviewer profile and its evidence are not normal product authorization.

## Existing legitimate readers (exact reviewed source)

- `internal/auth/session.py` (b53c9eb44eaa599cbaa09bb0bee10a950baf2958):
  `PostgresSessionAuthority.verify_digest` is server-only lookup of a
  protected session digest. It calls the canonical
  `snapshot_v1.resolve_customer_session` and returns the verified
  `Context(tenant,subject,mfa,can_submit)`, not an owner or reviewer decision.
  Do not re-label a caller-created Context or turn it into new identity proof.
- `internal/skills/role_attempts.py` (4a88c9bcec86e605891ccaf3a01a2c82301b2534):
  `RoleAttemptRepository.current` verifies the bound server ExecutionKey,
  exact role job, grant, lease and reservation authority. It does not attest
  the complete signed customer manifest, independent launch/config reviewer,
  or independent metadata action/receipt provenance.
- `internal/runtime/current115_metadata_application_repository.py`
  (488168c1325f730a5d0cd55f4d5b0b0e9abf6001) and
  `internal/db/current115_metadata_admission_v1.proposal.sql`
  (d0b0e8e9673226f2c59251506a682e5152c60b75):
  the combined collector and reviewer challenge/decision path are explicitly
  disposable-profile constrained. Its current combined context asserts
  `fixture_only=true`; its parser expects a disposable approval purpose.
  Do not call this collector for the normal product, change its discriminator,
  or broaden its existing grants.
- `internal/runtime/current115_product_metadata_intent.py` supplies a pure
  contract only, not a server identity verifier or transactional receipt.
  `ProductMetadataRepository.prepare()` remains closed.

## Missing normal product interface

A future separately reviewed, fixed, read-only canonical runtime operation
must reconstruct the exact normal product intent from current authoritative
rows under the legitimate original runtime session and the independently
approved product environment/identity profile. No generic SQL, root-peer
access, caller-selected tenant/actor/request/job/epoch, request-body authority,
or disposable receipt fallback. No fabricated history.

The server binds the operation to an actual authenticated customer request
and current server ExecutionKey; neither identifier is supplied by the UI
as authority. Existing customer session lookup and current runtime authority
are independent prerequisites. The reviewed composition must independently
prove the server-owned request/customer binding and current product identity
policy; there is no approved combined operation today.

The operation returns only the bounded normal-product intent fields after
checking, from canonical current sources, the request/run and deterministic
A01 job map, exact signed owner/operator manifest with its policy/limit
versions, current independent launch/config review, current lease/attempt and
generation, current approved source/plan/request/config commitments, active
held reservation with exact amount/reference commitments, product environment
identity, product independent reviewer identity policy, and distinct named
actors. No raw secrets, key material, payload, tokens, or existence oracle
across tenants. Read-only means no persisted side effects, not no locks:
transaction consistency/locking must be independently measured and approved;
all subsequent writes must independently recheck current scope.

The owner and independent reviewer decisions remain separate existing
application operations. Explicit UI action plus fresh verified reviewer
identity must be bound to the exact stored product intent; no admission by
login, a claimed receipt digest, or an observation object. A later reviewed
transaction must recheck expiry/revocation/current scope and consume one-shot
receipt atomically. This read operation cannot consume, allocate or authorize
anything; even successful observation is not approval.

## Acceptance and compatibility

1. Default-off closed repository: no connection, data disclosure or fallback.
2. Actual server customer context and bound runtime authority independently
   reject wrong tenant/subject/job, wrong role, missing/expired/revoked
   session or lease, stale generation, wrong manifest/limit/policy, and
   changed hold/ref/source/plan/config.
3. Existing fixture parser, scope gates, owner/reviewer/action store and
   historical ACL/catalog remain byte-identical; fixture provenance is not
   valid for normal product.
4. An isolated approved actual PG test must prove legitimate read identity,
   exact canonical source equality, no state/credential read/write leakage,
   wrong-scope rejection, and consistent current witness under expiry/revoke
   or concurrent change. Test only a newly authorized synthetic request with
   the independently reviewed product profile; no persisted invented history.
5. No normal product observation, decision or positive allocation is claimed
   until the missing product identity/environment authority and scoped
   canonical reader are independently reviewed and genuinely available.

Current result: **HOLD_PRODUCT_AUTHORITY_NOT_REVIEWED**. No implementation
of the missing privileged database operation or new runtime authorization in
this contract. Existing legitimate readers cannot establish the combined
normal product proof today.
