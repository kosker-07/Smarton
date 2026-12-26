# Normal product step-up callback transaction (source review)

The existing customer `PostgresAuthorizationChallenges` commits state claim
and nonce redemption independently; `AuthorizationCoordinator` performs
customer session issuance. Neither operation is a durable independent
metadata-review receipt. The disposable native reviewer callback is also
not normal product authority. Preserve their existing bodies/roles/routes.

## Minimal product transaction

The new proposed separate schema `current115_product_stepup_v1` uses three
append-only states (issued, claimed, consumed) and existing exact durable
metadata UI action and review-decision tables. It adds no grants or role.
No raw code, token, cookie, PKCE verifier, credential, or external identity
is stored. Existing metadata review nonce and distinct OIDC step-up nonce
are different values; state/nonce/PKCE/browser/claim are digests bound to
one exact tenant, subject, customer request, product intent, independent
reviewer policy and actual explicit action.

* Establish actual product owner decision and current canonical witness
  through independently reviewed legitimate product operations; current
  owner metadata scope is disposable-only and cannot be repurposed.
* Use existing UI-action semantics to persist explicit approve/deny, with
  product-specific intent/identity policy and independently verified actor.
  Existing fixture RPCs are not product RPCs. No action from login.
* `open_stepup`: new protected server state after exact persisted action.
  `claim_stepup`: atomically claims exact state/nonce/PKCE/browser tuple
  before an independently permitted code exchange; unknown/failure is
  terminal, not retried. Product issuer, audience, policy and actor from a
  separately approved protected configuration. Not token/request config.
* Callback validates actual state, code/PKCE, exact issuer/audience, signed
  fresh identity and MFA via existing OIDCIdentityVerifier. Its nonce
  redemption closure calls ONLY `finish_stepup` in the same transaction.
  The fixed RPC rechecks product owner/current authority under canonical
  tenant/shared and metadata/exclusive lock order, exact product challenge,
  action, claim, actor, nonce and expiry. Append nonce consumption plus
  review_decision in a single subtransaction. On failure or duplicate,
  both roll back. Commit only after existing verifier returns exactly the
  expected independent VerifiedIdentity; exception/ambiguous commit HOLD,
  no retry or actual provider/send authorization. No generic recorder.
* Product `enabled()` and `product_scope_current()` are hard false in
  proposed source. The missing reviewed product owner/current source and
  issuer/actor policy must be supplied before any positive. No client field,
  custom GUC, arbitrary callback or receipt digest is product authority.
  Existing reviewer role is not newly granted anything.

## Separate disposable product test policy (not activated here)

Independent review before ANY positive. Fresh private archived PG16 sandbox,
distinct root-protected approval purpose
`SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_V1`; exact independently
verified container/volume/cluster/journal/plan/request/manifest/environment
commitment, no production data/accounts/credentials. Test-only product
profile `current115-product-a01-metadata-test-v1` and separate test audience
`smarton-product-metadata-review-test-v1`. Generated RSA keys and locally
signed synthetic identities; exact independent synthetic actor mapping,
separate customer/owner/operator/worker/launch/config reviewer/reviewer/broker.
No live issuer or external exchange. The existing production product
profile and audience cannot accept the test discriminator. Test overlay
must be separately independently reviewed and pin exact source; never
replace the product profile/gates in production or the old reviewer fixture.
No test approval or receipt may be exported into another catalog.

The test-specific variant shares the reviewed transaction algorithm and
schema, without a runtime toggle: separately reviewed test-only source
discriminator/policy, scoped to the exact authorized scratch slot. It
requires genuine newly constructed canonical customer request/owner intent,
lease/held reservation/current launch and actual independent product-test
explicit action; **no seed or copied reviewer fixture receipt**. Missing
normal-product owner/current and action-admission operations must be
implemented/reviewed first. This source deliberately does not implement
those missing product authority operations by relaxing old guards.

Positive test after review: actual product-test state, one claim, actual
RS256 signature of synthetic product-test token via exact scoped policy,
one callback nonce consumption + one durable review receipt within same
transaction. Check receipt exact and non-authorizing, no epoch/provider.
Negative tests: wrong issuer/audience/actor/MFA/scope/cookie/state/PKCE,
expiry/revoke/current change, replay state and nonce, duplicate action,
wrong session, concurrent competing claims and callback finalization,
forced rollback after proposed receipt, failed receipt insertion rolls
back nonce consumption, ambiguous commit never retries. Verify old roles,
ACLs, catalog, provider/broker/usage/epoch unchanged, complete sandbox
retirement. Production remains independently HOLD throughout.

## Current candidate proof boundary

Source-only DDL proposal plus dormant test probe. No test overlay, actual
state or receipt activation in this candidate. A separately approved
product code/token exchange adapter is needed for production. No real
supplier/provider/token/credential or customer request may be used.
