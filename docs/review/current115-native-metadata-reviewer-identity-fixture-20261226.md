# Current115 independent native metadata reviewer — isolated fixture HOLD

Separate reviewer identity source/profile for the future actual durable
metadata-review UI. Not an authentication deployment, user enrollment,
metadata decision, broker epoch, enrollment or provider path.

- Realm `smarton-metadata-reviewers-fixture`, exact issuer
  `https://identity.metadata-reviewer.smarton.invalid/realms/smarton-metadata-reviewers-fixture`,
  confidential client/single audience `smarton-metadata-review-v1` and exact
  callback `https://metadata-reviewer.smarton.invalid/review/oidc/callback`.
  The reserved .invalid hosts are private synthetic fixture names only; no real
  DNS, public port, existing customer/owner/GA4 IdP or shared database.
- The new package uses the same pinned optimized Keycloak 26.8.4 base, with a
  **disabled** reviewer realm/client, zero users, no client secret, no
  identity federation, no service account, no direct grants/implicit flow/
  refresh tokens; exact PKCE S256 and fresh password+OTP ACR2/AMR pwd+mfa
  authenticators. Its literal entrypoint always exits 78. There is no active
  realm generation, enabling switch, password, TLS material or DB operation.
- The pure native reviewer module fixes issuer/audience/redirect and
  authorization URL. It reuses the exact existing signed ID-token verifier
  with vetted issuer keys and a server-owned mapping from reviewer realm
  UUID to the exact independent actor `VerifiedIdentity(tenant, reviewerActor,
  True)`. It rejects owner/customer/operator/worker/launch/A15/proposed
  broker identity overlap, foreign issuer/audience, missing password or MFA,
  stale/replayed nonce, and decision/approval claims. Its output is
  **authentication only**, not action proof; no user names or claims from
  the browser are trusted for reviewer enrollment. The trusted future service
  must already have validated exact code/state/PKCE and use atomic durable
  purpose-specific nonce redemption, not the in-memory unit fixture.

## Future separately approved scratch sequence

1. Before the short original A01 lease, independently review a new disposable
   native reviewer scope (purpose distinct from launch-only or transport);
   create dedicated private reviewer identity DB, fresh synthetic users and
   separate issuer/client signing material, exact private TLS CA/host and
   vetted independent reviewer binding/service identity. Never copy
   customer/GA4/owner identities, keys or sessions. The new protected root
   approval/cluster/role grants and all actual identity inputs are currently
   null; a separate independently reviewed activation artifact is required.
   The closed package here cannot start any realm.
2. Fresh current115 original signed native customer request, independently
   approved owner all-five manifest, A01 canonical claim and current actual
   launch/PRESEND, canonical held/ref commitments, explicit metadata-owner
   decision and operator-opened challenge. Prior launch-only source
   6355bcba / run 51878359647 was destroyed; its lease is not reusable. No
   stale/renewed/replayed scope, invented hold/ref, old callbacks or broker
   epoch. New minimal service grants only after independent approval.
3. Independent native **initial authentication** (separately persisted
   server-owned OIDC state, nonce and PKCE, fresh password and OTP). Login
   merely maps the server-owned reviewer identity; no approval or action
   receipt follows from authentication. Explicit GET
   `/review/metadata/decision` displays the exact durable nonsecret intent.
   The POST to the same path uses only server-owned reviewer session,
   `state_token`, `csrf_token`, `choice=APPROVE_METADATA_ONLY|DENY_METADATA_ONLY`.
   The separate metadata UI store must persist actual action evidence and
   refuse wrong scope, replay and decline. Raw tokens are never logged.
4. Only after the actual explicit action, a **separate step-up** with fresh
   independently persisted state/nonce/PKCE, same actor and fixed audience,
   still inside original current lease, then actual reviewed service consumes
   the step-up plus durable action for the exact independent decision.
   Authentication is never native Keycloak consent or an approval claim;
   no generic actor, action digest or tenant supplied by browser. All actual
   state/action/receipt/owner/current guards and atomic commit belong to the
   separately reviewed UI/metadata implementation, not this module.

The first native fixture and explicit UI decision are not yet executed.
There are no broker binding/epoch, metadata transport, key, worker
dispatch, production changes, provider calls or real reviewer/customer
data. Offline token/scope tests use synthetic signatures and no network;
the narrow cold image proof only verifies disabled source/package/HOLD.
