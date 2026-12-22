# Optional trusted server HTTP cookie bridge (not activated)

Base #30 exact 91f07df2b1f66ab2f8c03d64abd44d9b146b2393 + exact #31
66170d7461d251bc2fd6d94834a8a49dc47e7d2e callback source. #31 ancestry from
#29 did not contain the full runtime/panel/security composite, so manual
integration preserved #30 files and imported only exact callback delta;
overlapping signed verifier/doc/tests are byte-identical. No existing
runtime gate or launch behavior was removed.

SessionCookieBridge is a separate trusted composition component, not wired
to the shipping process. No public login or OIDC callback route is mounted:
actual provider selection and configuration, code exchange, exact callback
query parsing, trusted browser binding and browser client adaptation remain
blocked. The trusted server invokes complete_callback only after validated
coordinator callback; it accepts exact CallbackResult whose opaque DB
session is independently verified, clears the encrypted challenge cookie,
sets host-only __Host-smarton-session with Secure, HttpOnly, SameSite=Strict,
Path=/, Max-Age=300 and fixed 303 /customer/ without token body. Cookie
freshness is never trusted instead of checking database session expiry.
No token is placed in HTML, JSON, browser storage, logs or JavaScript.

Protected API routes are forwarded internally to the existing verified
bearer service solely from the parsed host cookie. Client Authorization,
spoof identity headers, malformed/duplicate cookie names, query strings,
foreign origins and insecure/wrong hosts are refused. POST requires exact
same HTTPS Origin plus custom X-SMARTON-CSRF: 1 (non-simple header/preflight
guard, not a secret); any supplied Sec-Fetch-Site must be same-origin for
POST. There is no CORS grant. TLS scheme is taken from the trusted WSGI
server, not arbitrary forwarded headers. Status GET returns only
authenticated true/false; logout POST validates origin/CSRF, verifies the
current DB session, revokes using that verified identity and clears the
cookie only after confirmed revocation (or no supplied session token).
Uncertain verification/revocation returns 503 and preserves the valid-format
retry cookie rather than falsely claiming server logout. A temporarily
inactive membership can hide a still-live token from the resolver; therefore
an unresolved valid token also is not proof of logout or expiry. Status and
protected 401 retain that cookie until the token is conclusively revoked.
Existing confirmed revoked/expired authorization still denies access. Provider outage holds protected
routes but does not prevent local session revocation. No login, budget or
provider execution endpoint is added.

Existing UnconfiguredIdentityRuntime remains intact; production still
blocks protected routes until genuine trusted identity and configured
browser transport exist. Current browser panel uses prior in-memory token
contract; no change to it in this candidate.

Dedicated CI runs actual disposable PostgreSQL 002–008 and localhost HTTPS
with an ephemeral test-only self-signed certificate, a signed synthetic
exchange and actual durable callback claim/nonce redemption/session issuer.
A test-only server route feeds the already validated callback result into
the cookie completion method; this route is not shipped. Tests verify exact
cookie flags, fixed redirect, status, scoped snapshot/queue, duplicate
replay, CSRF, hostile origin, duplicate cookies/query, no client bearer,
provider outage and logout revocation, stale cookie denial. No external
provider, customer identity, production certificate, spend or live deploy
is involved. Unit tests cover local parsing, failure/uncertainty and hold.

Historical interim review correction preserved the valid-format retry cookie and
returns 503 if resolver returns no identity or revocation is unconfirmed.
Actual regression deactivates membership, attempts logout (503, no cookie
clear), restores membership (retained token can retry), then confirms actual
revocation and denial. That interim was deliberately fail-closed, not the final logout
solution for inactive members. The additive execute-only digest-based solution follows below.

### Canonical 010 digest-only revocation (provisional after 009)

The final fix removes the membership resolver from logout. New
execute-only session_revoker function takes exactly 32-byte digest,
uses empty tenant context and exact transaction-local digest for a
role-gated RLS update, and sets revoked_at independent of membership.
It returns the same committed True for absent, already revoked or
newly revoked valid digests, never returns identity or count. The old
identity-bound revoke remains for existing internal clients. Runtime
readiness allows exactly the two reviewed revoker routines and no
direct row access; resolver and issuer cannot execute the new function.
Malformed token or uncertain database transaction never claims success
and retains retry cookie. On confirmed digest revocation the bridge
clears its host cookie. Actual fixture first applies pinned 002–009,
seeds a historical session, upgrades only 010, verifies old ledger and
historical session preservation, revokes it by digest. HTTPS fixture then
deactivates membership, logs out by digest, restores membership and proves
the retained cookie cannot authenticate. Repeat/unknown digests receive
the same acknowledgment; revoked state is persisted. No real login
configuration or production publication.

010's canonical predecessor is the corrected exact 009 candidate
da3a723224d5460bfd127edab67cc6b12e6ac2f4, SHA-256
de55ecc76051fa56aa0cafc91d6680c3a7675cb3879c9b1d46c959ee6f45211b.
Its accepted-predecessor independent PASS/test-evidence/reviewer constraints
and all associated assertions are retained unchanged; the 010 manifest
appends only its own pin and extends expected historical upgrade tails.
