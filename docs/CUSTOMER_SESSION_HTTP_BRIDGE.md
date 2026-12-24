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
query parsing and trusted browser binding remain blocked. The trusted server invokes complete_callback only after validated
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
server, not arbitrary forwarded headers. Status GET returns authenticated false or authenticated true with
a nonsecret, opaque HMAC-derived session view tag; logout POST validates origin/CSRF, verifies the
current DB session in the historical pre-010 design; the current implementation
revokes by exact digest and deliberately never mutates the session cookie
on logout, as described below.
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
browser transport exist. The prior in-memory bearer client is preserved; optional cookie mode
is described below.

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
and retains retry cookie. Initially confirmed digest revocation cleared
its host cookie; the cross-tab safety correction below removes that cookie
mutation entirely. Actual fixture first applies pinned 002–009,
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

### Optional browser session transport and cross-tab fencing

The optional bridge requires a separately injected, independently generated
32-byte session-view HMAC key shared by trusted runtime instances. It derives
a domain-separated HMAC-SHA256 over configured exact HTTPS origin and opaque
session token; no token, DB digest, tenant/subject ID or identity claims are
returned to JavaScript. No key is generated or read from environment by this
module. Key missing or wrong type is configuration failure, not a fallback.
This nonsecret tag is not authentication or a CSRF secret; only the current
HttpOnly cookie plus DB verification authorizes protected operations.

A verified status response returns exactly authenticated:true and viewTag;
verified unauthenticated status is exactly HTTP 401/false. Protected reads
and writes and digest-only logout with a cookie require the exact matching
X-SMARTON-Session-View header; mismatch/absence is 409 without forwarding or
revoking. Protected responses forwarded to the existing boundary carry that
same response tag. The browser uses credentials:same-origin, no-store,
same-origin mode, redirect:error and X-SMARTON-CSRF:1 on POST. The client
stores only the nonsecret tag in its closure, never raw credentials or identity
metadata, validates bounded unique JSON, checks its exact locally selected tag
against current authenticated status immediately before and after each
protected request, and matches the response tag even for non-success results.
A different authenticated cookie is a session change even if both status
results are true; obsolete reads are discarded and uncertain writes retain
their uncertain classification. Local focus/pageshow/visibility refresh clears
and rechecks session state. No cross-tab data broadcast or secret storage.

Logout retry remains bound to the original tag and cannot revoke a different
tab's replacement session. Only successful exact false revocation response
and explicit absent status unblock it; unknown outcomes retain retry gate.
No logout response (including a confirmed revocation or absent token) sends
Set-Cookie. The revoked cookie is cryptographically opaque, dead at the
database and expires naturally or is overwritten by a later authorized login.
Consequently a delayed A logout response cannot erase replacement B's cookie.
A 401 status explicitly confirms no currently authenticated session, not cookie
deletion; if B is authenticated, A's logout confirmation remains pending.
Failed callback completion likewise never mutates an existing session cookie;
it only clears the separate challenge cookie. A delayed failed callback could
still clear a newer challenge cookie; that would cancel an in-flight login,
not erase or authorize an established session. The future public IdP route
must address challenge concurrency; no public login or callback route exists.
Unconfigured launch remains fail-closed. Cookie-mode panel
shows only a localized verified-session label; identity name/ID and evidence
snapshot stay unavailable until real authorized data exists.

Focused unit tests exercise server tag denial, current response tag, no
cross-view forwarding/revocation, client true-to-true replacement, delayed
responses, uncertain writes, malformed status, exact retry and explicit
logout, and delayed successful A logout while B is authenticated. Existing real Chromium browser regression now uses localhost HTTPS
and a fixture-only HttpOnly cookie/status/logout server at 1440/390/320,
TR/EN, plus existing layout/accessibility checks. The separate actual
PostgreSQL HTTPS harness checks real bridge tag gating and status/tag-based
protected requests and revocation. Fixture TLS certificate is ephemeral
and never a production certificate. Existing pinned design-tool workflow
and visual layout are retained. Browser fixture is not real IdP or production
proof. No provider requests, real customer data, live deployment or budget
changes. Public identity integration and trusted TLS/secret provisioning
remain HOLD.
