# Encrypted OIDC callback composition (provisional)
Base #29 exact 3fa7d0e11bbd3d8b558e19e7ca745978134bb772. The signed identity
verifier is copied byte-for-byte from reviewed #23
7a5d5bd5a43f0f23510cdc140a46530be7200428; its SHA-256 is
9f8fd221454ec5bcbad6ac41bf5f71a79ddd281347f28de956c40095580c2565.

The trusted server configures one pinned provider policy, canonical HTTPS
origin/callback path, original RSA keys and tenant/subject mapping, independent
AES-256-GCM secret key, bounded challenge and session TTL, and trusted
exchange/session issuer adapters. No actual provider, token endpoint client,
credential or public route is added. Bind a fresh, verified server-owned
pre-login browser session secret; never trust browser-supplied arbitrary
identity, session-binding, provider, issuer, origin or host parameters.

Begin uses existing durable PostgreSQL challenge creation, then encrypts the
raw state/nonce/PKCE tuple with random 96-bit AES-GCM nonce. Only the encrypted
envelope is stored in __Host-smarton-oidc; Secure, HttpOnly, SameSite=Lax,
Path=/, no Domain and Max-Age no more than 600s. AAD binds exact verified HTTPS
origin, callback URI, provider-policy reference, verifier policy fingerprint
(issuer, audience, key pins, subject bindings, MFA parameters, TTLs) and the
verified browser binding. State/nonce/S256 challenge are the only OIDC
authorization parameters from begin; raw PKCE is not sent in redirect,
JavaScript, SQL, logs or unencrypted browser storage. A failed cookie creation
abandons the already durable challenge. Secret key storage, rotation and
secure pre-login browser binding issuance remain deployment responsibilities.

On callback, the trusted host passes only a unique parsed cookie value, exact
authorization state and code, expected server origin and verified browser
binding. The coordinator validates local expiry, authenticated envelope,
constant-time state equality and exact durable challenge tuple. The existing
DB atomic claim consumes state before any token exchange, and failed or
ambiguous exchange is not retried. The separately trusted exchange adapter
must send the fixed registered redirect URI and original verifier to the
preconfigured pinned token endpoint over TLS, enforce timeouts/limits, and
return only the ID token; it cannot select arbitrary provider policy.
The exact reviewed signature/MFA/nonce verifier calls the private durable
redeem closure. Only successful redemption leads to the existing session
issuer, which independently checks membership. A callback returns the server
session token only on success and an explicit cookie-deletion header on
every result. Neither the identity token, authorization code, verifier,
nor private identity is returned as public data. No response bodies or network
logging are implemented here.

Before exposing HTTP, separately implement and review the trusted pre-login
session/binding, exact host routing, unique cookie/query parsing, top-level
GET callback (SameSite=Lax), no query/cookie/header logging, CSRF controls for
login initiation, TLS/redirect configuration, customer-owned IdP settings,
bounded exchange, secure bearer token delivery, session/logout lifecycle,
key custody/rotation and end-to-end production validation. Session TTL is
bounded separately from MFA freshness measured at callback; production
reauthentication policy must be approved. No live/real IdP readiness claim.

Evidence: local tests use actual AES-GCM and RSA signed synthetic ID tokens,
with an in-process digest-only challenge fixture. Dedicated exact-head CI
additionally runs the actual disposable PG16 claim/redeem and existing session
issuer with concurrent encrypted callback replay, synthetic signed exchange,
and exact #23 source verification. Actual external provider remains blocked.
