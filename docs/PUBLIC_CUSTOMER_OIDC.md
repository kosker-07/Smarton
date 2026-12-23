# Public customer OIDC composition — explicit opt-in, not provider activated

Base exact #52 ee2012ef7d0971118a73664a72911c4cf613ca16. This implements
the shipping customer WSGI entry point's optional genuine OIDC route.
Default SMARTON_OIDC_ENABLE=0 remains the original unconfigured wrapper:
protected data held, no login routes, no provider network. Setting exactly
SMARTON_OIDC_ENABLE=1 requires an additional separately scoped
SMARTON_DB_OIDC_CHALLENGE_RUNTIME connection with the existing verified-full
TLS, same database, distinct credential constraints. Fixed operator-mounted
references under /run/secrets (never checked into repository):
- smarton-oidc-policy.json: exact issuer, authorization_endpoint,
  token_endpoint, jwks_endpoint HTTPS URLs, client_id, provider_ref, vetted
  RSA public PEM keys indexed by kid, explicit external-sub → {tenant,subject}
  bindings, approved MFA acr values. Endpoint discovery is deliberately not
  automatic; configured JWKS location is pinned metadata, RSA verification
  keys are operator-vetted and loaded as immutable configuration at startup.
- smarton-oidc-client-secret (provider must explicitly support
  client_secret_post), smarton-oidc-cookie-key and smarton-session-view-key:
  separate binary 32-byte cookie/HMAC keys. No actual files or secret values
  supplied by this candidate. Keys must rotate through audited operator
  configuration; unknown signing key denies rather than dynamically trusts.

Login availability is local readiness, not proof of external provider
access: exact HTTPS host, configured policy, current identity/queue/customer
readiness and a read-only challenge-role catalog/execute-only check.
GET /login/status returns exact available:true only when ready, otherwise
fails closed. Browser cookie mode only enables sign-in after exact
verified readiness reply. User-initiated same-origin navigation to /login
(no query or body; Fetch Metadata same-origin/none, no bearer or spoof
identity fields) creates fresh independent server-random browser binding
and encrypted HttpOnly SameSite=Lax challenge cookie, redirects only to
the preconfigured authorization endpoint using code flow, nonce, S256 PKCE,
openid, prompt=login, max_age and provider MFA acr values. Existing active
session or challenge is not silently replaced.

GET /oidc/callback parses bounded exact state/code and optional issuer only;
duplicate, malformed, wrong issuer, missing browser cookie or wrong state
fails closed. Durable challenge claim precedes one bounded trusted exchange.
Production adapter requests only exact configured token endpoint over TLS,
no redirects, proxy inheritance, fallback, retry, response leakage or
arbitrary URLs; client secret is used only server-side. Strict bounded
response JSON extracts ID token only; existing signed RSA/MFA/auth_time,
nonce atomic redemption, subject mapping and current DB session issuer
validate before the host-only Strict HttpOnly session cookie is set and
fixed /customer/ redirect returned. No token/secret in browser JavaScript,
storage or response body. Callback failure does not erase session or
challenge cookies. The existing final success path clears its challenge;
a delayed successful login may still race a concurrent independent browser
login response (browser cookie last-response semantics), but exact browser
binding/state/one-use claims gate both, no cross-session data mixing due to
existing tag fencing. A stronger global browser-login generation protocol
is a separate enhancement. Recovery quarantine remains fail-closed via
existing DB gates; no reopening or provider activation.

Production edge must terminate verified TLS, preserve actual canonical
host/scheme without arbitrary forwarding trusts, suppress/redact callback
query and all cookies/credentials from proxy/access/diagnostic logs; run
with pinned actual provider policy, approved account mappings and secret
mount permissions. Default Gunicorn access log disabled; no provider or
secret setup or test outside disposable fixture here. Actual provider
configuration/credential approval, real network exchange and deployment
remain HOLD. No marketing/spend/customer data activated.

Tests: actual local HTTPS + disposable PG harness extends existing signed
synthetic IdP callback with public start/redirect, missing binding, wrong
state/issuer, duplicate query, callback success/replay, actual DB session
verification, and post-quarantine login denial; no external provider requests.
Unit fixture verifies routes, one-use, readiness and origin/liveness holds.
Existing launch, identity, browser cookie transport tests retained (browser
sign-in readiness explicit), exact-head hosted Docker/PG/Chrome CI required.

## Stale successful callback correction — 016 browser generation authority

The shipping opt-in launcher now uses only GenerationOIDC. The prior
callback Set-Cookie design is superseded and its public route implementation
removed. Existing legacy cookie bridge is retained for independent historical
fixtures, not the shipping configured identity. New dedicated
SMARTON_DB_BROWSER_SESSION_RUNTIME is mandatory alongside the OIDC challenge
role; neither accepts inherited/superuser/raw table rights.

016 candidate creates one FORCE-RLS digest-only browser pointer table:
binding_digest (32 B PK), generation, session_digest (nullable 32 B FK to
customer_session.token_digest), expires_at. Fixed execute-only routine,
browser_session_apply(text,bytea,bigint,bytea), generation begin/commit/clear
compare-and-set serialized by PostgreSQL row update; recovery barrier applies
to all operations. Read-only authority readiness checks dedicated role,
exact permitted routine/owner/config and no direct table/extra function
privileges, then requires recorded canonical 016 migration. An isolated
fixture flag may exercise the candidate SQL before canonical integration;
shipping never enables that flag.

Bootstrap generates a random empty browser binding, HttpOnly Secure
host-only **Strict** browser-session credential and separate Lax callback-only
binding (same server-generated opaque value, accepted only in their respective
routes). Both expire after one hour. A bootstrap response never authenticates
a user. On a same-origin login start, exact matching two credentials required,
current generation advances, and the encrypted challenge is AAD-bound to
HMAC(binding,generation). The callback takes only Lax challenge/binding,
checks current empty generation, claims state once, verifies fixed provider
signature/nonce/MFA/auth_time/subject, creates a new DB session digest and
atomically commits it to that exact generation. Failed or ambiguous CAS
revokes only that generated digest, never a replacement. **Every successful
callback now sends NO Set-Cookie at all**. A delayed response cannot change
the browser session, overwrite a newer credential, or delete a newer
challenge; the authoritative DB pointer is the only session selector.
A delayed bootstrap can at worst install an empty credential (login retry),
never authenticated state. Old challenge cookies expire naturally and a
new start advances generation so stale callbacks cannot claim the slot.

Protected requests accept only the Strict browser credential and exact
generation-derived HMAC view tag; internal session digest is passed to the
existing server-only resolver and exact pointer is reread. Logout revokes
the specific resolved digest and clears only matching generation+digest
by CAS, no cookie mutation. Stale/missing selection and unknown outcome
remain denied; client pre/post status and generation fencing preserved.
An already admitted in-flight business request can finish (same existing
authorization snapshot semantics); no claim of atomic browser fencing for
external effects or future vault writes without separate DB gate.

Actual PostgreSQL/HTTPS fixture applies SHA-pinned experimental 016 **after**
exact historical 013 migration ledger checks only in disposable CI (not
canonical production migration). Tests direct-table denial, two-generation
CAS, stale commit/clear denial, actual public start/bootstrap→signed callback,
no Set-Cookie, Strict status and protected snapshot, replay/no new exchange,
exact logout and quarantine hold. Browser fixture extends existing real
Chrome via localhost second-site redirect to prove Lax callback versus Strict
subsequent status and expired retry, no exposed HttpOnly credentials. This
browser fixture tests cookie semantics, independently from actual PG HTTPS
code; actual hosted CI still required.

Canonical 014/015 pending separate owners; 016 candidate must be appended
to canonical plan only after both exact predecessors are available, including
full catalog fingerprint, exact role provisioning and restore acceptance.
Without recorded canonical 016, shipping identity readiness remains HOLD.
No real IdP/provider/keys/config/deployment; provider explicitly must support
RS256, auth_time and appropriate MFA acr/amr, exact callback and
client_secret_post; no actual provider request sent.
