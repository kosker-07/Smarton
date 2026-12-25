# Independent explicit GA4 consent operator (review only)

The core GA4 broker currently requires canonical customer-bound `Context`
MFA and canonical reader/audit/observation-writer logins. The separate customer
read-only runtime must not share those credentials or mint a fake authenticated
context. The existing metadata preflight/reviewer is necessary but not proof
of explicit human delegation. This additive proposal **never enables
collection, sends to Google, reads Google secrets, issues a customer session,
constructs a Context, grants canonical service execution, or appends receipts**.

The separately authorized future consent surface must display EXACT permission
GA4 read-only sessions for the current independently reviewed scope. It
requires a distinct explicitly approved consent-specific OIDC issuer/client
(`smarton-ga4-consent`; proposed identity realm and callback are not currently
provisioned) whose reviewed implementation signs
`smarton_ga4_consent={"decision":"approve","purpose":"ga4:read:sessions","actionSha256":"<exact reviewed commitment>"}`
**only after actual authenticated human consent to that action**. Generic
customer login, an arbitrary JWT nonce, an opaque customer-provided digest,
MFA alone, or an automatic provider claim mapper cannot substitute. No
production issuer/client/callback or human consent has been established.

A separate owner enrolls the exact scope/review generation, consent mTLS
certificate peer hash, reviewed issuer policy hash, tenant and subject; the
independent consent reviewer records the exact action commitment. The new
operator login is separate and receives only the peer digest and transition
functions. It can see no private tables, canonical connector grant, customer
session, credential, audit, append, or raw observation. Existing preflight
roles and customer roles gain no new privilege. The binding requires exact
current source/credential/review generations and recovery-open state using
the existing source locks and reviewer revocation serialization.

Trusted server startup (`load_operator`) is default off, fixed protected
mounts and separate verify-full TLS role, exact body/schema/ACL and signed
policy pins, no ambient libpq or provider variables. In a separately approved
secure consent UI, `begin()` returns an ephemeral PendingConsent and
authorization URL (state/nonce/PKCE verifier retained in protected server
memory, never log or persist raw values). The one-shot SQL challenge stores
only hashes. `complete()` durably claims before the single fixed TLS code
exchange, requires the exact explicit signed consent claim in addition to
the existing strict RS256 MFA/nonce/issuer/audience verifier, rechecks
scope/review/currentness and commits only a signed token digest. Unknown or
denied callbacks remain burned; a new independent approved action is required.
The returned metadata status is `VERIFIED_DELEGATION_EXECUTION_HOLD`. The
database stores a trusted operator verification record, not independent
cryptographic proof by itself; it cannot authorize a send. This module does
not expose an HTTP/UI route or any customer session; the future consent
issuer and exact displayed-consent UI are independent product prerequisites.

`python -m internal.runtime.ga4_core_consent` is a read-only fixed startup
inspection, disabled exits 0; configured exits 2 HOLD. The actual product
composition and local synthetic TLS code-exchange proof are exercised through
the same protected `load_operator` and begin/complete methods. The hosted
fixture's issuer and credentials are synthetic, with real PG16 distinct
mTLS peers and local verified TLS; no claim of real customer approval or live
identity/Google access.

Review-only SQL must not be adopted automatically. Separate actual issuer
policy/claim review, explicit consent, UI, callback, secure operator service,
dedicated credential scope plus distinct canonical service-grant/read/audit/
append interfaces, current revocation checked through every token/report TLS
write and receipt, and combined migration/recovery topology of both new
tables are still required. No role grants to customer, existing runtime or
owner service; no production or paid resources. Populated rollback refuses.
