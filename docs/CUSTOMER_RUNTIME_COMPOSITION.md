# Customer WSGI runtime — provisional integration only

Local composition integrates exact session #18 updated 6650b5ca1642d3ddfccf3bbaeb4aaa0803472a2c,
W09 #17 a3958b0644202d4e8e33198ed5ed2d5fd586769b,
W06 #12 ad143f8c63054d2d8dbbb01d9d30a11cf15b1fea and bilingual shell
#19 9dc15589168caede91d8f1c1c19f28018d3ab584. No main/production merge
or publication. These dependencies may still have independent acceptance gates.

Trusted composition creates six dedicated restricted PostgreSQL factories:
snapshot_reader, queue_runtime, queue_reviewer, session_resolver,
session_issuer and session_revoker. Factories yield exclusive idle non-autocommit
connections; runtime checks expected database, current/session role, elevated
flags/memberships, temp schema and empty tenant/session settings before transfer.
Each existing adapter owns its transaction and closes it; no owner login or
migration capability in the runtime. Only trusted infrastructure can supply
DSNs and connection-time bounds; runtime does not discover them.

`CustomerRuntime` is a WSGI application for `/health`, `/ready`,
`/v1/snapshots/…/versions/…`, `/v1/jobs`, and exact shipped static shell
`/customer/` and six allowlisted HTML/CSS/JS routes. Relative imports are
same-origin; unknown paths do not become filesystem lookups. All responses
carry no-store, CSP, no-sniff, frame-denial and referrer-policy protections.
No dynamic token-injection script, inline user content, arbitrary file, public
session-issue endpoint, provider integration, budget/spending operation or
new customer credential is included. Trusted application code can call
`issue_verified_session` only after independently verifying IdP identity
and MFA, with explicit provider readiness. Revocation uses the restricted
server identity adapter only. A verified existing session is independently
checked per HTTP request.

`/ready` requires actual restricted reader and queue readiness, exact session
function/table privileges of three distinct role connections, actual resolver
lookup of a random unissued token (must return no identity), and explicit
trusted IdP readiness. Absent or failing IdP returns 503 and refuses session
issuance. A readiness callback supplied by the actual IdP integration remains
required; no production callback or login UI has been fabricated. The shell's
existing trusted in-memory browser session-provider contract remains unwired
and therefore visibly blocked until real integration. No claim of usable
customer login.

Dedicated CI runs actual localhost HTTP against disposable PostgreSQL 16:
canonical 002–005, synthetic tenant fixtures, real session issuance/resolution,
exact read, cross-tenant isolation, durable queue admission/idempotency,
grant/session revocation, no public session route, static assets and security
headers, no-IdP and synthetic-ready transitions. The synthetic readiness
callback and fixed snapshot clock are test fixtures only. Actual provider
SSO/MFA verification and browser session transport, restricted role DSNs,
live TLS/canonical origin, hardened WSGI hosting/reverse proxy/host validation,
database migrations/backups, independent W06/CI acceptance, and operations
handoff remain necessary for production. No service or network deployment
is performed. Read broker is integrated as source dependency only; its
production repository and audit/provider integration remain open.

Session readiness checks execute-only access across every canonical relation:
no direct SELECT/INSERT/UPDATE/REFERENCES (including column-level grants),
DELETE/TRUNCATE/TRIGGER, even on membership, grant or migration-ledger tables.
Only the role's exact session routine may be executable; all three must remain
owner-owned volatile SECURITY DEFINER functions with the reviewed sole
search_path configuration (pg_catalog, pg_temp). Disposable PostgreSQL
regressions deliberately introduce direct membership/queue grant, reference,
trigger, sibling-execute and insecure function-path privileges: readiness
must become 503, then recover to 200 after restoration. This is runtime
readiness, not a substitute for deploy-time full catalog fingerprint checks.


## Next provisional integration: 006 plus signed identity and sweep

Stacked on #21 9737db6eef6248edfe42e919a3ed37cc39a726c8; merges exact #20
069baf3ebc88982933f87009d41e3056d50be219 (006 connector data), #22
be5965cddc8466130814196db06b24c530573099 (bounded sweep), and #23
7a5d5bd5a43f0f23510cdc140a46530be7200428 (signed OIDC verifier).
Runtime now requires eight role factories including connector_reader and
connector_audit. Broker readiness validates exact column ACL across canonical
relations, FORCE RLS, and actual read query relation/column resolution without
reading or writing business rows. Internal broker uses a freshly verified
session; no new public route or provider action is exposed.
The old computed-identity session issuance path at the runtime boundary is
disabled. The new trusted completed callback requires an exact reviewed
OIDCIdentityVerifier, explicit actual provider readiness, valid signed
ID token, MFA and consumed nonce before creating a restricted DB session.
No actual identity provider, state/PKCE code exchange, durable nonce store,
browser credential transport or real IdP readiness callback is supplied.
Synthetic CI uses a fixture RSA key and nonce consumption in memory, never
a production grant. Readiness cannot report success without both an installed
verifier and the separately trusted provider readiness callback. The PG/HTTP
composition harness exercises canonical 006, signed fixture identity,
nonce replay denial, verified session scoped aggregates, durable audit,
revoked grants and connector permission drift. The W08 sweep harness now
provisions required connector roles for canonical 006 while retaining old
queue assertions. Production deployment and all external integrations remain
unperformed.

Later provisional source-only integrations: exact #24
8419faaee161bd2386deb85d6141f4414b8e49ca (reviewed skill contracts; no
teacher/model/provider activation) and #25 7bdf5a88f292ac5f328672d91acf6acff34ae046
(007 budget authority; independent actual CI still pending). Composite
fixture verifies canonical 006+007, signed session context to actual
budget authority for zero-ad and stopped-operation denial, and no public
budget route. It launches no budget or provider action. W08 sweep harness
provisions 007 role additions while retaining original assertions.

Connector readiness also rejects execute permission on any routine in the
canonical schema for both connector roles. Actual disposable PG fixture
temporarily grants session/routine EXECUTE to the connector reader and budget
routine EXECUTE to the connector audit role; each must force /ready=503,
revoke must restore 200. A real session revocation also denies the internal
broker and produces no successful aggregate-disclosure audit.

## Launch + role pack + canonical 008 (provisional composite)

Base #27 exact 450f1aa5b064aac1077fd1242e2b58f71d787fc5; merges #26
02376f24e8ca175312540b9588ef0d012ecaad8b, #28
45ed9a1cbabd606cf68f475b84d0c97f743e4eb4 and #29
3fa7d0e11bbd3d8b558e19e7ca745978134bb772. Candidate still HOLD for real IdP.
Role contracts are source-only; historical P05 pinned commit is fetched read-only
for provenance regression. Runtime launch still requires only eight restricted
connections and deliberately blocks protected requests when identity is not
configured; no challenge role is injected into production launch. Dockerfile
allowlist includes only the two required connector Python modules. Loopback
image smoke supplies all eight synthetic TLS-format role DSNs to an isolated
network-disabled container, without connecting to any database/provider.
Canonical 008 fixture provisions the separate OIDC challenge runtime role,
claims two durable authorization challenges, feeds their one-time database
redeem closures to signed synthetic OIDC verifier, verifies replay denial
and exact two persisted redemption timestamps. No browser callback/real
provider integration is implied by this synthetic composition. Extra nonce
routine grants to connector or session roles force readiness failure, and the
public challenge endpoint remains absent. W08 sweep harness provisions the
008 role without altering earlier queue tests.
