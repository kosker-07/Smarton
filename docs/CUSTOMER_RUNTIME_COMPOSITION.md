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
