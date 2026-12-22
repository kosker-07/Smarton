# PostgreSQL server session authority (candidate, not deployment)
This extends the accepted 004 durable queue without replacing the existing HTTP
boundary or changing previously pinned migrations. Apply 005 only via
migration_authority.migrate against the approved database owner; version 005
adds function definition, owner, ACL and security settings to the catalog
fingerprint, preserving historical 002–004 fingerprints.

Composition: inject three separate idle psycopg connection factories into
PostgresSessionAuthority(..., expected_database=...), and wire authority.verify
as HttpBoundary's verifier. Backend identity provider must independently
authenticate tenant/subject, MFA and freshness (including trusted auth_time), then construct a server-only
VerifiedIdentity. Issue a random 43-character token after database commit;
the database sees only a SHA-256 digest. The absolute server-owned TTL is
1–900 seconds. Revoke is tenant+subject scoped and cannot reactivate a session.
Read membership and current can_submit grant once at each authenticated
request; existing snapshot/queue adapters independently re-check their policy
inside data transactions. The resolver is digest-only, the issuer/revoker
are restricted to one respective function each. All use a fixed security
definer search path and independent login role validation. The database treats
tenant and digest GUC values as untrusted: resolver-only policy branches use
the supplied digest; issuer/revoker branches use their bound tenant only.
PostgreSQL validates undeclared custom GUCs in CREATE FUNCTION SET clauses
as privileged placeholders; no such clauses are used. The resolver restores
the transaction-local prior digest after a successful query (rollback restores
it on error). Unknown prior values normalize to empty, a denied lookup.

The three restricted login roles must be provisioned by a trusted operator:
LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS,
no role memberships. Keep their credentials isolated, especially issuer and
revoker (the database trusts the server's MFA/identity attestations). Do not log
Authorization headers, bearer tokens, SQL parameter values, or customer data;
TLS and secrets must be configured at the approved deployment edge. No login
endpoint, UI token persistence, registration, actual MFA/IdP connection, external
provider traffic, or customer access is implemented here. Revocation affects
subsequent requests; a request already authorized at the session boundary may
finish subject to data-adapter checks. No raw token is written to PostgreSQL.

Evidence required before acceptance: local session, migration, queue and HTTP
unit tests; dedicated real PostgreSQL disposable CI workflow with legacy 004
upgrade, digest-only storage, two-tenant direct WSGI boundary reads (not real socket HTTP), expiry/revocation, MFA,
membership/queue grant loss, raw CRUD and cross-role EXECUTE denial, dirty connection rejection, function fingerprint drift and
migration idempotence. No claim of real PostgreSQL execution until CI runs.
