# Separate customer PostgreSQL transport package (source review only)

The existing owner runtime and database are **not** the customer service. Their
runtime role names overlap, and PostgreSQL passwords belong to the cluster,
not an application/database connection. Reusing the owner cluster or changing
its SCRAM/mTLS credentials would not isolate the customer. The new package has
the fixed private DNS name `smarton-customer-db.railway.internal`; the customer
image has a separate parameter validator that rejects the old owner host before
any connection and restricts its certificate inventory to the reviewed 19 core
customer roles. Do not repoint or modify the existing owner service/volume.

## No deployment or migration authority

Build only `deploy/smarton/Dockerfile.railway-postgres-customer` from repository
root. It uses the exact previously reviewed PG16 image and security-patched
packages, and the existing final PostgreSQL process credential-strip wrapper.
Entrypoint `railway-pg-customer-entry.sh` has new customer-only environment
names, a separate root-owned phase marker and no adoption option. No arbitrary
HBA/DSN, raw HBA fallback, public DB port, old volume or existing cluster is
permitted. The hostname is exact in the server certificate SAN and client
configuration. Separate server CA and client CA public keys, current signed CRL,
server-only EKU, key matching and private permissions are verified before
startup. Independently generate fresh customer CA keys and role certificate
pairs and passwords (at least 256 bits of independent random material), never
reuse owner credentials. Keep PKI and secrets outside this public repository.

Pending explicit infrastructure/release approval: a distinct isolated private
customer DB service and fresh dedicated volume; no public domain/proxy/port,
no unaudited private network access, no new paid service/volume without owner
approval within the monthly combined ceiling. Backend DNS/HTTPS service
routing is separately approved after actual customer acceptance.

### Required phases (never automatic rollback)

Each phase requires exact `SMARTON_CUSTOMER_PG_ENABLE=1`,
`SMARTON_CUSTOMER_PG_FRESH_CLUSTER=1`,
`SMARTON_CUSTOMER_DB_HOST=smarton-customer-db.railway.internal`,
`SMARTON_CUSTOMER_PG_PHASE` and the five exact base64 PKI fields
`SMARTON_CUSTOMER_DB_{SERVER_CA,SERVER_CERT,SERVER_KEY,CLIENT_CA,CLIENT_CRL}_B64`.
Only the bootstrap phase accepts `SMARTON_CUSTOMER_DB_ADMIN_PASSWORD` (a fresh
operator-held password). Bootstrap and migration have **no TCP listener**,
peer-authenticated Unix socket only. An independently authorized operator
must use the container's postgres OS identity locally; no remote admin or
migration identity is allowed. Bootstrap is local `smarton_admin`; migrate
is local `snapshot_owner` only. Operator tooling for reviewed local
provisioning and migration must be approved and verified before production.
Provision the reviewed canonical/proposal roles and independent passwords
during bootstrap, revoke PUBLIC database CONNECT, grant CONNECT only to
approved principals, and run the exact reviewed migration plan during the
local migration phase. This package does not approve or auto-execute any
migration, customer seed, provider enrollment or production restore.

Runtime additionally requires explicit `SMARTON_CUSTOMER_PG_RUNTIME_APPROVED=1`
and removal of the bootstrap password variable. Before enabling any listener,
the entrypoint starts a temporary **TCP-disabled** PostgreSQL process with a
private postgres-UID-only peer socket. It checks that all 19 customer role rows
exist with LOG IN, no inherited membership (either direction), no powerful
role attributes, valid distinct SCRAM verifiers, and explicit database access
without PUBLIC CONNECT. It stops the local preflight server before exposing
the role-restricted private listener. Failure remains closed. This check
verifies catalog properties, not actual schema/ACL release or independently
generated plaintext password uniqueness. Runtime uses exact per-role
SCRAM+mTLS (verify-full client CN, CRL, TLS1.2+) on private address classes and
rejects all other roles, plaintext, local admin/migration and public addresses.
Phase downgrade or adoption is refused. Only same-phase restart is permitted
after final runtime; a separately reviewed, fenced migration/restore/rotation
procedure is required for future changes.

### Worker and collector isolation stays closed

Core customer roles are exactly the currently frozen reviewed inventory:
a13_customer_reader, browser_session_runtime, connector_audit,
connector_reader, customer_budget_reader, customer_strategy_requester,
ga4_customer_reader, ga4_report_reader, gm_customer_draft_reader,
gm_final_status_reader, gm_readiness_reader, oidc_challenge_runtime,
profile_reader, queue_reviewer, queue_runtime, session_issuer,
session_resolver, session_revoker, snapshot_reader.

Optional Apple/Play roles and all worker/collector, owner, vault, budget-write,
model/dispatch and review/approver roles are network-denied even if such SQL
roles exist for a reviewed migration. Before any later worker/collector
service, independently review its exact role inventory (distinct service
credentials/certificates, no customer-role credentials, private mesh source
isolation), data authority and dedicated transport admission; no shared
credential fallback or broad HBA rule. Existing isolated strategy/GA4 role
proposals do not authorize widening ingress. This package does not enable
real GA4, GPT, automatic strategy callbacks or customer data. Those remain
blocked on separately approved service architecture, permissions, exact
migration/recovery review and authenticated end-to-end acceptance.

The CI proof is for the actual disposable image, peer-only bootstrap/migrate,
19 validated runtime TLS logins, denied owner/worker/collector/optional roles,
role-catalog fail-closed startup, distinct CA/password/cert binding, phase
and volume boundaries. It is not a real customer login, complete migration
or production approval.
