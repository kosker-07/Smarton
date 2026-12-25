# Separate customer database local bootstrap/migration operator (review only)

No live service, customer, provider, account or plaintext credential is approved by this package. This is a narrowly scoped source review and isolated verification of the new customer-only database image paired with the actual customer entry image. Never run it on the owner service or reuse its volume, credentials, CA or role identities.

## Operator contract

The operator accepts only `bootstrap` or `migrate` and requires explicit
`SMARTON_CUSTOMER_DB_OPERATOR_APPROVED=1` on the separately reviewed operator
process. It is not called by customer or database startup. Run with no IP
network, an exact fresh volume/provisioning authorization, reviewed immutable
source, and the fixed local Unix socket at `/var/run/postgresql` mapped from the
distinct customer PG16 container. The reviewed pinned Alpine PostgreSQL image
uses UID/GID 70; the operator requires that identity and the socket owner. The
credentials and source of authority remain operator-held and never appear in
Git, arguments, environment, logs, or a public endpoint.

Only strict bounded JSON on standard input is accepted. For bootstrap, provide
exact fields `version:1`, `clusterNonce` and `passwords`. Nonce and the 19
runtime-role passwords are independent cryptographically generated lowercase
64-hex strings, no duplicate. Supply via secure operator input, not an ordinary
chat or email. Migration accepts only `version:1` and the same nonce. No
arbitrary DSN/host, SQL, role list, schema path, password environment, remote
admin, provider credential or old-cluster adoption is accepted.

Bootstrap verifies actual peer-only PG16 identity, no TCP listener, exact
customer product data/HBA/ident paths and expected bootstrap HBA, original
fresh database owner and no user schema/roles. Under a single transaction it
provisions the fixed canonical role inventory plus exactly 19 customer roles;
the unrelated legacy owner password role is excluded. Only the 19 customer
roles receive distinct SCRAM secrets and CONNECT, plus snapshot_owner receives
CONNECT with no password for peer migration. Other canonical roles have LOGIN
only as required by migration, no PASSWORD or CONNECT. The operator grants
snapshot_owner database ownership and a SELECT-only private admin-owned
cluster nonce-digest marker; it never enrolls a tenant or creates authority.
A repeat or an ambiguous preexisting role/schema is refused, not repaired
automatically. SQL errors are not echoed; database statement/error logging
must be in the reviewed closed configuration.

After a separate approved transition to migration phase, the operator uses
only the exact snapshot_owner local peer, verifies the marker, and invokes
the **existing canonical pinned 002–018 migration authority**, including its
catalog/ledger transaction. No review-only proposal, data seed, restore, or
production migration is triggered automatically. The same exact canonical
ledger may be checked idempotently before runtime; no migration login exists
after the runtime phase. Keep the fresh cluster isolated and phase decisions
independently reviewed. A failed phase transition never authorizes rollback.

## Evidence and remaining limitation

The disposable hosted test pairs the actual new PG16 product image (fresh
volume, real local peer socket, bootstrap, canonical migration and runtime) and
actual nonroot customer entry image over the dedicated private mTLS hostname,
using only independent fixture PKI/passwords. Base 10 login/session roles are
configured in the customer image; the other nine runtime roles are provisioned
but optional business readers remain disabled, because their separate proposal
migration set has not been reviewed for adoption. No public DB address is
published. The fixture exercises actual signed OIDC/PKCE exchange; a valid
but not enrolled identity must be **denied**, never silently seeded.

Canonical 018 tenant-onboarding authority is separate: issuer/runtime/auditor
roles are dormant and denied by the customer HBA. The current product package
does not yet have an independently approved peer enrollment or distinct
service admission path for those roles. Do not admit them through a shared
customer role or seed under snapshot_owner (FORCE RLS). Before real customer
login, separately review enrollment identity, exact tenant authorization,
revocation/one-shot receipt and a dedicated transport boundary; optional
business migrations, collector/worker roles, backup/restore and real consent
remain independent release prerequisites. This test does not constitute a real
customer login, full 19-role feature acceptance, real analytics/strategy,
production migration or paid resource approval.
