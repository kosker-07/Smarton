# Separate GA4 core preflight: metadata only, execution HOLD

Independent customer ingress must not mount Google credentials or copy the
legacy customer's authenticated-session context. The existing core broker
requires three canonical logins and authenticated Context MFA, while the
extended collector constructs its context from a private binding. Neither
is proof of standing delegated service authorization. This candidate creates
**no context, session, provider grant, customer credential or send path**.

The isolated one-shot preflight image copies only the preflight program and
the PostgreSQL driver. It defaults disabled, has no listener/provider client,
no customer/owner logic, no Google key mount, no scheduler or retries. In
enabled mode it accepts only the independently provisioned new isolated
customer DB hostname and a dedicated metadata-only SCRAM+mTLS login; requires
a bounded protected fixed DSN/CA/client cert/key mount, rejects env overrides,
refuses collection flags and enabled root, verifies its peer identity hash
and exact SQL routine bodies/ownership/ACL, and calls only its own TLS peer digest and one status method.
A match exits 2 with `METADATA_MATCHED_EXECUTION_HOLD`, never successful
collection/authorization. No customer data is returned; only constant status.

Review-only SQL proposal requires two distinct externally provisioned
noninherit, membership-free logins with independently verified client certs.
A separately enrolled owner scope ties exact service and reviewer TLS peer
hashes, distinct current reviewer actor, tenant/subject, account, grant/binding
and credential generations/hashes, exact property and stream. The reviewer
can append a short-lived opaque **consent evidence commitment**, not verified
MFA or legal/actual consent. The service sees no tables or source values, no
session/vault/append routines, and no reviewer rights. Readiness checks
current source and review generations/expiry/revoke, recovery, actor membership,
scope and role, locking current canonical source. SQL result is metadata only.
Dry-run rollback accepts only empty unenrolled proposal; do not delete evidence.
Uses PostgreSQL 16's supplied [sslinfo](https://www.postgresql.org/docs/16/sslinfo.html) extension in a fresh private schema: all PUBLIC function access revoked, only the schema owner receives exact functions needed to attest the current backend certificate. Existing pg_stat_ssl fields are hidden under the definer; no CN-only or caller-supplied hash fallback. Independent installer must explicitly accept this separate extension before any migration. No canonical migration, existing application-runtime role grants, customer service/HBA modifications,
production integration or provisioning. Any combined release must separately
review recovery topology and down migration with the current full candidate.

**Concrete missing execution seam:** production GA4 collection still requires
actual independent verified MFA/consent delegation (not a signed digest alone),
scope-bound service identity and renewable authorization, actual approved
property/stream + read-only Google credential via protected resolver, mutually
exclusive service-vs-customer role credentials and canonical scoped DB
interfaces for source read, audit and receipt append, with revoked service
authorization checked again before every token/report TLS write and receipt.
The genuine customer application must not receive the service's secret or
role login. Existing source authority alone, environment flags, HTTP login,
metadata attestation, or an initially good test do not authorize any of those
operations. Production remains HOLD while actual customer/API access, source
authority, identity, deployment and acceptance are unresolved.

Separate intended invocation: `python -m internal.runtime.ga4_core_preflight`
or the image built by `Dockerfile.ga4-core-preflight` in an isolated test
environment only. The dedicated runtime and reviewer login names are intentionally
not registered in any existing canonical service role bundle or owner HBA. Do not
enable collection. The strict fixture uses disposable synthetic records, PG16
and independently generated client certs; no external provider, real customer,
paid call or live deployment.
