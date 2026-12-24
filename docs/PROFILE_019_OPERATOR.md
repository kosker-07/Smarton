# Profile 019 operator lifecycle (candidate, not deployment approval)

The default canonical migration list and ordinary 018 startup are unchanged.
Never use this procedure for an existing database until the independently
reviewed exact source, backup/restore proof, real 019 upgrade and all release
gates are accepted. Do not attempt a reset or existing role adoption.

1. On the approved isolated test environment, verify the canonical 018 ledger and
   catalog, and prepare distinct strong credentials in the protected external
   profile/customer and profile/operator directories. Never include raw passwords,
   customer details or IdP material in Git or logs.
2. The administrative one-shot operator runs only using the explicit isolated
   profile-operator overlay and SMARTON_PROFILE_OPERATOR_ENABLE=1, after
   preflight. It has access to the existing dedicated DB administrator login and
   three new profile role secrets; no customer service sees these write/admin
   mounts. The migration atomically provisions all four absent roles and applies
   pinned 019, or rolls everything back. Existing roles are not adopted.
3. On a separately approved activation overlay, SMARTON_PROFILE_ENABLE=1
   requires configured OIDC identity and protected profile reader secret, profile
   operator mode off. The regular migration image verifies exact 019 metadata
   using restricted snapshot_owner, without new role provisioning or DDL. Only
   the read-only profile connection reaches the customer process.
4. Use customer browser session MFA and fresh view tag. No public profile write
   or approval endpoint. The separate trusted approved operator supplies a
   session-bound, exact payload approval and a distinct writer role. The schema
   and application reject unapproved data, but the trusted operator remains
   responsible for sanitizing public marketing text; do not store child PII.
5. Do not combine the two overlays. Preserve all prior data on restart. Backups,
   recovery quarantine, restore, real IDP/GA4 and customer acceptance remain
   separate launch gates. This file describes candidate code, not a live action.

CI: actual disposable PostgreSQL 16 upgrade/role checks/TLS route; protected
Linux file metadata and Compose config validation; no real customer login,
email, provider call or live deployment.
