# Fresh enrollment-capable customer database phase (review-only successor)

This is a **separate source/image proposal**, not a modification of the
previously verified customer database image, owner service, or live database.
The previous 39-control actual pair proves local canonical migration and
customer entry but correctly refuses a valid, unenrolled fixture identity.
This proposal closes only the **initial** genuine onboarding transport
gap, without an HBA exception in runtime. No real identity, data, approval,
credentials, provider, production migration, deployment or spend is authorized.

## Distinct fresh cluster and monotonic phases

Build `deploy/smarton/Dockerfile.railway-postgres-customer-enrollment` only
from reviewed source. Same pinned PG16 package and server/client PKI design, but
new phase marker `.smarton-customer-enrollment-mtls-phase`, distinct internal
credential directory, exact `SMARTON_CUSTOMER_PG_PROFILE=enrollment-v1`.
Reject previous v1 and owner volume markers: no adoption, migration from old
cluster, downgrade, skipped phase or runtime re-enrollment. New independent
fresh volume only. Use the same **dedicated customer** private service name and
fresh PKI/passwords; never reuse existing owner DB or product data.

1. Bootstrap (1): only local smarton_admin peer; no TCP. Explicit operator
   input provisions canonical roles and 19 runtime roles, only the latter
   receive independent 64-hex SCRAM credentials; snapshot_owner and four
   separately scoped onboarding roles have CONNECT but no password. All other
   canonical logins remain dormant with no CONNECT/password; legacy owner
   password role absent. Root-admin-owned marker commits only nonce digest.
2. Migration (2): only local peer snapshot_owner; no TCP, bootstrap admin
   closed. Exact same canonical 002–018 pinned migration authority, no
   proposals/data/rollback. Marker verified. The existing source-only
   `customer_db_local_operator.py` and v1 phase image remain unchanged.
3. Enrollment (3): explicit `SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED=1`.
   No TCP, smarton_admin and snapshot_owner denied. Before allowing local actors,
   private preflight checks exact canonical ledger pins, marker, and the four
   exact no-password/no-inheritance/no-elevation roles. HBA maps only these
   separate OS peers to the matching single SQL role:
   - issuer 1171:1171 → tenant_onboarding_issuer;
   - runtime 1172:1172 → tenant_onboarding_runtime;
   - revoker 1173:1173 → tenant_onboarding_revoker;
   - auditor 1174:1174 → tenant_onboarding_auditor.
   A root-supervised independently controlled process for each actor must use
   only its UID/GID, local socket, exact reviewed operator executable and
   root-owned read-only 0550 actor directory, group equal to that actor UID.
   It receives only `policy.json`, `approval.json`, and
   `cluster-commitment.json` (0440 root:actor, no symlink). The policy is the
   exact customer IdP policy used by the app. The request must be independently
   verified owner-approved binding/evidence, not a fabricated token or user
   input. The operator validates the exact cluster marker, dedicated UID, peer
   role, and reuses the existing canonical 018 `request_digests`/one-shot
   `operation` path; no alternate SQL mutation. Auditor returns only scoped
   committed/consumed/revoked booleans. Runtime actor cannot impersonate issuer,
   approve its own request, replay or apply a revoked/wrong binding.
4. Runtime (4): separate explicit runtime approval, repeats exact enrollment
   catalog and original 19-role SCRAM/mTLS preflight. ALL local roles (including
   the four enrollment peers) and all non-19 network roles denied, no public
   database route. Enrollment cannot reopen. Future customer additions or
   migration/restore require separate reviewed operator architecture; do not
   make a broad permanent operator HBA hole.

Actual infrastructure authorization, approved independent root/operator actor
provisioning, protected owner evidence record, real IdP and customer approval,
private-network controls and production backup/restore are separate blockers.
The local operator test image mounts reviewed public source only; production
requires independently reviewed immutable operator packaging and supervisor.
Never place actual policy/customer IDs, passwords, nonce, approval or key data
in the repository. The owner approval digest is an externally provided
independent evidence commitment, not evidence that this fixture or software
approved a real person. No ordinary web worker has these permissions.

## Exact fixture scope

The hosted test uses a new disposable v2 PG16 image and actual nonroot customer
entry, internal Docker network and fresh CA, verifies previous v1 marker
rejection, peer-only bootstrap, actual canonical migration/idempotence, phase
skip/approval enforcement, separate actor kernel UID mapping, exact synthetic
one-use approval/apply/audit and second approved-then-revoked fixture. It verifies
the valid synthetic signed OIDC/PKCE login for the enrolled viewer and refusal
for the revoked identity, current session/tenant separation, optional/owner
routes closed, runtime actor denial, no enrollment downgrade, volume restart and
session persistence/logout. Only 10 baseline customer roles configured; 19
runtime role identities exist, but optional business proposal schema, real
GA4/GPT/automatic strategy, provider keys and customer permissions remain HOLD.
A fixture viewer login is not a real customer or live public HTTPS acceptance.
