# Restricted actual customer onboarding (provisional 018)
No fixture account is created. This is the owner-authorized operator path for
a single actual provider verified identity. The exact OIDC policy used by
the real runtime must name issuer, client_id, approved provider_ref and
external subject mapped to precisely one local tenant + subject; the
operator independently verifies the actual external identity and owner
commercial authorization away from the application before creating an
approval. OIDC login independently verifies signed token, MFA, nonce and
current DB membership. A local policy alone is not authentication.

Separate trusted issuer, apply-runtime, revoker and auditor roles:
tenant_onboarding_issuer, tenant_onboarding_runtime,
tenant_onboarding_revoker, tenant_onboarding_auditor. No customer web/worker
membership or secrets for these roles. Owner-approved binding request file
contains exactly approval_nonce (random 32-byte hex), external_subject,
tenant, subject, provider_ref and owner_evidence_sha256 (hex digest of the
protected actual external approval record). Use the same exact immutable
request and OIDC policy files in separately scoped operator steps. Source
and terminal output contain no identity values or secrets. Server DB stores
the approval, policy and external-binding digests, tenant/subject,
expiration and outcome. Approval record and audit remain private.

Use only the canonical forward migration following accepted 017, on the
independently validated actual release. 018 is included only in this candidate canonical stack; hosted CI and independent acceptance are pending. Use the operator-only Compose profile on the existing validated stack. Set SMARTON_ONBOARDING_DIR to the absolute external root-owned 0550 folder, group 65534, containing exactly the three 0440 files root:65534, no symlink in path. Set SMARTON_ONBOARDING_ACTION=approve (or apply/revoke) explicitly for the one role. Run the owner deployment preflight preserving these env names using sudo and only if it passes use docker compose --profile operator run --rm onboard approve (or same explicit action). No host-path directory is created on missing folder. The trusted operator container invokes deploy/smarton/onboard_customer.py with three
root-owned read-only files mounted at /run/onboarding:
smarton-oidc-policy.json (the exact production policy),
owner-approved-binding.json (private exact authorization),
smarton-onboarding-dsn (separately scoped role for the selected step).
DSN must have exact private smarton-db:5432, DB smarton, intended login role, bounded connect_timeout 2–5 seconds, verified-full TLS,
mounted CA, no implicit environment overrides. Alternate revoke step uses
revoker role and same exact request/policy. Do not pass any credential
through argv or environment, do not store private records in the repo.

Approval is valid for nine minutes and consumed once in a single recovery
guarded DB transaction that inserts the tenant if new and a viewer member;
duplicates fail and never silently reactivate or alter an existing account.
The immutable audit commits with the membership and consumed approval.
Any audit insert failure rolls back the whole transaction. No source,
queue job, queue grant, commercial vault key, provider budget or paid
operation is created. Other required grants are individually approved.

Local PC profile remains localhost, genuine IdP and separate credentials;
not installed on the owner's PC here, no cloud deployment. SIWC customer
eligibility remains HOLD. No actual user information or provider call.
