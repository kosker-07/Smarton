# Prospective configuration registry enrollment — HOLD

Exact current schema: snapshot_v1.managed_openai_review_configuration
(tenant_id, configuration_sha, config_body, reviewed_by, reviewed_at).
FORCE RLS, offline INSERT only snapshot_owner. Existing
attest_managed_openai_review_metadata cannot enroll. No existing caller role
will be repurposed.

Before actual PostgreSQL migration:
1. Introduce distinct NOINHERIT LOGIN execute-only fixture enrollment role,
   with no table/schema-write, role memberships, provider, budget or secret
   capabilities. Protected independent verifier owns its TLS material.
2. Add append-only consumed approval digest table under FORCE RLS, bound to
   tenant, request, phase/final-decision commitments and expiry. Re-pin
   exact role/catalog/installer/rollback and runtime host review profile.
3. Add narrow SECURITY DEFINER enrollment RPC under snapshot_owner, fixed
   search_path, explicit session_user/ACL and role identity checks. Scope comes
   from independently installed immutable host binding; never caller identity
   alone. In one transaction lock source approval, current request/phase and
   reviewer membership, verify active distinct A15 reviewer and exact
   registry digest/body. Consume the unused independently signature-verified
   approval and insert the exact configuration row atomically. Deny expiry,
   replay, duplicate/changed configuration, mismatched current actor/grants,
   revoked config, wrong host, any other role. No UPDATE or DELETE.
4. Native DB cannot verify Ed25519 with current reviewed catalog. Either
   explicitly review a supported verifier and pinned authorizer key inside
   SQL, or separately pin the measured external signature-verifier enclave
   and its sole execute-only connection. No caller-supplied "verified" boolean
   or caller-supplied key/actor as authorization. Add real PG positive/negative
   tests and independent review before any new installer pins.
5. Current runtime/DB/profile remains unchanged. Prototype tests use ephemeral
   synthetic signing key and SQLite in-memory atomic uniqueness demonstration;
   they do NOT demonstrate PostgreSQL RLS or operational enrollment.
