-- Stateless profile-owner parity seam reversal; no profile/enrollment deletion.
-- Exact named new functions/policies only, no role or existing canonical ACL.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SELECT pg_advisory_xact_lock(726485108);
DROP FUNCTION gm_commitment_v1.profile_parity();
RESET ROLE;
SET LOCAL ROLE profile_owner;
DROP FUNCTION profile_v1.gm_plan_profile_commitments();
DROP FUNCTION profile_v1.gm_plan_locked_profile_payloads();
DROP POLICY gm_plan_profile_version_read ON profile_v1.profile;
DROP POLICY gm_plan_profile_approval_read ON profile_v1.approval;
DROP POLICY gm_plan_profile_use_read ON profile_v1.approval_use;
DROP POLICY gm_plan_profile_revocation_read ON profile_v1.revocation;
RESET ROLE;
SET LOCAL ROLE snapshot_owner;
DROP FUNCTION gm_commitment_v1.profile_scope();
REVOKE USAGE ON SCHEMA gm_commitment_v1 FROM profile_owner;
DROP POLICY gm_plan_profile_cap_read ON snapshot_v1.owner_monthly_spend_policy;
DROP POLICY gm_plan_profile_cap_lock ON snapshot_v1.owner_monthly_spend_policy;
RESET ROLE;
COMMIT;
