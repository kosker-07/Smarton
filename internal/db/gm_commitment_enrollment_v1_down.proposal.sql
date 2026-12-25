-- Review-only reversal of the EMPTY independent GM enrollment proposal.
-- Never delete an enrollment or an approval/revocation decision. No role
-- deletion or mutation, no existing function/ACL, no CASCADE.
BEGIN;
SET LOCAL ROLE snapshot_owner;
DO $pre$ BEGIN
 IF to_regclass('gm_commitment_v1.enrollment') IS NULL OR to_regclass('gm_commitment_v1.decision') IS NULL THEN
  RAISE EXCEPTION 'GM commitment enrollment proposal not installed';
 END IF;
 -- Same xact lock as approval/revocation/gate. Prevent concurrent changes.
 PERFORM pg_advisory_xact_lock(726485108);
 LOCK TABLE gm_commitment_v1.enrollment,gm_commitment_v1.decision IN ACCESS EXCLUSIVE MODE;
 IF EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment) OR EXISTS(SELECT 1 FROM gm_commitment_v1.decision) THEN
  RAISE EXCEPTION 'GM commitment enrollment or decisions exist';
 END IF;
END;$pre$;
DROP POLICY gm_plan_exact_bundle_read ON snapshot_v1.gm_evidence_bundle;
DROP POLICY gm_plan_exact_bundle_lock ON snapshot_v1.gm_evidence_bundle;
DROP POLICY gm_plan_exact_seal_read ON snapshot_v1.gm_evidence_seal;
DROP POLICY gm_plan_exact_handoff_read ON snapshot_v1.gm_evidence_handoff;
DROP POLICY gm_plan_exact_job_read ON snapshot_v1.queue_job;
DROP POLICY gm_plan_exact_job_lock ON snapshot_v1.queue_job;
DROP POLICY gm_plan_exact_receipt_read ON snapshot_v1.artifact_receipt;
DROP POLICY gm_plan_exact_provider_read ON snapshot_v1.production_provider_approval;
DROP POLICY gm_plan_exact_provider_lock ON snapshot_v1.production_provider_approval;
DROP FUNCTION gm_commitment_v1.locked_enrollment();
DROP FUNCTION gm_commitment_v1.approved(gm_commitment_v1.enrollment);
DROP FUNCTION gm_commitment_v1.decide(text,text);
DROP FUNCTION gm_commitment_v1.enrollment_sha(gm_commitment_v1.enrollment);
DROP TABLE gm_commitment_v1.decision;
DROP TABLE gm_commitment_v1.enrollment;
DROP SCHEMA gm_commitment_v1 RESTRICT;
RESET ROLE;
COMMIT;
