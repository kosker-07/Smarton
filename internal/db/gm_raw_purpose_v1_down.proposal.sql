-- Empty rollback only. Refuse to erase any independent purpose record or decision.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SELECT pg_advisory_xact_lock(726485108::bigint);
SELECT pg_advisory_xact_lock(726485109::bigint);
ALTER TABLE gm_raw_purpose_v1.enrollment NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_purpose_v1.decision NO FORCE ROW LEVEL SECURITY;
DO $f$ BEGIN
 IF EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment) OR EXISTS(SELECT 1 FROM gm_raw_purpose_v1.decision) THEN RAISE EXCEPTION 'nonempty independent raw purpose history'; END IF;
END;$f$;
DROP POLICY gm_raw_manifest_read ON snapshot_v1.customer_strategy_manifest;
DROP POLICY gm_raw_manifest_revoke_read ON snapshot_v1.customer_strategy_manifest_revoked;
DROP POLICY gm_raw_custody_read ON gm_custody_v1.enrollment;
DROP POLICY gm_raw_custody_decision_read ON gm_custody_v1.decision;
DROP FUNCTION gm_raw_purpose_v1.decide(text,text);
DROP FUNCTION gm_raw_purpose_v1.role_exact(name);
DROP FUNCTION gm_raw_purpose_v1.scope_matches(gm_raw_purpose_v1.enrollment);
DROP FUNCTION gm_raw_purpose_v1.record_sha(gm_raw_purpose_v1.enrollment);
DROP TABLE gm_raw_purpose_v1.decision;
DROP TABLE gm_raw_purpose_v1.enrollment;
DROP SCHEMA gm_raw_purpose_v1 RESTRICT;
RESET ROLE;
COMMIT;
