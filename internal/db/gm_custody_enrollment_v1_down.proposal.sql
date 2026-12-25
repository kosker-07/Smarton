-- Empty offline rollback only; immutable custody decisions are not erased.
BEGIN;
SET LOCAL row_security=off;
LOCK TABLE gm_custody_v1.enrollment,gm_custody_v1.decision IN ACCESS EXCLUSIVE MODE;
DO $guard$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'custody rollback needs full evidence visibility'; END IF;
 IF EXISTS(SELECT 1 FROM gm_custody_v1.enrollment) OR EXISTS(SELECT 1 FROM gm_custody_v1.decision) THEN RAISE EXCEPTION 'custody authority evidence exists'; END IF;
END;$guard$;
SET LOCAL ROLE snapshot_owner;SET LOCAL row_security=on;SET LOCAL search_path=pg_catalog,pg_temp;
DROP FUNCTION gm_custody_v1.witness_current(text,text,text,integer);
DROP FUNCTION gm_custody_v1.locked_metadata();
DROP FUNCTION gm_custody_v1.decide(text,text,text);
DROP FUNCTION gm_custody_v1.base_approved(gm_commitment_v1.enrollment);
DROP FUNCTION gm_custody_v1.lock_pair();
DROP FUNCTION gm_custody_v1.matches(gm_custody_v1.enrollment,gm_commitment_v1.enrollment);
DROP FUNCTION gm_custody_v1.role_exact(name);
DROP FUNCTION gm_custody_v1.record_sha(gm_custody_v1.enrollment);
DROP TABLE gm_custody_v1.decision;
DROP TABLE gm_custody_v1.enrollment;
REVOKE USAGE ON SCHEMA gm_custody_v1 FROM customer_strategy_gm_custody_approver,customer_strategy_gm_custody_reader;
DROP SCHEMA gm_custody_v1;
COMMIT;
