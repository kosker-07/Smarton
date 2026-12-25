-- Empty-only independent transaction-witness reversal, no role/data deletion.
-- Exact new objects only, no CASCADE. Must be same trusted migration admin:
-- FORCE RLS on witness tables means a normal owner must NOT test emptiness.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper)
 OR current_user<>session_user THEN RAISE EXCEPTION 'witness rollback requires trusted migration admin'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pgrowlocks' AND n.nspname='gm_witness_ext')
 OR to_regclass('gm_witness_v1.source_row') IS NULL OR to_regclass('gm_witness_v1.observation') IS NULL
 THEN RAISE EXCEPTION 'exact witness proposal not installed'; END IF;
 PERFORM pg_advisory_xact_lock(726485108::bigint);
 PERFORM pg_advisory_xact_lock(726485109::bigint);
 LOCK TABLE gm_witness_v1.source_row,gm_witness_v1.observation IN ACCESS EXCLUSIVE MODE;
 IF EXISTS(SELECT 1 FROM gm_witness_v1.source_row) OR EXISTS(SELECT 1 FROM gm_witness_v1.observation)
 THEN RAISE EXCEPTION 'GM witness enrollment or observation exists'; END IF;
END;$pre$;
SET LOCAL ROLE snapshot_owner;
DROP FUNCTION gm_witness_v1.observe_finish();
DROP FUNCTION gm_witness_v1.observe_begin();
DROP FUNCTION gm_witness_v1.live_source(text,bigint);
DROP FUNCTION gm_witness_v1.custody_scope();
DROP FUNCTION gm_witness_v1.publish_metadata();
DROP FUNCTION gm_witness_v1.role_ok(name);
DROP FUNCTION gm_witness_v1.locked_source_enrollment();
DROP TABLE gm_witness_v1.observation;
DROP TABLE gm_witness_v1.source_row;
DROP SCHEMA gm_witness_v1 RESTRICT;
RESET ROLE;
DROP EXTENSION pgrowlocks RESTRICT;
DROP SCHEMA gm_witness_ext RESTRICT;
COMMIT;
