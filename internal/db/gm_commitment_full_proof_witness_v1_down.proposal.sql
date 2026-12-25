-- Empty-only distinct full-proof witness reversal. No source/custody metadata
-- or shared restricted extension mutation, no role deletion, no CASCADE.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) OR current_user<>session_user THEN RAISE EXCEPTION 'full witness rollback requires trusted migration admin'; END IF;
 PERFORM pg_advisory_xact_lock(726485108::bigint);
 PERFORM pg_advisory_xact_lock(726485109::bigint);
 LOCK TABLE gm_full_witness_v1.source_row,gm_full_witness_v1.observation IN ACCESS EXCLUSIVE MODE;
 IF EXISTS(SELECT 1 FROM gm_full_witness_v1.source_row) OR EXISTS(SELECT 1 FROM gm_full_witness_v1.observation) THEN RAISE EXCEPTION 'GM full witness enrollment or observation exists'; END IF;
END;$pre$;
SET LOCAL ROLE snapshot_owner;
DROP FUNCTION gm_full_witness_v1.observe_finish();
DROP FUNCTION gm_full_witness_v1.observe_begin();
DROP FUNCTION gm_full_witness_v1.live_source(text,bigint);
DROP FUNCTION gm_full_witness_v1.publish();
DROP FUNCTION gm_full_witness_v1.role_exact(name);
DROP TABLE gm_full_witness_v1.observation;
DROP TABLE gm_full_witness_v1.source_row;
DROP SCHEMA gm_full_witness_v1 RESTRICT;
RESET ROLE;
COMMIT;
