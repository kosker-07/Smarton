-- Proposal only, not live. Apply as profile_owner after 019 and after
-- owner_recovery_gate_v1, once snapshot_owner has run:
--   GRANT EXECUTE ON FUNCTION snapshot_v1.write_recovery_gate() TO profile_owner;
-- (a trigger function cannot be called directly). Without this file
-- profile_owner cannot log in: the operator uses SET SESSION AUTHORIZATION.
-- fenced_restore refuses any database that contains profile_v1.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $gate$ DECLARE t record; BEGIN
 IF current_user<>'profile_owner' OR session_user<>'profile_owner' THEN RAISE EXCEPTION 'profile recovery gate authority'; END IF;
 FOR t IN SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='profile_v1' AND c.relkind IN ('r','p') ORDER BY 1 LOOP
  EXECUTE format('CREATE TRIGGER a_recovery_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON profile_v1.%I FOR EACH STATEMENT EXECUTE FUNCTION snapshot_v1.write_recovery_gate()',t.relname);
 END LOOP;
END $gate$;
COMMIT;
