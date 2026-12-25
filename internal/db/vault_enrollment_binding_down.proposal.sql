-- Review-only closure; existing encrypted tenant vault/audit/allocation preserved.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$
BEGIN
 IF session_user<>'snapshot_owner' OR current_user<>'snapshot_owner' OR NOT snapshot_v1.recovery_is_open()
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.vault_enrollment_binding(text,text,bytea)')
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef AND p.provolatile='v'
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp')
 THEN RAISE EXCEPTION 'vault enrollment closure denied'; END IF;
END;
$p$;
DROP FUNCTION snapshot_v1.vault_enrollment_binding(text,text,bytea);
COMMIT;
