-- Review-only empty schema reversal. Refuse any populated metadata or quarantine.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ DECLARE tab text; populated boolean; BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner'
 OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RAISE EXCEPTION 'normal media N0 rollback unavailable';END IF;
 FOREACH tab IN ARRAY ARRAY['normal_media_source_commitment','normal_media_source_item','normal_media_launch_commitment',
 'normal_media_launch_revocation','normal_media_operation_evidence','normal_media_asset_metadata','normal_media_settlement_evidence'] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='snapshot_v1' AND c.relname=tab AND c.relkind='r' AND c.relowner='snapshot_owner'::regrole
   AND c.relrowsecurity AND c.relforcerowsecurity)
  OR (SELECT count(*) FROM pg_policy p WHERE p.polrelid=to_regclass('snapshot_v1.'||tab))<>1
  OR NOT EXISTS(SELECT FROM pg_policy p WHERE p.polrelid=to_regclass('snapshot_v1.'||tab)
   AND p.polname='n0_inventory_only' AND p.polcmd='r' AND p.polroles=ARRAY['snapshot_owner'::regrole::oid]
   AND p.polpermissive AND p.polwithcheck IS NULL AND lower(replace(pg_get_expr(p.polqual,p.polrelid),' ',''))='(session_user=''snapshot_owner''::name)')
  THEN RAISE EXCEPTION 'normal media N0 inventory unavailable';END IF;
  EXECUTE format('LOCK TABLE snapshot_v1.%I IN ACCESS EXCLUSIVE MODE',tab);
  EXECUTE format('SELECT EXISTS(SELECT FROM snapshot_v1.%I)',tab) INTO populated;
  IF populated THEN RAISE EXCEPTION 'normal media N0 metadata exists';END IF;
 END LOOP;
END $p$;
DROP TABLE snapshot_v1.normal_media_settlement_evidence;
DROP TABLE snapshot_v1.normal_media_asset_metadata;
DROP TABLE snapshot_v1.normal_media_operation_evidence;
DROP TABLE snapshot_v1.normal_media_launch_revocation;
DROP TABLE snapshot_v1.normal_media_launch_commitment;
DROP TABLE snapshot_v1.normal_media_source_item;
DROP TABLE snapshot_v1.normal_media_source_commitment;
DROP FUNCTION snapshot_v1.normal_media_n0_sealed();
COMMIT;
