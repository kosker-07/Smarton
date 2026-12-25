-- Review rollback only with complete visibility, OPEN canonical gate and no metadata.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
LOCK TABLE gm_commitment_v1.enrollment,gm_commitment_v1.decision,gm_custody_v1.enrollment,gm_custody_v1.decision,gm_witness_v1.source_row,gm_witness_v1.observation,gm_full_witness_v1.source_row,gm_full_witness_v1.observation IN ACCESS EXCLUSIVE MODE;
DO $g$ DECLARE t record;n bigint;BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'GM recovery rollback needs complete visibility';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
 WHERE n.nspname='snapshot_v1' AND p.proname='write_recovery_gate' AND p.pronargs=0 AND p.prorettype='trigger'::regtype
 AND p.prosecdef AND p.provolatile='v' AND p.proowner='snapshot_owner'::regrole AND l.lanname='plpgsql'
 AND replace(array_to_string(p.proconfig,';'),' ','')='search_path=pg_catalog,pg_temp'
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='8f3ff7b72e96beaf4f0928d6415752c85f0168aa0e6e83f3ea63b7f060ef13c0'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN ('snapshot_owner'::regrole,'profile_owner'::regrole) OR a.is_grantable AND a.grantee<>'snapshot_owner'::regrole))
 THEN RAISE EXCEPTION 'GM recovery canonical gate pin mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
 WHERE n.nspname='snapshot_v1' AND p.proname='recovery_is_open' AND p.pronargs=0 AND p.prorettype='bool'::regtype
 AND p.prosecdef AND p.provolatile='v' AND p.proowner='snapshot_owner'::regrole AND l.lanname='plpgsql'
 AND replace(array_to_string(p.proconfig,';'),' ','')='search_path=pg_catalog,pg_temp'
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='596d913c57d263f4449d615ca277fe5cab0b9897f97bf994c713c693fdebce4e'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))
 THEN RAISE EXCEPTION 'GM recovery canonical open proof pin mismatch'; END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','f') AND n.nspname IN ('gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_full_witness_v1','gm_projection_v1'))<>8
 OR (SELECT count(*) FROM (VALUES ('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation')) v(s,t) JOIN pg_namespace n ON n.nspname=v.s JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=v.t AND c.relkind='r' AND c.relowner='snapshot_owner'::regrole AND n.nspowner='snapshot_owner'::regrole)<>8 THEN RAISE EXCEPTION 'GM recovery exact table inventory differs'; END IF;
 IF NOT snapshot_v1.recovery_is_open() THEN RAISE EXCEPTION 'GM recovery rollback quarantine'; END IF;
 FOR t IN SELECT * FROM (VALUES ('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation')) v(s,t) LOOP
   EXECUTE format('SELECT count(*) FROM %I.%I',t.s,t.t) INTO n;
   IF n<>0 THEN RAISE EXCEPTION 'GM recovery rollback populated';END IF;
   IF NOT EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid=to_regclass(format('%I.%I',t.s,t.t)) AND x.tgname='a_recovery_gate' AND x.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()') AND x.tgtype=62 AND x.tgenabled='O' AND x.tgqual IS NULL AND x.tgattr::text='' AND x.tgnargs=0 AND x.tgconstraint=0 AND x.tgparentid=0 AND NOT x.tgisinternal) THEN RAISE EXCEPTION 'GM recovery rollback exact trigger missing';END IF;
 END LOOP;
END $g$;
SET LOCAL ROLE snapshot_owner;
DO $g$ DECLARE t record;BEGIN
 FOR t IN SELECT * FROM (VALUES ('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation')) v(s,t) LOOP EXECUTE format('DROP TRIGGER a_recovery_gate ON %I.%I',t.s,t.t);END LOOP;
END $g$;
COMMIT;
