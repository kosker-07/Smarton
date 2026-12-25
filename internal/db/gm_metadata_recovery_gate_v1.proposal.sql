-- Review-only. Install after all GM metadata proposals and canonical owner/profile gates.
-- All eight tables owned by snapshot_owner. No role/grant/function change, no raw source or storage.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $g$ DECLARE t record; BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'GM recovery gate authority';END IF;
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
 FOR t IN SELECT * FROM (VALUES ('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation')) v(s,t) LOOP
   IF EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid=to_regclass(format('%I.%I',t.s,t.t)) AND NOT x.tgisinternal AND (left(x.tgname,15)='a_recovery_gate' OR x.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()'))) THEN RAISE EXCEPTION 'GM recovery gate already exists';END IF;
   EXECUTE format('CREATE TRIGGER a_recovery_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON %I.%I FOR EACH STATEMENT EXECUTE FUNCTION snapshot_v1.write_recovery_gate()',t.s,t.t);
 END LOOP;
END $g$;
COMMIT;
