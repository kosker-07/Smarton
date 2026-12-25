-- Additive deny only for managed GM. Never enables production reservation,
-- credential resolution or a provider send. Existing four stage/shared
-- deny functions, pins and triggers are unchanged.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY managed_gm_transport_manifest_exact ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'')
 AND (snapshot_v1.customer_strategy_stage_key(request_key,'GM')=nullif(current_setting('smarton.managed_gm_transport_job',true),'')
 OR request_key=nullif(current_setting('smarton.managed_gm_transport_run',true),'')));
CREATE POLICY managed_gm_transport_mapping_exact ON snapshot_v1.customer_strategy_run_job FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'')
 AND stage='GM' AND job_key=nullif(current_setting('smarton.managed_gm_transport_job',true),''));
CREATE FUNCTION snapshot_v1.managed_gm_transport_identity(t text,s text,j text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE k text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR j IS NULL OR s IS NULL THEN RAISE EXCEPTION 'managed GM transport scope invalid' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM set_config('smarton.managed_gm_transport_job',j,true);PERFORM set_config('smarton.managed_gm_transport_run','',true);
 SELECT x.request_key INTO k FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'GM');
 IF FOUND THEN PERFORM set_config('smarton.managed_gm_transport_run',k,true);END IF;
 -- Owner manifest remains even if mutable mapping is missing or revoked.
 -- A changed GM mapping also fails closed while its owner manifest exists.
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject)=(t,s)
  AND (snapshot_v1.customer_strategy_stage_key(m.request_key,'GM')=j OR m.request_key=k));
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_gm_transport_identity(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.managed_gm_transport_catalog() RETURNS boolean
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT (SELECT count(*)=4 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.sig='snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.customer_strategy_stage_key(text,text)','00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869',false,'i'),
 ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','3d3f98cbe2f7f010e11eb8cb282c4068c41487cac6436d2ae11d00eb621444ee',true,'v'),
 ('snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','7ff97f3b3312a7543c7c2efe2e38f0ca8e99aa013f4dd689bd353581602a3c22',true,'v'),
 ('snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','76a8ff2c17a6929cced9a5a01a9997f4e0df4cbfaa94579c4dd799c8b45e509d',true,'v')
 ) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)) THEN RETURN false;END IF;
 -- If the existing shared transport stop is installed, require that exact
 -- reviewed catalog and leave its six original trigger bodies untouched.
 IF to_regprocedure('snapshot_v1.manifest_transport_catalog()') IS NOT NULL THEN
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_transport_catalog()') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5004cd6a3bf8e71f28b0744770d6dea706d9bf922ca50c9d64afb5c48a275a10' AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) OR NOT snapshot_v1.manifest_transport_catalog() THEN RETURN false;END IF;
 END IF;
 RETURN (SELECT count(*)=2 FROM (VALUES('snapshot_v1.production_dispatch'),('snapshot_v1.deepseek_presend')) v(rel) JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname='zz_managed_gm_transport_deny' AND x.tgfoid=to_regprocedure('snapshot_v1.managed_gm_transport_deny()')
 WHERE x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND NOT x.tgdeferrable AND NOT x.tginitdeferred AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text='' AND x.tgoldtable IS NULL AND x.tgnewtable IS NULL)
 AND (SELECT count(*)=3 AND coalesce(bool_and(pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 FROM (VALUES('snapshot_v1.managed_gm_transport_identity(text,text,text)',false,'v'),('snapshot_v1.managed_gm_transport_catalog()',false,'s'),('snapshot_v1.managed_gm_transport_deny()',true,'v')) v(sig,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig));
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_gm_transport_catalog() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.managed_gm_transport_deny() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'role_attempt_runtime' OR NOT snapshot_v1.managed_gm_transport_catalog() THEN RAISE EXCEPTION 'managed GM transport catalog or caller invalid' USING ERRCODE='42501';END IF;
 IF snapshot_v1.managed_gm_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id) THEN RAISE EXCEPTION 'managed GM transport send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_gm_transport_deny() FROM PUBLIC;
CREATE TRIGGER zz_managed_gm_transport_deny BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.managed_gm_transport_deny();
CREATE TRIGGER zz_managed_gm_transport_deny BEFORE INSERT ON snapshot_v1.deepseek_presend FOR EACH ROW EXECUTE FUNCTION snapshot_v1.managed_gm_transport_deny();
DO $p$ BEGIN IF NOT snapshot_v1.managed_gm_transport_catalog() THEN RAISE EXCEPTION 'managed GM deny exact catalog differs';END IF;END $p$;
COMMIT;
