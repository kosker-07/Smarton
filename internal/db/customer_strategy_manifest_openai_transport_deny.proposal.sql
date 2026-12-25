-- DEFAULT-OFF alternate OpenAI profile denial only. Install after A01/A02/A13 alternate stage proposals; A14/GM remain denied.
-- Existing stage stops remain unchanged. No grant, enable switch or external send.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY manifest_transport_exact_a01_identity ON snapshot_v1.customer_strategy_manifest_a01_prepared FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_transport_job',true),''));
CREATE FUNCTION snapshot_v1.manifest_transport_identity(t text,s text,j text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS NULL OR s IS NULL OR j IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') THEN RAISE EXCEPTION 'manifest transport scope invalid' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.manifest_transport_job',j,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a01_prepared p WHERE (p.tenant_id,p.subject,p.job_id)=(t,s,j)) THEN RETURN 'A01_PREPARED';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan p WHERE (p.tenant_id,p.subject,p.job_id)=(t,s,j)) THEN RETURN 'A02_PLAN';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan p WHERE (p.tenant_id,p.subject,p.job_id)=(t,s,j)) THEN RETURN 'A13_PLAN';END IF;
 -- Before a plan/prepared receipt exists, the mapped manifest itself still fences sending.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key)=(t,s,j) AND x.stage IN ('A01','A02','A13','A14','GM')) THEN RETURN 'MAPPED';END IF;
 -- Even if the mutable stage mapping was removed, the immutable owner manifest has a deterministic stage key.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m CROSS JOIN (VALUES('A01'),('A02'),('A13'),('A14'),('GM')) v(stage) WHERE (m.tenant_id,m.subject)=(t,s) AND snapshot_v1.customer_strategy_stage_key(m.request_key,v.stage)=j) THEN RETURN 'MANIFEST_STAGE_KEY';END IF;
 RETURN NULL;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_transport_identity(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_transport_catalog() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner AND NOT(v.sig='snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime')))),false)
 FROM (VALUES
 ('snapshot_v1.customer_strategy_stage_key(text,text)','00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869',false,'i'),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','6149ba212be17ced4df48882a94d288374bac291507f59654a35276c05c13676',true,'v'),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad',true,'v'),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',true,'v'),
 ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','3d3f98cbe2f7f010e11eb8cb282c4068c41487cac6436d2ae11d00eb621444ee',true,'v'),
 ('snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','7ff97f3b3312a7543c7c2efe2e38f0ca8e99aa013f4dd689bd353581602a3c22',true,'v'),
 ('snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','76a8ff2c17a6929cced9a5a01a9997f4e0df4cbfaa94579c4dd799c8b45e509d',true,'v')
 ) v(sig,digest,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 ) AND (
 SELECT count(*)=5 FROM (VALUES
 ('snapshot_v1.production_dispatch','manifest_a01_dispatch_stopped','snapshot_v1.manifest_a01_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a02_dispatch_stopped','snapshot_v1.manifest_a02_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a13_dispatch_stopped','snapshot_v1.manifest_a13_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','zz_manifest_transport_deny','snapshot_v1.manifest_transport_deny()'),
 ('snapshot_v1.deepseek_presend','zz_manifest_transport_deny','snapshot_v1.manifest_transport_deny()')
 ) v(rel,n,sig) JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig)
 WHERE x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND NOT x.tgdeferrable AND NOT x.tginitdeferred AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text='' AND x.tgoldtable IS NULL AND x.tgnewtable IS NULL
 ) AND (
 SELECT count(*)=3 AND coalesce(bool_and((v.sig='snapshot_v1.manifest_transport_catalog()' OR encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=CASE v.sig WHEN 'snapshot_v1.manifest_transport_identity(text,text,text)' THEN '9e833b33bdd4aeceb33bf9e5a2db010ecf3a7eca7ba45c4962bd7bc6368d4258' WHEN 'snapshot_v1.manifest_transport_deny()' THEN '80ce149d30950931f4353fcee04f1aa0c49def5e7448abcb7d56fd0b43623e3d' END) AND r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_transport_identity(text,text,text)',false,'v'),
 ('snapshot_v1.manifest_transport_catalog()',false,'s'),
 ('snapshot_v1.manifest_transport_deny()',true,'v')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 ) AND (SELECT count(*)=2 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass)
 AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id)');
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_transport_catalog() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_transport_deny() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'role_attempt_runtime' OR NOT snapshot_v1.manifest_transport_catalog() THEN RAISE EXCEPTION 'manifest transport catalog or caller invalid' USING ERRCODE='42501';END IF;
 IF snapshot_v1.manifest_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id) IS NOT NULL THEN RAISE EXCEPTION 'manifest transport send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_transport_deny() FROM PUBLIC;
CREATE TRIGGER zz_manifest_transport_deny BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_transport_deny();
CREATE TRIGGER zz_manifest_transport_deny BEFORE INSERT ON snapshot_v1.deepseek_presend FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_transport_deny();
DO $p$ BEGIN IF NOT snapshot_v1.manifest_transport_catalog() THEN RAISE EXCEPTION 'manifest transport catalog differs';END IF;END $p$;
COMMIT;
