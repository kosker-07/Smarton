-- Review-only exact canonical dispatch routing; no grants, activation or provider traffic.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_transport_deny()','5838d8b0481ce5d23bf5a25ffe1356cb602b3db140aca535bc5bdc8bb521e40f'),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','28f257d8f59a8b101e0d98635885c55ed2fd26543edf87da5f7e1964d5ecc66d'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','3ee3713fe6e1f36ef7f4f18b1e7fec0ff74db92af854cd5eeba8e74367bd8260'),
 ('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','2f0321eca219cf8ac9dfd7e32d93cbd0e36ab3b5c9ba1986f0936df206c37ec2'),
 ('snapshot_v1.manifest_transport_catalog()','bd04765deef4c9b59c8a1f8c514917a23ee753104d645a4b360ea74a72668daf'),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad'),
 ('snapshot_v1.manifest_a02_runtime_pins()','e21e1b1ed9127851da13219a4e5487336b458989f37ee2b7a1d2255c624f7c49'),
 ('snapshot_v1.manifest_launch_prerequisites()','24aebfb20fb25d295de08db00ac5627f620c1f8bb10186379769033c2528b5d7'),
 ('snapshot_v1.broker_metadata_prerequisites()','1cb52a43cef8ad6894c2103a10d2cf37a4edef7f240d4666c62df4f44ca77c06')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>9 THEN RAISE EXCEPTION 'exact previous canonical routing profile differs';END IF;END $pre$;
CREATE FUNCTION snapshot_v1.manifest_dispatch_scope_current(t text,s text,j text,w text,g bigint,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ident text;plan snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;
BEGIN
 ident:=snapshot_v1.manifest_transport_identity(t,s,j);
 IF ident='A01_PREPARED' THEN RETURN snapshot_v1.broker_dispatch_scope_current(t,s,j,w,g,r,p,m);END IF;
 IF ident IS DISTINCT FROM 'A02_PLAN' OR r IS NULL OR p IS NULL OR snapshot_v1.stage_a02_dispatch_scope_current(t,s,j,w,g,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.manifest_a02_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a02_runtime_job',j,true);
 RETURN EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a02_prepared x JOIN snapshot_v1.customer_strategy_run_job y USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan,y.stage,y.job_key)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan,'A02',j));
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan pp WHERE (pp.tenant_id,pp.subject,pp.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 AND snapshot_v1.manifest_dispatch_scope_current(NEW.tenant_id,NEW.subject,NEW.job_id,NULL,NULL,NEW.request_sha256,NEW.payload_sha256,NULL) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'manifest A02 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_transport_deny() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'role_attempt_runtime' OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true THEN RAISE EXCEPTION 'manifest transport catalog or caller invalid' USING ERRCODE='42501';END IF;
 IF snapshot_v1.manifest_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id) IS NOT NULL THEN
  IF TG_RELID='snapshot_v1.production_dispatch'::regclass AND snapshot_v1.manifest_dispatch_scope_current(NEW.tenant_id,NEW.subject,NEW.job_id,NULL,NULL,NEW.request_sha256,NEW.payload_sha256,NULL) IS TRUE THEN RETURN NEW;END IF; RAISE EXCEPTION 'manifest transport send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.consume_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true) THEN RETURN;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A02' THEN
   source_deadline:=snapshot_v1.a02_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='GM' THEN
   source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL THEN
   IF snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true THEN RETURN;END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A02_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a02_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.stage_broker_epoch',true);
   ELSE
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_broker_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk);
   END IF;
   IF NOT FOUND OR source_deadline IS NULL OR source_deadline<=floor(extract(epoch FROM clock_timestamp()))::bigint THEN RETURN;END IF;
 END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint,source_deadline),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.reverify_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true) THEN RETURN;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A02' THEN
   source_deadline:=snapshot_v1.a02_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='GM' THEN
   source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL THEN
   IF snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true THEN RETURN;END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A02_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a02_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.stage_broker_epoch',true);
   ELSE
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_broker_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk);
   END IF;
   IF NOT FOUND OR source_deadline IS NULL OR source_deadline<=floor(extract(epoch FROM clock_timestamp()))::bigint THEN RETURN;END IF;
 END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk
   AND d.request_sha256=request_hash AND d.payload_sha256=payload_hash AND d.configuration_sha256=p.configuration_sha256)
 THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint,source_deadline),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.resolve_customer_key_cipher(t text,sub text,jk text,worker text,gen bigint,ref_value text,config_hash text)
 RETURNS TABLE(key_ref text,generation bigint,encryption_key_version text,nonce bytea,ciphertext bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 BEGIN
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,p.request_sha256,p.payload_sha256,g.model) IS DISTINCT FROM true) THEN RETURN;END IF;
 IF p.credential_ref IS DISTINCT FROM ref_value OR p.configuration_sha256 IS DISTINCT FROM config_hash
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.role_attempt a
   USING(tenant_id,subject,job_id,request_sha256)
   WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk AND a.state='PRESEND' AND d.configuration_sha256=config_hash
    AND a.lease_generation=gen AND a.worker_actor=worker AND a.authority_sha256=g.authority_sha256
    AND a.reservation_id=g.reservation_id AND a.idempotency_key=g.idempotency_key
    AND d.request_sha256=p.request_sha256 AND d.payload_sha256=p.payload_sha256
    AND p.authority_sha256=g.authority_sha256 AND p.credential_ref=ref_value) THEN RETURN; END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,p.request_sha256,p.payload_sha256,g.model) IS DISTINCT FROM true THEN RETURN;END IF;
 RETURN QUERY SELECT v.key_ref,v.generation,v.encryption_key_version,v.nonce,v.ciphertext
  FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t AND v.active AND v.key_ref=ref_value;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_transport_catalog() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=15 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner AND NOT(v.sig IN ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)') AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.customer_strategy_stage_key(text,text)','00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869',false,'i'),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','ed6377c0ba3c60575c36648f7ee14f865cc6044b88d72be561108f2e49130889',true,'v'),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','72c2223c91a03b6d2e89e0020687a5cede3642e9d3c3f294028a7170c4b29034',true,'v'),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',true,'v'),
 ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','3d3f98cbe2f7f010e11eb8cb282c4068c41487cac6436d2ae11d00eb621444ee',true,'v'),
 ('snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','7ff97f3b3312a7543c7c2efe2e38f0ca8e99aa013f4dd689bd353581602a3c22',true,'v'),
 ('snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','76a8ff2c17a6929cced9a5a01a9997f4e0df4cbfaa94579c4dd799c8b45e509d',true,'v')
,
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','30794ce272db3c6c97e7608a34836dae4771ca94de1818a5cf6b1b6c06f0fd10',true,'v'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','43d0033b05630d536debb160067383ceccada9df62b983619f454b65cbb90fe8',true,'v'),
 ('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','08af963a9571295bc7116813619c8d5d4fb8b861390b6ef06e711fb02d769d0f',true,'v'),
 ('snapshot_v1.broker_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','ebec18ee6096b8eda7278782f9bf15165856e91eb8b1eae2794a182a95cb732a',false,'v'),
 ('snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','8b699006fe2ed743a3bec91af4aec570a334b00bff9587b956dae349d2935a8d',true,'v'),
 ('snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb',true,'v')
,
 ('snapshot_v1.manifest_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','8575d04b8b10b1cb3ac59fd5c491d9429ad0d2e8d5860c99fe1de371cef072d2',false,'v'),
 ('snapshot_v1.stage_a02_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','6ba19d5654fb763f3b8c32dbadae0fa7e598b07ba50211db8f4de8ccf197a880',false,'v')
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
 SELECT count(*)=3 AND coalesce(bool_and((v.sig='snapshot_v1.manifest_transport_catalog()' OR encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=CASE v.sig WHEN 'snapshot_v1.manifest_transport_identity(text,text,text)' THEN '9e833b33bdd4aeceb33bf9e5a2db010ecf3a7eca7ba45c4962bd7bc6368d4258' WHEN 'snapshot_v1.manifest_transport_deny()' THEN '84b42c7d3f401df31db5957f6aeb59f015673a3b4102711c63b0949d43b518b3' END) AND r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_transport_identity(text,text,text)',false,'v'),
 ('snapshot_v1.manifest_transport_catalog()',false,'s'),
 ('snapshot_v1.manifest_transport_deny()',true,'v')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 ) AND (SELECT count(*)=2 FROM pg_class x WHERE x.oid IN ('snapshot_v1.manifest_broker_send_enable'::regclass,'snapshot_v1.manifest_broker_dispatch_scope'::regclass) AND x.relrowsecurity AND x.relforcerowsecurity AND pg_get_userbyid(x.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.relacl,acldefault('r',x.relowner))) a WHERE a.grantee<>x.relowner)) AND (SELECT count(*)=2 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass)
 AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id)');
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.manifest_a02_canonical_pins() AND count(*)=17 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0 OR (v.private AND a.grantee<>x.proowner) OR (v.sig IN ('snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','snapshot_v1.revoke_manifest_a02_late_source(text,text,text)') AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid)))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a02_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','a3823b3c8886da59f84e0e6ee89dccc1ba474915749ba7e6cbff7a828fe64add',false,'v',true),
 ('snapshot_v1.manifest_a02_canonical_pins()','9a9d00f7455d65c6dcc5fdd96534c7860363a1f42d28ca4ba2b7ef0ca6811247',false,'s',true),
 ('snapshot_v1.manifest_a02_hold_binding_fence()','9c66e7f2432020fd5ca0a9edfe58469b047d72e83aafa18d5ef8437badb9859d',true,'v',true),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','72c2223c91a03b6d2e89e0020687a5cede3642e9d3c3f294028a7170c4b29034',true,'v',true),
 ('snapshot_v1.manifest_a02_plan_shape(jsonb)','cd23e19bad830286229a3b083eac8ee24f724c409472be071088c9ecf44c817c',false,'i',true),
 ('snapshot_v1.manifest_a02_plan_current(text,text,text,text,jsonb,jsonb)','2cfd177dee554c747a39346c145cb27c0559b029aed06cc6ff3623f369bff9fa',false,'v',true),
 ('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)','11019871fb76850e607d8dd2dd428a8ffcbe1b737b285bf4037f972bf1b93e95',true,'v',false),
 ('snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb)','fac5c125170811c79c232ec3cf7d1b3b6542ffb2b7307c00024cfe27ba240fb5',true,'v',false),
 ('snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb)','deafca5d08559af6e77787b133f92964eef047090743e57b195da72028d4aae7',true,'v',false),
 ('snapshot_v1.a02_require_bound_hold()','ef4e0932046dce1b5e5c50660c4b4f9977199b06374aec23fef66c3d080d0dfe',true,'v',false),
 ('snapshot_v1.a02_require_bound_provider()','56908b18b84bcc783fd564656f2778f28b258131e5269dbe00635eb2806ee2b4',true,'v',false),
 ('snapshot_v1.claim_preapproved_a02(text,text,text,text,text,text,text)','82e6a0dfd150fd846e7cd063beb6dcb54e3368cfc6f1cbba93d1872bf345082d',true,'v',false),
 ('snapshot_v1.customer_vault_a02_ready(text,text,text,text,text,text)','ba12d1a60048dc720099416ad32402a311bdda43c1082f1900c8fd970e8c3c39',true,'v',false)
,
 ('snapshot_v1.manifest_a02_late_marker(text,text,text)','4f35d7fd138123e2e0d7adda44d2167eba6aa43229808f45eac351511366e721',false,'i',true),
 ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79',false,'v',true),
 ('snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','46f9b40c3872d6ea6f7705b9f3b203b4f4fa7c1c474d178abc6b172676d82add',true,'v',false),
 ('snapshot_v1.revoke_manifest_a02_late_source(text,text,text)','ffae3ae36fd01e48c42268a15923640728ca086da711e418ff043cbea467e6cb',true,'v',false)
 ) v(sig,digest,definer,volatility,private) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 AND snapshot_v1.manifest_transport_catalog()
 AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams()
 AND snapshot_v1.manifest_a02_runtime_pins() AND snapshot_v1.manifest_a02_runtime_seams()
 AND snapshot_v1.manifest_a13_runtime_pins() AND snapshot_v1.manifest_a13_runtime_seams()
 FROM (VALUES ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a',false,'v'),
('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67',false,'v'),
('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','03da709d3d1d4bc848da0668cbf9f7727f6d8510acb0d3acf97116b7f9c51bb9',false,'v'),
('snapshot_v1.manifest_transport_catalog()','bf02b0164a599da351f4b7eb29aafdd5ec3d9f89a7738ae8fe4a86f499cad349',false,'s'),
('snapshot_v1.manifest_transport_deny()','84b42c7d3f401df31db5957f6aeb59f015673a3b4102711c63b0949d43b518b3',true,'v')) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND snapshot_v1.stage_launch_prereqs()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','2c0ee832ed53ee8a26f06a9d5a0791f2ed3de90eee20c8a2df9684cd5330a6fa',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','ffac07f0478a0b01f6e2450fe4489132c4fbd1c656cbc26204f89e5b910f0e8a',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','5cd841c1d961fdc9b0484a070f20d7bd39c95d6cda86b5da4ccf2b8e6fbb50a6',true,'v',false),
('snapshot_v1.stage_launch_prereqs()','40f54600c8f1237123ac50a04d77b950cb9531e1e9f4d1392948d8c5c45b9aad',false,'s',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_dispatch_scope_current(text,text,text,text,bigint,text,text,text) FROM PUBLIC;
DO $post$ BEGIN IF snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true OR snapshot_v1.manifest_a02_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true THEN RAISE EXCEPTION 'composed canonical routing profile differs';END IF;END $post$;
COMMIT;
