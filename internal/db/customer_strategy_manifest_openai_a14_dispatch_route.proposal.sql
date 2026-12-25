-- Review-only A14 canonical transport scope extension. No send enable or private grants here.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN IF snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true OR snapshot_v1.manifest_a14_derivation_pins() IS DISTINCT FROM true OR (SELECT count(*) FROM (VALUES ('snapshot_v1.manifest_transport_catalog()','69051a92042660880fa3f2c05a7d366dd7b9f4073b6bed03e3d35dcd102a5d58'),('snapshot_v1.manifest_a14_dispatch_stopped()','9007bceab3a21665980da5bcb09a20e80182f48d62d932c3014011b82483ea49'),('snapshot_v1.manifest_a14_derivation_pins()','913017eb927e74ca1b5b411fd426d0446c3abe5567b51687c2beabe31d384992'),('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','eb6335e83fd3155547628fc6eb9f8da9e90a8b569139cb1939dd383f93c7156b'),('snapshot_v1.manifest_launch_prerequisites()','6af769ffa8b47c2bdfc43b9cb45a0efc61bdfbdf5ab6ecf0f89c599990f7a0eb'),('snapshot_v1.broker_metadata_prerequisites()','a7b4a6d46d75356c45661d6729bf5f6ce7613c559ab333ac87936bcd42897914'),('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','c1bc0293df1647e807dae2b2e3dfd7533f094adcbff8858f2f3f3e20210e7c02'),('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','5622b031e7d250b4a50bb1c7e3bdb62f5509c350802ca8ee142012d964a6c8b1')) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>8 THEN RAISE EXCEPTION 'exact A14 route prior pins required';END IF;END $pre$;
CREATE POLICY manifest_transport_exact_a14_identity ON snapshot_v1.customer_strategy_manifest_a14_plan FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_transport_job',true),''));
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_dispatch_scope_current(t text,s text,j text,w text,g bigint,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ident text;plan snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;p13 snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;p14 snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;
BEGIN
 ident:=snapshot_v1.manifest_transport_identity(t,s,j);
 IF r IS NOT NULL AND p IS NOT NULL AND current_setting('smarton.a14_stage_broker_epoch',true) IS NOT NULL THEN RAISE NOTICE 'A14_SCOPE_DIAG_IDENT_%',coalesce(ident,'NULL');END IF;
 IF ident='A01_PREPARED' THEN RETURN snapshot_v1.broker_dispatch_scope_current(t,s,j,w,g,r,p,m);END IF;
 IF ident='A14_PLAN' THEN
  IF r IS NULL OR p IS NULL OR snapshot_v1.stage_a14_dispatch_scope_current(t,s,j,w,g,r,p,m) IS DISTINCT FROM true THEN RAISE NOTICE 'A14_SCOPE_DIAG_STAGE_SCOPE_FALSE';RETURN false;END IF;
  SELECT * INTO p14 FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
  IF NOT FOUND THEN RAISE NOTICE 'A14_SCOPE_DIAG_PLAN_NOT_FOUND';RETURN false;END IF;
  PERFORM set_config('smarton.manifest_a14_runtime_plan',p14.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
  RAISE NOTICE 'A14_SCOPE_DIAG_PREPARED_%_MAP_%',EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,p14.request_key,j,p14.execution_plan_sha,p14.execution_plan)),EXISTS(SELECT FROM snapshot_v1.customer_strategy_run_job y WHERE (y.tenant_id,y.subject,y.request_key,y.stage,y.job_key)=(t,s,p14.request_key,'A14',j));
  RETURN EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a14_prepared x JOIN snapshot_v1.customer_strategy_run_job y USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan,y.stage,y.job_key)=(t,s,p14.request_key,j,p14.execution_plan_sha,p14.execution_plan,'A14',j));
 END IF;
 IF ident='A13_PLAN' THEN
  IF r IS NULL OR p IS NULL OR snapshot_v1.stage_a13_dispatch_scope_current(t,s,j,w,g,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
  SELECT * INTO p13 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
  IF NOT FOUND THEN RETURN false;END IF;
  PERFORM set_config('smarton.manifest_a13_runtime_plan',p13.request_key,true);PERFORM set_config('smarton.manifest_a13_runtime_job',j,true);
  RETURN EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_prepared x JOIN snapshot_v1.customer_strategy_run_job y USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan,y.stage,y.job_key)=(t,s,p13.request_key,j,p13.execution_plan_sha,p13.execution_plan,'A13',j));
 END IF;
 IF ident IS DISTINCT FROM 'A02_PLAN' OR r IS NULL OR p IS NULL OR snapshot_v1.stage_a02_dispatch_scope_current(t,s,j,w,g,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.manifest_a02_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a02_runtime_job',j,true);
 RETURN EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a02_prepared x JOIN snapshot_v1.customer_strategy_run_job y USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan,y.stage,y.job_key)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan,'A02',j));
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF (EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan pp WHERE (pp.tenant_id,pp.subject,pp.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A14')))
 AND snapshot_v1.manifest_dispatch_scope_current(NEW.tenant_id,NEW.subject,NEW.job_id,NULL,NULL,NEW.request_sha256,NEW.payload_sha256,NULL) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'manifest A14 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.consume_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RAISE NOTICE 'A14_DISPATCH_DIAG_1'; RETURN; END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true) THEN RAISE NOTICE 'A14_DISPATCH_DIAG_2'; RETURN;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RAISE NOTICE 'A14_DISPATCH_DIAG_3'; RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RAISE NOTICE 'A14_DISPATCH_DIAG_4'; RETURN; END IF;
 ELSIF g.role='A02' THEN
   source_deadline:=snapshot_v1.a02_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RAISE NOTICE 'A14_DISPATCH_DIAG_5'; RETURN; END IF;
 ELSIF g.role='A13' THEN
   source_deadline:=snapshot_v1.a13_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RAISE NOTICE 'A14_DISPATCH_DIAG_6'; RETURN; END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A13_PLAN' AND snapshot_v1.manifest_a13_runtime_current(t,sub,jk,worker,gen,request_hash) IS DISTINCT FROM true THEN RAISE NOTICE 'A14_DISPATCH_DIAG_7'; RETURN;END IF;
 ELSIF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RAISE NOTICE 'A14_DISPATCH_DIAG_8'; RETURN; END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A14_PLAN' AND snapshot_v1.manifest_a14_runtime_current(t,sub,jk,worker,gen,request_hash) IS DISTINCT FROM true THEN RAISE NOTICE 'A14_DISPATCH_DIAG_9'; RETURN;END IF;
 ELSIF g.role='GM' THEN
   source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
   IF source_deadline IS NULL THEN RAISE NOTICE 'A14_DISPATCH_DIAG_10'; RETURN; END IF;
 END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL THEN
   IF snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true THEN RAISE NOTICE 'A14_DISPATCH_DIAG_11'; RETURN;END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A02_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a02_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.stage_broker_epoch',true);
   ELSIF snapshot_v1.manifest_transport_identity(t,sub,jk)='A14_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a14_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.a14_stage_broker_epoch',true);
   ELSIF snapshot_v1.manifest_transport_identity(t,sub,jk)='A13_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a13_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.a13_stage_broker_epoch',true);
   ELSE
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_broker_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk);
   END IF;
   IF NOT FOUND OR source_deadline IS NULL OR source_deadline<=floor(extract(epoch FROM clock_timestamp()))::bigint THEN RAISE NOTICE 'A14_DISPATCH_DIAG_12'; RETURN;END IF;
 END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RAISE NOTICE 'A14_DISPATCH_DIAG_13'; RETURN; END IF;
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE NOTICE 'A14_DISPATCH_DIAG_14'; RETURN; END IF;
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
 ELSIF g.role='A13' THEN
   source_deadline:=snapshot_v1.a13_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A13_PLAN' AND snapshot_v1.manifest_a13_runtime_current(t,sub,jk,worker,gen,request_hash) IS DISTINCT FROM true THEN RETURN;END IF;
 ELSIF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A14_PLAN' AND snapshot_v1.manifest_a14_runtime_current(t,sub,jk,worker,gen,request_hash) IS DISTINCT FROM true THEN RETURN;END IF;
 ELSIF g.role='GM' THEN
   source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL THEN
   IF snapshot_v1.manifest_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true THEN RETURN;END IF;
   IF snapshot_v1.manifest_transport_identity(t,sub,jk)='A02_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a02_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.stage_broker_epoch',true);
   ELSIF snapshot_v1.manifest_transport_identity(t,sub,jk)='A14_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a14_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.a14_stage_broker_epoch',true);
   ELSIF snapshot_v1.manifest_transport_identity(t,sub,jk)='A13_PLAN' THEN
    SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_stage_a13_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk) AND e.epoch::text=current_setting('smarton.a13_stage_broker_epoch',true);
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
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_transport_catalog() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=18 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner AND NOT(v.sig IN ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)') AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.customer_strategy_stage_key(text,text)','00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869',false,'i'),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','ed6377c0ba3c60575c36648f7ee14f865cc6044b88d72be561108f2e49130889',true,'v'),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','72c2223c91a03b6d2e89e0020687a5cede3642e9d3c3f294028a7170c4b29034',true,'v'),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','42a5a8c1edc67b3899f875113185437f5fcbb613e65d8997d0fa5acc8ef204f4',true,'v'),
 ('snapshot_v1.manifest_a14_dispatch_stopped()','f930b510b4509456458bf56489a5f98f79914bd33ce660cb3894104cbb253f8e',true,'v'),
 ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','3d3f98cbe2f7f010e11eb8cb282c4068c41487cac6436d2ae11d00eb621444ee',true,'v'),
 ('snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','7ff97f3b3312a7543c7c2efe2e38f0ca8e99aa013f4dd689bd353581602a3c22',true,'v'),
 ('snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','76a8ff2c17a6929cced9a5a01a9997f4e0df4cbfaa94579c4dd799c8b45e509d',true,'v')
,
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','f2384b275cf78c73a6494c6cd6dc23f572b7f17783f26e3e19f6f7a1ad1ce769',true,'v'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','e344ab7241913314449a0a8901d91d94b981540d8d9dc1fa46742a20a6d52167',true,'v'),
 ('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','08af963a9571295bc7116813619c8d5d4fb8b861390b6ef06e711fb02d769d0f',true,'v'),
 ('snapshot_v1.broker_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','ebec18ee6096b8eda7278782f9bf15165856e91eb8b1eae2794a182a95cb732a',false,'v'),
 ('snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','8b699006fe2ed743a3bec91af4aec570a334b00bff9587b956dae349d2935a8d',true,'v'),
 ('snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb',true,'v')
,
 ('snapshot_v1.manifest_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','f45d86e039f1375dbc365b19e9ea70fb6f0b1d2441ab5e63c780d3b9edfbf6bd',false,'v'),
 ('snapshot_v1.stage_a02_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','6ba19d5654fb763f3b8c32dbadae0fa7e598b07ba50211db8f4de8ccf197a880',false,'v')
,
 ('snapshot_v1.stage_a13_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','4f5596e7e0477a6a44bd8e15f1bf1b67ebb613adb3eaa138224ba9a42db2d676',false,'v'),
 ('snapshot_v1.stage_a14_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','0c3e7ff00aee7182e4bfec2549179caf1d3cb068f214304f14a39b263084cbc6',false,'v')
 ) v(sig,digest,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 ) AND (
 SELECT count(*)=6 FROM (VALUES
 ('snapshot_v1.production_dispatch','manifest_a01_dispatch_stopped','snapshot_v1.manifest_a01_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a02_dispatch_stopped','snapshot_v1.manifest_a02_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a13_dispatch_stopped','snapshot_v1.manifest_a13_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a14_dispatch_stopped','snapshot_v1.manifest_a14_dispatch_stopped()'),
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
 AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id)') AND EXISTS(SELECT FROM pg_policy a JOIN pg_policy b ON b.polrelid='snapshot_v1.customer_strategy_manifest_a01_prepared'::regclass AND b.polname='manifest_transport_exact_a01_identity' WHERE a.polrelid='snapshot_v1.customer_strategy_manifest_a14_plan'::regclass AND a.polname='manifest_transport_exact_a14_identity' AND a.polcmd='r' AND b.polcmd='r' AND a.polpermissive AND b.polpermissive AND a.polroles=ARRAY[to_regrole('snapshot_owner')::oid] AND b.polroles=a.polroles AND a.polwithcheck IS NULL AND b.polwithcheck IS NULL AND pg_get_expr(a.polqual,a.polrelid)=pg_get_expr(b.polqual,b.polrelid));
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_derivation_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.a14_stage_launch_prereqs()') AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='7d4f350f3b5056c971210765d4054a10c1ff7c3ae78c4cb4b0c1e1cdb295fe61' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND EXISTS(SELECT FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.customer_strategy_manifest_a14_plan'::regclass AND x.tgname='manifest_a14_late_plan_fence' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_a14_late_plan_fence()') AND x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0) AND count(*)=21 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a14_%' AND a.grantee<>x.proowner)))),false)
 FROM (VALUES
 ('snapshot_v1.a14_sources_current(text,text,text,text,bigint,text,bigint,text)','4b9fa1d142fef13adc81466aa334374261585efdd5a7828fc58f76fbc61bc098',false),
 ('snapshot_v1.a14_worker_source_rows(text,text,text,text,bigint,text,bigint,text)','7b0b52e27dbc7c02cc15280c90a9e371c472e7178c6ca2a619b341156b3be60d',false),
 ('snapshot_v1.a14_worker_ga4_current(text,text,text,text,bigint,text)','f7e1416c6436dc763a1735cee42e4cbca04bf99a3b92e3b0c6b250cb59c3b1ff',false),
 ('snapshot_v1.reserve_a14_operating(text,text,text,text,bigint,text,bigint,text)','295b3788de15613d584d44b1198fc09cb75855d0443f8860332bbc215be0c21e',true),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false),
 ('snapshot_v1.claim_preapproved_a14(text,text,text,text,text,text,text)','47b2b876cd647123599cb37ade8be8ab5d83056db1697ee31620b98ae7567219',true),
 ('snapshot_v1.a14_require_bound_hold()','c52962247b7e66d0699dfe7175af7a5a2bf5800e94d2ba1ce8f7123c65d77db2',true),
 ('snapshot_v1.a14_require_bound_provider()','c60225f3cf5d5ccfdac9eabfb3b90126849a65d1fda4dbeac2a1824fe630101d',true),
 ('snapshot_v1.customer_vault_a14_ready(text,text,text,text,text,text)','18f0e4443fb803ac0c7b0b206533bff63f04bbfd97fdc92badf07f09a348505c',true),
 ('snapshot_v1.manifest_a14_hold_binding_fence()','a94e7dd260e348e0c43bff4ec7f97cee258cd72e2406c34a8d836f2a6f0c19e6',true),
 ('snapshot_v1.manifest_a14_latest_ga4_fence()','3cdbad85d77f4f048f330eb4d2e338515517a26eece84c9a5f52cb139a5220c6',true),
 ('snapshot_v1.manifest_a14_dispatch_stopped()','f930b510b4509456458bf56489a5f98f79914bd33ce660cb3894104cbb253f8e',true)
,
 ('snapshot_v1.manifest_a14_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','c0357eb7da09fe56cd89ba4af320a796c4df9094b6c2b519cb9fdf1c17b92199',false),
 ('snapshot_v1.manifest_a13_openai_config_revocation_lock()','eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1',true),
 ('snapshot_v1.manifest_a14_plan_current(text,text,text,text,jsonb,jsonb)','733bd370cc75cc72f32a0df9cf8a9febe27416099c7609e16c0adda740bd5d72',false),
 ('snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)','2e6727190e8016c8ff1ce72edb4a1d5cc44148cc7a9700c20005fc97f08a5c7f',true)
,
 ('snapshot_v1.manifest_a14_late_descriptor(text,text,text,text,jsonb)','ff1c172f6365d0c2da781c0e28805f5ea55fa26f3d485fc711840c787ec3bf3e',false),
 ('snapshot_v1.manifest_a14_derive_at_hold()','5ac0bbd6282060f7a36e7fb04ed03626e71c1901f7cb56b4c03b0957f80d3647',true),
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df',false),
 ('snapshot_v1.manifest_a14_attempt_fence()','eb12c8cfa13760336c3f84ee5169430638f5e2aea9d63d9316eb55f1d6e4cc9b',true),
 ('snapshot_v1.manifest_a14_late_plan_fence()','00b6434feb7ec709f680e491ff911c9bb1abd9b04ea807a6183433871e7dc3ab',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_rpc_stage_current(t text,s text,j text,w text,g bigint,st text,model_name text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE; mapping text; strict_stage text; strict_request text; exact_request text; sg text; expected text; current_ok boolean;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 strict_stage:=nullif(current_setting('smarton.managed_rpc_stage',true),'');
 strict_request:=nullif(current_setting('smarton.managed_rpc_request',true),'');
 IF strict_stage IS NOT NULL AND (strict_stage NOT IN ('A01','A02','A13','A14') OR strict_stage IS DISTINCT FROM st OR strict_request IS NULL OR strict_request!~'^[a-f0-9]{64}$') THEN RETURN false;END IF;
 IF st NOT IN ('A01','A02','A13','A14','GM') THEN RETURN strict_stage IS NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM set_config('smarton.managed_rpc_job',j,true);PERFORM set_config('smarton.managed_rpc_role',st,true);
 SELECT x.* INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject)=(t,s) AND snapshot_v1.customer_strategy_stage_key(x.request_key,st)=j;
 IF NOT FOUND THEN
  -- Explicit broker plan cannot fall through to an unprepared/legacy job;
  -- original non-managed callers retain their reviewed canonical path.
  IF strict_stage IS NOT NULL THEN RETURN false;END IF;
  -- The narrower previous A14 wrapper, if installed, remains at least as strict.
  IF st='A14' AND model_name='deepseek-flash' AND to_regprocedure('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)') IS NOT NULL THEN
   IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='56802b470beb1b59cd0ef1f82f7631356cbc6e94674c790bd44b891acc7cd534' AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
   RETURN snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,NULL);
  END IF;
  RETURN true;
 END IF;
 SELECT x.request_key INTO mapping FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,st);
 IF NOT FOUND OR mapping IS DISTINCT FROM m.request_key OR m.envelope->st->>'model' IS DISTINCT FROM model_name OR m.envelope->st->>'provider' IS DISTINCT FROM 'openai' OR model_name IS NULL OR model_name !~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR model_name LIKE 'gpt-fixture%' THEN RETURN false;END IF;
 CASE st
 WHEN 'A01' THEN sg:='snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)';expected:='065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a';
 WHEN 'A02' THEN sg:='snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)';expected:='a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67';
 WHEN 'A13' THEN sg:='snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)';expected:='ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f';
 WHEN 'A14' THEN sg:='snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)';expected:='7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df';
 ELSE RETURN false; -- managed GM has a separate unimplemented source-current seam
 END CASE;
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(sg)
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
 IF st='A02' AND (SELECT count(*) FROM (VALUES
   ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79','v'),
   ('snapshot_v1.manifest_a02_runtime_pins()','e21e1b1ed9127851da13219a4e5487336b458989f37ee2b7a1d2255c624f7c49','s')
  ) v(sig,digest,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
  WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) <>2 THEN RETURN false;END IF;
 IF st='A14' AND (SELECT count(*) FROM (VALUES
   ('snapshot_v1.manifest_a14_derivation_pins()','7b975503a2b3cae5a7202a72a0e8b5351903ab1e39c1cac6cb7adacc2cc50519'),
   ('snapshot_v1.manifest_a14_derivation_seams()','8bc0bd742d5ac122a0f9e180aa90bec7a43b83ab69dca58e8b706ed7f204477f')
  ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
  WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) <>2 THEN RETURN false;END IF;
 -- Existing A02/A13 validators deliberately interpret NULL request as
 -- PLANNED prior to queue claim, not RUNNING. At the current post-lease
 -- seam derive the *exact* approved request from the immutable DB plan.
 -- The broker's root request is an extra equality restriction, not input
 -- authority or a replacement for the independent plan digest.
 CASE st
 WHEN 'A01' THEN
  PERFORM set_config('smarton.manifest_a01_runtime_job',j,true);PERFORM set_config('smarton.manifest_a01_runtime_plan',m.request_key,true);
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 WHEN 'A02' THEN
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 WHEN 'A13' THEN
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 WHEN 'A14' THEN
  PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',m.request_key,true);
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 END CASE;
 IF NOT FOUND OR exact_request IS NULL OR exact_request!~'^[a-f0-9]{64}$' OR (strict_stage IS NOT NULL AND strict_request IS DISTINCT FROM exact_request) THEN RETURN false;END IF;
 CASE st
 WHEN 'A01' THEN current_ok:=snapshot_v1.manifest_a01_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A02' THEN current_ok:=snapshot_v1.manifest_a02_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A13' THEN current_ok:=snapshot_v1.manifest_a13_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A14' THEN current_ok:=snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,exact_request);
 END CASE;
 RETURN current_ok IS TRUE;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 AND snapshot_v1.manifest_transport_catalog()
 AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams()
 AND snapshot_v1.manifest_a02_runtime_pins() AND snapshot_v1.manifest_a02_runtime_seams()
 AND snapshot_v1.manifest_a13_runtime_pins() AND snapshot_v1.manifest_a13_runtime_seams()
 FROM (VALUES ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a',false,'v'),
('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67',false,'v'),
('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f',false,'v'),
('snapshot_v1.manifest_transport_catalog()','c54596ed6e2c8dcb3cb659f17acb3c85895350a83bcf51523d4101cab63b1436',false,'s'),
('snapshot_v1.manifest_transport_deny()','84b42c7d3f401df31db5957f6aeb59f015673a3b4102711c63b0949d43b518b3',true,'v')) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND snapshot_v1.stage_launch_prereqs()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','6a198a6a29bda37831f9936cfcb848afaa957f413318524c3df9d30b39e6fa4c',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','ffac07f0478a0b01f6e2450fe4489132c4fbd1c656cbc26204f89e5b910f0e8a',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','5cd841c1d961fdc9b0484a070f20d7bd39c95d6cda86b5da4ccf2b8e6fbb50a6',true,'v',false),
('snapshot_v1.stage_launch_prereqs()','40f54600c8f1237123ac50a04d77b950cb9531e1e9f4d1392948d8c5c45b9aad',false,'s',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true OR snapshot_v1.manifest_a14_derivation_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a14_derivation_seams() IS DISTINCT FROM true OR snapshot_v1.manifest_a01_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a02_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'composed exact A14 route pins differ';END IF;END $post$;
COMMIT;
