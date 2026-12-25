-- Candidate default-OFF A01 canonical dispatch boundary. No activation, no grants, no provider bytes.
-- Install only on exact alternate metadata profile reviewed separately. A separate
-- explicit operator-only row and private broker-owned transaction are both required.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a01_dispatch_stopped()','6149ba212be17ced4df48882a94d288374bac291507f59654a35276c05c13676'),
 ('snapshot_v1.manifest_a01_runtime_pins()','be0ebf2f6a2f8cc9a7dce95a76619add7f8e519f5a63229e547550e542ba1917'),
 ('snapshot_v1.manifest_transport_catalog()','43bcae258311df2b953be0d2a6ba44bbfd7107641bca1d0e55a207f10e5f697a'),
 ('snapshot_v1.manifest_transport_deny()','80ce149d30950931f4353fcee04f1aa0c49def5e7448abcb7d56fd0b43623e3d'),
 ('snapshot_v1.manifest_launch_prerequisites()','b4a973aea89148a4ad69c75604b493d4d6e5f8ac6ba66d38806d3649a32a921f'),
 ('snapshot_v1.broker_metadata_prerequisites()','89734aaed9f7ab8fb219c3a6005702f0b467ddc9a5d89f9336ab94723cf46ff0'),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','498632b098a55616d69beef7441ecd75dda1d2b5567c5fc184d3289816c85211'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','a56f60b25f370be989ca5903e2e980b787beddae776c0d287cb16adfe78a8312'),
 ('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','03c33378cdbff582120bbed933d4bf1355124501abf95731def7c4d1d091a571'),
 ('snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>10
 THEN RAISE EXCEPTION 'exact broker dispatch prerequisites differ';END IF;END $p$;
CREATE TABLE snapshot_v1.manifest_broker_send_enable (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage='A01'),epoch bigint NOT NULL CHECK(epoch>0),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL,PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_broker_binding(tenant_id,subject,job_id,epoch)
);
CREATE TABLE snapshot_v1.manifest_broker_dispatch_scope (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 epoch bigint NOT NULL,worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),model text NOT NULL,
 transaction_id xid8 NOT NULL,armed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_broker_consumed(tenant_id,subject,job_id)
);
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_broker_send_enable','manifest_broker_dispatch_scope'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY broker_send_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.broker_job'',true))',tab);
 END LOOP;
 CREATE POLICY broker_send_enable_insert ON snapshot_v1.manifest_broker_send_enable FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
 CREATE POLICY broker_send_enable_lock ON snapshot_v1.manifest_broker_send_enable FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true)) WITH CHECK(false);
 CREATE POLICY broker_send_enable_delete ON snapshot_v1.manifest_broker_send_enable FOR DELETE TO snapshot_owner USING(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
 CREATE POLICY broker_dispatch_scope_insert ON snapshot_v1.manifest_broker_dispatch_scope FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
END $p$;
CREATE FUNCTION snapshot_v1.broker_dispatch_scope_current(t text,s text,j text,w text,g bigint,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true OR pg_current_xact_id_if_assigned() IS NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.broker_job',j,true);PERFORM set_config('smarton.launch_job',j,true);
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_dispatch_scope x JOIN snapshot_v1.manifest_broker_send_enable e USING(tenant_id,subject,job_id,epoch)
 JOIN snapshot_v1.manifest_broker_request q USING(tenant_id,subject,job_id,epoch)
 JOIN snapshot_v1.manifest_broker_consumed c USING(tenant_id,subject,job_id,epoch)
 JOIN snapshot_v1.manifest_launch_approval a USING(tenant_id,subject,job_id)
 WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j) AND e.stage='A01' AND x.transaction_id=pg_current_xact_id_if_assigned()
 AND e.expires_at>clock_timestamp() AND e.expires_at<=q.expires_at AND q.expires_at<=a.expires_at AND a.expires_at>clock_timestamp()
 AND q.stage='A01' AND a.stage='A01' AND a.provider='openai' AND a.model=x.model AND q.launch_sha=e.launch_sha AND q.launch_sha=encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') AND q.challenge_sha=c.challenge_sha AND q.attempt_id=c.attempt_id
 AND (q.request_sha,q.payload_sha,a.request_sha,a.payload_sha)=(x.request_sha,x.payload_sha,x.request_sha,x.payload_sha)
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_disabled d WHERE (d.tenant_id,d.subject,d.job_id,d.epoch)=(t,s,j,x.epoch))
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown d WHERE (d.tenant_id,d.subject,d.job_id)=(t,s,j))
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked d WHERE (d.tenant_id,d.subject,d.job_id)=(t,s,j))
 AND x.worker_actor=current_setting('smarton.attempt_worker',true)
 AND (w IS NULL OR x.worker_actor=w) AND (g IS NULL OR x.generation=g)
 AND (r IS NULL OR x.request_sha=r) AND (p IS NULL OR x.payload_sha=p) AND (m IS NULL OR x.model=m));
END;$f$;
CREATE FUNCTION snapshot_v1.broker_arm_dispatch(t text,s text,j text,w text,g bigint,expected_epoch bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE e snapshot_v1.manifest_broker_send_enable%ROWTYPE;b snapshot_v1.manifest_broker_request%ROWTYPE;
BEGIN
 IF snapshot_v1.broker_consumed_current(t,s,j,w,g,expected_epoch,challenge,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO e FROM snapshot_v1.manifest_broker_send_enable x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch) FOR SHARE NOWAIT;
 IF NOT FOUND OR e.stage IS DISTINCT FROM 'A01' OR e.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);
 IF NOT FOUND OR e.launch_sha IS DISTINCT FROM b.launch_sha OR e.expires_at>b.expires_at THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_broker_dispatch_scope(tenant_id,subject,job_id,epoch,worker_actor,generation,request_sha,payload_sha,model,transaction_id)
 VALUES(t,s,j,expected_epoch,w,g,r,p,m,pg_current_xact_id()) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_dispatch_scope_current(text,text,text,text,bigint,text,text,text),snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a01_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A01') AND m.envelope->'A01'?'execution_plan_sha') AND snapshot_v1.broker_dispatch_scope_current(NEW.tenant_id,NEW.subject,NEW.job_id,NULL,NULL,NEW.request_sha256,NEW.payload_sha256,NULL) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'manifest A01 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a01_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=13 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a01_%' AND a.grantee<>x.proowner) OR (v.stage_gate AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_manifest_gate')::oid)))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a01_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','67659bf70b56e972764dac94a638f0d0bafad814dcf7d06ec2648c43fc201437',false,false),
 ('snapshot_v1.a01_sources_current(text,text,text,text,bigint,text,bigint,text)','62c2d3931f2a971bc0c9d0e932a78d0a6035dc70c990cba817172dc2a56169ee',false,false),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false,false),
 ('snapshot_v1.claim_preapproved_a01(text,text,text,text,text,text,text)','36e0e38f85a0ba27aaca101ccfc6cac9ca69b4f92da13f887efd0cad05e55799',true,false),
 ('snapshot_v1.customer_vault_a01_ready(text,text,text,text,text,text)','d0bc10c110085a61bcb59eb3b23c22afbe1065db02164765e1631dab1cecfdb6',true,false),
 ('snapshot_v1.a01_require_bound_hold()','19500494dd7eb7193e360e7783e7e1256b52e852d6b67aacfdfe194af2c23b84',true,false),
 ('snapshot_v1.a01_require_bound_provider()','18c029d2560e0ed411310fa89d4d0bda20ba96d87acda05553ea23c6bc28d524',true,false),
 ('snapshot_v1.manifest_a01_hold_binding_fence()','685baacc098517eb468842e0ea3c58c342b4f52c609f6fe334285ee500590ce7',true,false),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','ed6377c0ba3c60575c36648f7ee14f865cc6044b88d72be561108f2e49130889',true,false),
 ('snapshot_v1.manifest_a01_source_proof(text,text,text,snapshot_v1.role_attempt_grant)','3917aa04136c459beb1556af78f2e53ef0ac7d54c14f1c4246892c6ad81dc1b9',false,false),
 ('snapshot_v1.manifest_a01_plan_current(text,text,text,text,jsonb,jsonb)','cf911ddc69b4cd70564dcfcaec8bc30b32febe2661b8651bdf8f8c303c0d2869',false,false),
 ('snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb)','ddc71119987a918e5951f0e2cd6fdb07ec89128a06800d3c6d6ba5062e3213dd',true,true),
 ('snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb)','85a274fa422d60cc3d4df967e66f8e3001c4a911251c54e30c3f2ee627a02b5b',true,true)
 ) v(sig,digest,definer,stage_gate) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_transport_deny() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'role_attempt_runtime' OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true THEN RAISE EXCEPTION 'manifest transport catalog or caller invalid' USING ERRCODE='42501';END IF;
 IF snapshot_v1.manifest_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id) IS NOT NULL THEN
  IF TG_RELID='snapshot_v1.production_dispatch'::regclass AND snapshot_v1.manifest_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id)='A01_PREPARED' AND snapshot_v1.broker_dispatch_scope_current(NEW.tenant_id,NEW.subject,NEW.job_id,NULL,NULL,NEW.request_sha256,NEW.payload_sha256,NULL) IS TRUE THEN RETURN NEW;END IF; RAISE EXCEPTION 'manifest transport send remains disabled' USING ERRCODE='42501';END IF;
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
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_transport_identity(t,sub,jk) IS DISTINCT FROM 'A01_PREPARED' OR snapshot_v1.broker_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true) THEN RETURN;END IF;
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
   IF snapshot_v1.broker_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true THEN RETURN;END IF;
   SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_broker_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk);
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
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_transport_identity(t,sub,jk) IS DISTINCT FROM 'A01_PREPARED' OR snapshot_v1.broker_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true) THEN RETURN;END IF;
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
   IF snapshot_v1.broker_dispatch_scope_current(t,sub,jk,worker,gen,request_hash,payload_hash,model_value) IS DISTINCT FROM true THEN RETURN;END IF;
   SELECT least(source_deadline,floor(extract(epoch FROM e.expires_at))::bigint) INTO source_deadline FROM snapshot_v1.manifest_broker_send_enable e WHERE (e.tenant_id,e.subject,e.job_id)=(t,sub,jk);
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
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND (snapshot_v1.manifest_transport_identity(t,sub,jk) IS DISTINCT FROM 'A01_PREPARED' OR snapshot_v1.broker_dispatch_scope_current(t,sub,jk,worker,gen,p.request_sha256,p.payload_sha256,g.model) IS DISTINCT FROM true) THEN RETURN;END IF;
 IF p.credential_ref IS DISTINCT FROM ref_value OR p.configuration_sha256 IS DISTINCT FROM config_hash
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.role_attempt a
   USING(tenant_id,subject,job_id,request_sha256)
   WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk AND a.state='PRESEND' AND d.configuration_sha256=config_hash
    AND a.lease_generation=gen AND a.worker_actor=worker AND a.authority_sha256=g.authority_sha256
    AND a.reservation_id=g.reservation_id AND a.idempotency_key=g.idempotency_key
    AND d.request_sha256=p.request_sha256 AND d.payload_sha256=p.payload_sha256
    AND p.authority_sha256=g.authority_sha256 AND p.credential_ref=ref_value) THEN RETURN; END IF;
 IF snapshot_v1.manifest_transport_identity(t,sub,jk) IS NOT NULL AND snapshot_v1.broker_dispatch_scope_current(t,sub,jk,worker,gen,p.request_sha256,p.payload_sha256,g.model) IS DISTINCT FROM true THEN RETURN;END IF;
 RETURN QUERY SELECT v.key_ref,v.generation,v.encryption_key_version,v.nonce,v.ciphertext
  FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t AND v.active AND v.key_ref=ref_value;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_transport_catalog() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=13 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner AND NOT(v.sig IN ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)') AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.customer_strategy_stage_key(text,text)','00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869',false,'i'),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','ed6377c0ba3c60575c36648f7ee14f865cc6044b88d72be561108f2e49130889',true,'v'),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad',true,'v'),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',true,'v'),
 ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','3d3f98cbe2f7f010e11eb8cb282c4068c41487cac6436d2ae11d00eb621444ee',true,'v'),
 ('snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','7ff97f3b3312a7543c7c2efe2e38f0ca8e99aa013f4dd689bd353581602a3c22',true,'v'),
 ('snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','76a8ff2c17a6929cced9a5a01a9997f4e0df4cbfaa94579c4dd799c8b45e509d',true,'v')
,
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','28f257d8f59a8b101e0d98635885c55ed2fd26543edf87da5f7e1964d5ecc66d',true,'v'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','3ee3713fe6e1f36ef7f4f18b1e7fec0ff74db92af854cd5eeba8e74367bd8260',true,'v'),
 ('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','2f0321eca219cf8ac9dfd7e32d93cbd0e36ab3b5c9ba1986f0936df206c37ec2',true,'v'),
 ('snapshot_v1.broker_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','ebec18ee6096b8eda7278782f9bf15165856e91eb8b1eae2794a182a95cb732a',false,'v'),
 ('snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','8b699006fe2ed743a3bec91af4aec570a334b00bff9587b956dae349d2935a8d',true,'v'),
 ('snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb',true,'v')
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
 SELECT count(*)=3 AND coalesce(bool_and((v.sig='snapshot_v1.manifest_transport_catalog()' OR encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=CASE v.sig WHEN 'snapshot_v1.manifest_transport_identity(text,text,text)' THEN '9e833b33bdd4aeceb33bf9e5a2db010ecf3a7eca7ba45c4962bd7bc6368d4258' WHEN 'snapshot_v1.manifest_transport_deny()' THEN '5838d8b0481ce5d23bf5a25ffe1356cb602b3db140aca535bc5bdc8bb521e40f' END) AND r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_transport_identity(text,text,text)',false,'v'),
 ('snapshot_v1.manifest_transport_catalog()',false,'s'),
 ('snapshot_v1.manifest_transport_deny()',true,'v')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 ) AND (SELECT count(*)=2 FROM pg_class x WHERE x.oid IN ('snapshot_v1.manifest_broker_send_enable'::regclass,'snapshot_v1.manifest_broker_dispatch_scope'::regclass) AND x.relrowsecurity AND x.relforcerowsecurity AND pg_get_userbyid(x.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.relacl,acldefault('r',x.relowner))) a WHERE a.grantee<>x.relowner)) AND (SELECT count(*)=2 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass)
 AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id)');
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 AND snapshot_v1.manifest_transport_catalog()
 AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams()
 AND snapshot_v1.manifest_a02_runtime_pins() AND snapshot_v1.manifest_a02_runtime_seams()
 AND snapshot_v1.manifest_a13_runtime_pins() AND snapshot_v1.manifest_a13_runtime_seams()
 FROM (VALUES ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a',false,'v'),
('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','c6ba7579fd3c799d1841e267a583621969720fd53372856fee17825a17f4a78d',false,'v'),
('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','03da709d3d1d4bc848da0668cbf9f7727f6d8510acb0d3acf97116b7f9c51bb9',false,'v'),
('snapshot_v1.manifest_transport_catalog()','bd04765deef4c9b59c8a1f8c514917a23ee753104d645a4b360ea74a72668daf',false,'s'),
('snapshot_v1.manifest_transport_deny()','5838d8b0481ce5d23bf5a25ffe1356cb602b3db140aca535bc5bdc8bb521e40f',true,'v')) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','c069caa88370ef868d3dad10aff02b87c3d37286cba4e8fca5eca9bcd7e0fcf8',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','ec6cab6857409db7e55509fc28d2d9c09334ee52b5de4adf0c855405b45e68be',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','db50e4dd760d822bb75d87a8d0a04564a58062aa170145503a9021e8491fed25',true,'v',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
DO $p$ BEGIN IF snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true THEN RAISE EXCEPTION 'broker dispatch review pins differ';END IF;END $p$;
COMMIT;
