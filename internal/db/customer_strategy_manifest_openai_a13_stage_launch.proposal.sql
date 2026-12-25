-- Review-only separate A13 per-job independent launch and metadata-only PRESEND.
-- Prior V5 remained HOLD, this exact new profile never authorizes provider send.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_a13_stage_launch_reviewer' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'A13 independent launch reviewer prerequisites';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_seams() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a13_attempt_fence()','37c77414b716ac971b515ff01e9599a8c78d7f6a71d9ef2b92e54d3e04a05403'),
 ('snapshot_v1.manifest_a13_runtime_pins()','0d7bcbbf546b374a41eb1c36d9d6dc4c63e512686705ab6af0e67e842fe29c1c'),
 ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f'),
 ('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','ac447c00e2ee0a8f8af8b46464d230b4350c97546c89cd272073cc12f520b8ec')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>4 THEN RAISE EXCEPTION 'A13 launch exact prior V5 held profile differs';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a13_stage_launch_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage='A13'),epoch bigint NOT NULL CHECK(epoch>0),lease_generation bigint NOT NULL CHECK(lease_generation=1),
 reviewer_login name NOT NULL CHECK(reviewer_login='customer_strategy_a13_stage_launch_reviewer'),reviewer_actor snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),CHECK(reviewer_actor<>subject));
CREATE TABLE snapshot_v1.manifest_a13_stage_launch_approval(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 request_key snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A13'),reviewer_actor snapshot_v1.label NOT NULL,
 plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),credential_ref text NOT NULL,credential_generation bigint NOT NULL CHECK(credential_generation>0),
 provider text NOT NULL CHECK(provider='openai'),model text NOT NULL CHECK(model~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model NOT LIKE 'gpt-fixture%'),
 cap_micro bigint NOT NULL CHECK(cap_micro>0),worker_actor snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL CHECK(lease_generation=1),
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),expires_at timestamptz NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_launch_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a13_stage_launch_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_launch_approval(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a13_stage_launch_observed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),request_sha text NOT NULL,payload_sha text NOT NULL,source_sha text NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_launch_approval(tenant_id,subject,job_id,epoch));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a13_stage_launch_binding','manifest_a13_stage_launch_approval','manifest_a13_stage_launch_revoked','manifest_a13_stage_launch_observed'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY a13_stage_launch_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_a13_stage_launch_reviewer'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY a13_stage_launch_binding_offline_read ON snapshot_v1.manifest_a13_stage_launch_binding FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner');
 CREATE POLICY a13_stage_launch_binding_offline_insert ON snapshot_v1.manifest_a13_stage_launch_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a13_stage_launch_job',true));
 FOREACH tab IN ARRAY ARRAY['manifest_a13_stage_launch_approval','manifest_a13_stage_launch_revoked'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_launch_review_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_a13_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_launch_job'',true) AND epoch::text=current_setting(''smarton.a13_stage_launch_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY a13_stage_launch_runtime_observe ON snapshot_v1.manifest_a13_stage_launch_observed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a13_stage_launch_job',true) AND epoch::text=current_setting('smarton.a13_stage_launch_epoch',true));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_launch_reviewer_manifest_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a13_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND request_key=current_setting(''smarton.a13_stage_launch_request'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a13_late_source','manifest_a13_late_source_revoked','customer_strategy_manifest_a13_plan'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_launch_reviewer_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a13_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY a13_stage_launch_exact_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a13_stage_launch_actor',true));
 CREATE POLICY a13_stage_launch_exact_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a13_stage_launch_actor',true)) WITH CHECK(false);
 CREATE POLICY a13_stage_launch_exact_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.a13_stage_launch_job',true));
 CREATE POLICY a13_stage_launch_exact_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.a13_stage_launch_job',true)) WITH CHECK(false);
 CREATE POLICY a13_stage_launch_exact_attempt_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a13_stage_launch_job',true));
 CREATE POLICY a13_stage_launch_exact_attempt_lock ON snapshot_v1.role_attempt FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a13_stage_launch_job',true)) WITH CHECK(false);
END $p$;
CREATE FUNCTION snapshot_v1.stage_a13_launch_plan(t text,s text,j text,ep bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a13_stage_launch_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a13_late_source%ROWTYPE;
 p snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;a snapshot_v1.role_attempt%ROWTYPE;w jsonb;v jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a13_stage_launch_reviewer','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a13_stage_launch_job',j,true);PERFORM set_config('smarton.a13_stage_launch_epoch',ep::text,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a13_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A13');
 IF NOT FOUND OR session_user='customer_strategy_a13_stage_launch_reviewer' AND b.reviewer_login<>session_user THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a13_stage_launch_request',b.request_key,true);PERFORM set_config('smarton.manifest_a13_runtime_plan',b.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,b.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(b.request_key,'A13') IS DISTINCT FROM j OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,b.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A13';IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a13_late_marker(t,s,b.request_key) OR w->>'provider' IS DISTINCT FROM 'openai' THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.late_a13_job',j,true);PERFORM set_config('smarton.manifest_a13_runtime_job',j,true);PERFORM set_config('smarton.manifest_a13_runtime_plan',b.request_key,true);
 SELECT * INTO l FROM snapshot_v1.manifest_a13_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(t,s,b.request_key,j,m.owner_actor);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,b.request_key,j)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(t,s,b.request_key,j,l.execution_plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') THEN RETURN NULL;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');v:=p.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.model,g.active,g.fixture_only,g.lease_generation) IS DISTINCT FROM (t,s,j,'A13'::text,w->>'model',true,false,b.lease_generation)
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<=0 OR g.reserved_microusd>(w->>'cap_micro')::bigint OR b.reviewer_actor IN (s,m.owner_actor,m.operator_actor,g.worker_actor)
 OR coalesce(v->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(v->>'payload_sha256','')!~'^[a-f0-9]{64}$' THEN RETURN NULL;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation,x.lease_owner)=(t,s,j,'RUNNING',g.lease_generation,g.worker_actor) FOR SHARE NOWAIT;
 IF NOT FOUND OR job.lease_until<=clock_timestamp() THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.request_sha256,x.authority_sha256)=(t,s,j,g.lease_generation,g.worker_actor,v->>'request_sha256',g.authority_sha256) AND x.state IN ('CLAIMED','PRESEND') FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('request_key',b.request_key,'plan_sha',p.execution_plan_sha,'source_sha',l.source_sha,'request_sha',v->>'request_sha256','payload_sha',v->>'payload_sha256','configuration_sha',w->>'config_sha','credential_ref',w->>'credential_ref','credential_generation',(w->>'credential_generation')::bigint,'provider',w->>'provider','model',g.model,'cap_micro',g.reserved_microusd,'worker_actor',g.worker_actor,'generation',g.lease_generation,'attempt_id',a.attempt_id,'attempt_state',a.state,'expires_at',least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM m.expires_at))::bigint),'reviewer_actor',b.reviewer_actor);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a13_launch_plan(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a13_stage_launch_reviewer_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a13_stage_launch_reviewer' AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.approve_stage_a13_launch(text,text,text,bigint,text,text,text,text,timestamptz)'),to_regprocedure('snapshot_v1.revoke_stage_a13_launch(text,text,text,bigint)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_launch_reviewer_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.approve_stage_a13_launch(t text,s text,j text,ep bigint,expected_plan text,expected_source text,expected_request text,expected_payload text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p jsonb;
BEGIN
 IF NOT snapshot_v1.a13_stage_launch_reviewer_acl() OR snapshot_v1.a13_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() OR expires IS NULL OR expires<=clock_timestamp() OR ep IS NULL OR ep<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a13_launch_plan(t,s,j,ep);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'CLAIMED' OR (expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha') OR expires>to_timestamp((p->>'expires_at')::bigint) THEN RETURN false;END IF;
 PERFORM set_config('smarton.a13_stage_launch_actor',p->>'reviewer_actor',true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,p->>'reviewer_actor','customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a13_stage_launch_approval(tenant_id,subject,job_id,epoch,request_key,stage,reviewer_actor,plan_sha,source_sha,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,provider,model,cap_micro,worker_actor,lease_generation,attempt_id,expires_at)
 VALUES(t,s,j,ep,p->>'request_key','A13',p->>'reviewer_actor',expected_plan,expected_source,expected_request,expected_payload,p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id',expires) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_stage_a13_launch(text,text,text,bigint,text,text,text,text,timestamptz) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a13_stage_launch_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_stage_a13_launch(text,text,text,bigint,text,text,text,text,timestamptz) TO customer_strategy_a13_stage_launch_reviewer;
CREATE FUNCTION snapshot_v1.revoke_stage_a13_launch(t text,s text,j text,ep bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a13_stage_launch_binding%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.a13_stage_launch_reviewer_acl() OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a13_stage_launch_job',j,true);PERFORM set_config('smarton.a13_stage_launch_epoch',ep::text,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a13_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_login)=(t,s,j,ep,session_user);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_a13_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_actor)=(t,s,j,ep,b.reviewer_actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a13_stage_launch_revoked(tenant_id,subject,job_id,epoch) VALUES(t,s,j,ep) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_stage_a13_launch(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_stage_a13_launch(text,text,text,bigint) TO customer_strategy_a13_stage_launch_reviewer;
CREATE FUNCTION snapshot_v1.observe_stage_a13_launch(t text,s text,j text,w text,g bigint,request text,attempt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a13_stage_launch_binding%ROWTYPE;a snapshot_v1.manifest_a13_stage_launch_approval%ROWTYPE;p jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR snapshot_v1.a13_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a13_stage_launch_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_a13_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.stage,x.lease_generation)=(t,s,j,'A13',g);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.a13_stage_launch_epoch',b.epoch::text,true);
 SELECT * INTO a FROM snapshot_v1.manifest_a13_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_actor)=(t,s,j,b.epoch,b.reviewer_actor);
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,b.epoch)) THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a13_launch_plan(t,s,j,b.epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'CLAIMED' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR (a.worker_actor,a.lease_generation,a.request_sha,a.attempt_id) IS DISTINCT FROM (w,g,request,attempt) THEN RETURN false;END IF;
 PERFORM set_config('smarton.a13_stage_launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 IF snapshot_v1.manifest_a13_runtime_current(t,s,j,w,g,request) IS DISTINCT FROM true THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a13_stage_launch_observed(tenant_id,subject,job_id,epoch,attempt_id,request_sha,payload_sha,source_sha)
 VALUES(t,s,j,b.epoch,attempt,a.request_sha,a.payload_sha,a.source_sha) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.observe_stage_a13_launch(text,text,text,text,bigint,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a13_stage_launch_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_a13_stage_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a13_launch_plan(text,text,text,bigint)','d53e625910278840cee2c2a23fe0a54288d1e9f8867445b83f1aedf7c3621779',false,'v',false),
 ('snapshot_v1.a13_stage_launch_reviewer_acl()','1959dadb51c98bf09ef399c8a1935e59d16a00ea205a680e179a4184a245d959',false,'s',false),
 ('snapshot_v1.approve_stage_a13_launch(text,text,text,bigint,text,text,text,text,timestamptz)','a3111f3b6a8ab176476056485b6f2b167a46e3d683ffe2d59dd0725bda00020d',true,'v',true),
 ('snapshot_v1.revoke_stage_a13_launch(text,text,text,bigint)','e3c7ba5fdfb1128bf769cf8def3b496ad673ca2faf9d1faa509e49ecfe2d4df8',true,'v',true),
 ('snapshot_v1.observe_stage_a13_launch(text,text,text,text,bigint,text,text)','a1f6ff978f9f58c187396e7aecf4004981e54d5961c00d649f4a72f2de1438cf',false,'v',false)
 ) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=9 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd IN ('r','a'))
 AND (SELECT count(*)=4 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND (SELECT count(*)=3 FROM pg_constraint x WHERE x.contype='u' AND x.conrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='UNIQUE (tenant_id, subject, job_id)');
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_launch_prereqs() FROM PUBLIC;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE base text;k text;old_role text;old_job text;
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a13_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A13 current attempt authority changed' USING ERRCODE='42501';END IF;
 IF session_user='role_attempt_runtime' AND NEW.state='PRESEND' THEN
 SELECT m.envelope->'A13'->>'source_version_sha',m.request_key INTO base,k FROM snapshot_v1.customer_strategy_manifest_a13_plan p JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE (p.tenant_id,p.subject,p.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN
  old_role:=current_setting('smarton.managed_rpc_role',true);old_job:=current_setting('smarton.managed_rpc_job',true);
  PERFORM set_config('smarton.managed_rpc_role','A13',true);PERFORM set_config('smarton.managed_rpc_job',NEW.job_id,true);
  SELECT m.envelope->'A13'->>'source_version_sha',m.request_key INTO base,k FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(m.request_key,'A13')=NEW.job_id;
  PERFORM set_config('smarton.managed_rpc_role',coalesce(old_role,''),true);PERFORM set_config('smarton.managed_rpc_job',coalesce(old_job,''),true);
 END IF;
 IF k IS NOT NULL AND base IS NOT DISTINCT FROM snapshot_v1.manifest_a13_late_marker(NEW.tenant_id,NEW.subject,k) THEN
  IF snapshot_v1.a13_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.observe_stage_a13_launch(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256,NEW.attempt_id) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed late A13 independent launch remains held' USING ERRCODE='42501';END IF;
 END IF;
 END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.a13_stage_launch_prereqs()') AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='c6acb668b53918ecdb0378f0893aa2bb7f4b21f9f8a532b70d3e0e081d3afdb6' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND (SELECT count(*) FROM pg_policy x WHERE x.polrelid IN ('snapshot_v1.manifest_a13_late_source'::regclass,'snapshot_v1.manifest_a13_late_source_revoked'::regclass) AND x.polname='late_a13_runtime_read' AND x.polcmd='r' AND x.polpermissive AND x.polroles=ARRAY[to_regrole('snapshot_owner')::oid] AND x.polwithcheck IS NULL)=2 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a13_late_marker(text,text,text)') AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5dbd7bfd3e78051c9d30ab1399b6adb35c477c7060a9fe6373c17c64b7709c22' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND count(*)=17 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a13_%' AND a.grantee<>x.proowner) OR (v.sig='snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_manifest_a13_owner')::oid)) OR (v.sig='snapshot_v1.revoke_manifest_a13_late_source(text,text,text)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid))))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a13_source_proof(text,text,text,snapshot_v1.role_attempt_grant)','a9a7391114456fed3c87e237a1ddb24ac0a745956558a796e9c95e9f4260eb87',false),
 ('snapshot_v1.manifest_a13_plan_current(text,text,text,text,jsonb,jsonb)','7363cbb3e52cd9f3ae4a8aac9df97f73c10a05fc69cbd50c342e170c69b7c9a1',false),
 ('snapshot_v1.manifest_a13_hold_binding_fence()','cd3a6c3dd7a20decefa98ba3e174727e3bdfe69a8bcc3171123e5727b4ab3b64',true),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',true),
 ('snapshot_v1.manifest_a13_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','afc385c832c58036c469c90c0b56b4fc5494deae55567088328cfef2ddff848d',false),
 ('snapshot_v1.manifest_a13_openai_config_revocation_lock()','eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1',true),
 ('snapshot_v1.a13_sources_current(text,text,text,text,bigint,text,bigint,text)','4ea1ceb1a94ff171d8ee06941d68271fbd11b16a3fb0960bdfde096e0ee58a96',false),
 ('snapshot_v1.a13_grant_covered(text,text,text,text,bigint)','d7bd9eee9764d775d5d8e0b789f456d2553952367f087c99fed3fb0279220dc7',false),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false),
 ('snapshot_v1.claim_preapproved_a13(text,text,text,text,text,text,text)','fc0d9ff90b6416532c5d82861b880cd652c435ef99fafafbf664e7dfe4f78287',true),
 ('snapshot_v1.customer_strategy_manifest_map_exact(text,text,text)','f1624dd10d35027a4005dec9b8011142d88469e1c8d625c47a851ed6ea1c60e2',false),
 ('snapshot_v1.customer_vault_worker_ready(text,text,text,text,text,text)','4b53faf9f24490300baa55df91640017822e40bd5e17375efb0f9f21b127a617',true)
,
 ('snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','e855340cc7303f293fc636bce2051e964a816bbfd0ce2f5313c9abc35e62ae77',false),
 ('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)','282e3aa9bc809b8e65f90eb364a434821c1dbf46ed3737b20ab76b27226111d6',true),
 ('snapshot_v1.revoke_manifest_a13_late_source(text,text,text)','f3412fe8013f95e281bdaa3f0b18cea590f1f1a891e23c12196a891e721434ca',true)
,
 ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f',false),
 ('snapshot_v1.manifest_a13_attempt_fence()','94548c110012ee97d92d3eff00b969876b64245c62f11ea06efa320aac7283a2',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.a13_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_seams() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A13 launch exact coordinated pins differ';END IF;END $post$;
COMMIT;
