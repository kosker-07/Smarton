-- Review-only exact per-job A02 stage launch metadata, distinct from A01 singleton.
-- No key/provider/dispatch grant. Old A01 binding/approval/observation untouched.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_stage_launch_reviewer' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'stage launch reviewer prerequisites';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_launch_observe_presend()','dfafb93ab1057fee45a761baf70bbe0b0e4c90e6d803031654043b0075a58feb'),
 ('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67'),
 ('snapshot_v1.broker_metadata_prerequisites()','9ae72e01395e8dd657a24a4c434cb77e4929730d9893bd74e8aa24c37894f4a5')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>3
 THEN RAISE EXCEPTION 'stage launch exact prior late-current profile differs';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_stage_launch_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage='A02'),epoch bigint NOT NULL CHECK(epoch>0),lease_generation bigint NOT NULL CHECK(lease_generation=1),
 reviewer_login name NOT NULL CHECK(reviewer_login='customer_strategy_stage_launch_reviewer'),reviewer_actor snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),CHECK(reviewer_actor<>subject));
CREATE TABLE snapshot_v1.manifest_stage_launch_approval(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 request_key snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A02'),reviewer_actor snapshot_v1.label NOT NULL,
 plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),credential_ref text NOT NULL,credential_generation bigint NOT NULL CHECK(credential_generation>0),
 provider text NOT NULL CHECK(provider='openai'),model text NOT NULL CHECK(model~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model NOT LIKE 'gpt-fixture%'),
 cap_micro bigint NOT NULL CHECK(cap_micro>0),worker_actor snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL CHECK(lease_generation=1),
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),expires_at timestamptz NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_stage_launch_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_stage_launch_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_stage_launch_approval(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_stage_launch_observed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),request_sha text NOT NULL,payload_sha text NOT NULL,source_sha text NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_stage_launch_approval(tenant_id,subject,job_id,epoch));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_stage_launch_binding','manifest_stage_launch_approval','manifest_stage_launch_revoked','manifest_stage_launch_observed'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY stage_launch_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_stage_launch_reviewer'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.stage_launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY stage_launch_binding_offline_read ON snapshot_v1.manifest_stage_launch_binding FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner');
 CREATE POLICY stage_launch_binding_offline_insert ON snapshot_v1.manifest_stage_launch_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_launch_job',true));
 FOREACH tab IN ARRAY ARRAY['manifest_stage_launch_approval','manifest_stage_launch_revoked'] LOOP
 EXECUTE format('CREATE POLICY stage_launch_review_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.stage_launch_job'',true) AND epoch::text=current_setting(''smarton.stage_launch_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY stage_launch_runtime_observe ON snapshot_v1.manifest_stage_launch_observed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_launch_job',true) AND epoch::text=current_setting('smarton.stage_launch_epoch',true));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY stage_launch_reviewer_manifest_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND request_key=current_setting(''smarton.stage_launch_request'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a02_late_source','manifest_a02_late_source_revoked','customer_strategy_manifest_a02_plan'] LOOP
 EXECUTE format('CREATE POLICY stage_launch_reviewer_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.stage_launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY stage_launch_exact_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.stage_launch_actor',true));
 CREATE POLICY stage_launch_exact_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.stage_launch_actor',true)) WITH CHECK(false);
 CREATE POLICY stage_launch_exact_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.stage_launch_job',true));
 CREATE POLICY stage_launch_exact_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.stage_launch_job',true)) WITH CHECK(false);
 CREATE POLICY stage_launch_exact_attempt_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_launch_job',true));
 CREATE POLICY stage_launch_exact_attempt_lock ON snapshot_v1.role_attempt FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_launch_job',true)) WITH CHECK(false);
END $p$;
CREATE FUNCTION snapshot_v1.stage_a02_launch_plan(t text,s text,j text,ep bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_stage_launch_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a02_late_source%ROWTYPE;
 p snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;a snapshot_v1.role_attempt%ROWTYPE;w jsonb;v jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_stage_launch_reviewer','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.stage_launch_job',j,true);PERFORM set_config('smarton.stage_launch_epoch',ep::text,true);
 SELECT * INTO b FROM snapshot_v1.manifest_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A02');
 IF NOT FOUND OR session_user='customer_strategy_stage_launch_reviewer' AND b.reviewer_login<>session_user THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.stage_launch_request',b.request_key,true);PERFORM set_config('smarton.manifest_a02_runtime_plan',b.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,b.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(b.request_key,'A02') IS DISTINCT FROM j OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,b.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A02';IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a02_late_marker(t,s,b.request_key) OR w->>'provider' IS DISTINCT FROM 'openai' THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.late_a02_job',j,true);PERFORM set_config('smarton.manifest_a02_runtime_job',j,true);PERFORM set_config('smarton.manifest_a02_runtime_plan',b.request_key,true);
 SELECT * INTO l FROM snapshot_v1.manifest_a02_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(t,s,b.request_key,j,m.owner_actor);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a02_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,b.request_key,j)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor,x.execution_plan_sha)=(t,s,b.request_key,j,m.owner_actor,l.execution_plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') THEN RETURN NULL;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');v:=p.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.model,g.active,g.fixture_only,g.lease_generation) IS DISTINCT FROM (t,s,j,'A02'::text,w->>'model',true,false,b.lease_generation)
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<=0 OR g.reserved_microusd>(w->>'cap_micro')::bigint OR b.reviewer_actor IN (s,m.owner_actor,m.operator_actor,g.worker_actor)
 OR coalesce(v->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(v->>'payload_sha256','')!~'^[a-f0-9]{64}$' THEN RETURN NULL;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation,x.lease_owner)=(t,s,j,'RUNNING',g.lease_generation,g.worker_actor) FOR SHARE NOWAIT;
 IF NOT FOUND OR job.lease_until<=clock_timestamp() THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.request_sha256,x.authority_sha256)=(t,s,j,g.lease_generation,g.worker_actor,v->>'request_sha256',g.authority_sha256) AND x.state IN ('CLAIMED','PRESEND') FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('request_key',b.request_key,'plan_sha',p.execution_plan_sha,'source_sha',l.source_sha,'request_sha',v->>'request_sha256','payload_sha',v->>'payload_sha256','configuration_sha',w->>'config_sha','credential_ref',w->>'credential_ref','credential_generation',(w->>'credential_generation')::bigint,'provider',w->>'provider','model',g.model,'cap_micro',g.reserved_microusd,'worker_actor',g.worker_actor,'generation',g.lease_generation,'attempt_id',a.attempt_id,'attempt_state',a.state,'expires_at',least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM m.expires_at))::bigint),'reviewer_actor',b.reviewer_actor);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_launch_plan(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.stage_launch_reviewer_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_stage_launch_reviewer' AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.approve_stage_a02_launch(text,text,text,bigint,text,text,text,text,timestamptz)'),to_regprocedure('snapshot_v1.revoke_stage_a02_launch(text,text,text,bigint)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_launch_reviewer_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.approve_stage_a02_launch(t text,s text,j text,ep bigint,expected_plan text,expected_source text,expected_request text,expected_payload text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p jsonb;
BEGIN
 IF NOT snapshot_v1.stage_launch_reviewer_acl() OR snapshot_v1.stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() OR expires IS NULL OR expires<=clock_timestamp() OR ep IS NULL OR ep<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a02_launch_plan(t,s,j,ep);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'CLAIMED' OR (expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha') OR expires>to_timestamp((p->>'expires_at')::bigint) THEN RETURN false;END IF;
 PERFORM set_config('smarton.stage_launch_actor',p->>'reviewer_actor',true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,p->>'reviewer_actor','customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_launch_approval(tenant_id,subject,job_id,epoch,request_key,stage,reviewer_actor,plan_sha,source_sha,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,provider,model,cap_micro,worker_actor,lease_generation,attempt_id,expires_at)
 VALUES(t,s,j,ep,p->>'request_key','A02',p->>'reviewer_actor',expected_plan,expected_source,expected_request,expected_payload,p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id',expires) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_stage_a02_launch(text,text,text,bigint,text,text,text,text,timestamptz) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_stage_launch_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_stage_a02_launch(text,text,text,bigint,text,text,text,text,timestamptz) TO customer_strategy_stage_launch_reviewer;
CREATE FUNCTION snapshot_v1.revoke_stage_a02_launch(t text,s text,j text,ep bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_stage_launch_binding%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.stage_launch_reviewer_acl() OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.stage_launch_job',j,true);PERFORM set_config('smarton.stage_launch_epoch',ep::text,true);
 SELECT * INTO b FROM snapshot_v1.manifest_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_login)=(t,s,j,ep,session_user);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_actor)=(t,s,j,ep,b.reviewer_actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_launch_revoked(tenant_id,subject,job_id,epoch) VALUES(t,s,j,ep) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_stage_a02_launch(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_stage_a02_launch(text,text,text,bigint) TO customer_strategy_stage_launch_reviewer;
CREATE FUNCTION snapshot_v1.observe_stage_a02_launch(t text,s text,j text,w text,g bigint,request text,attempt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_stage_launch_binding%ROWTYPE;a snapshot_v1.manifest_stage_launch_approval%ROWTYPE;p jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR snapshot_v1.stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.stage_launch_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.stage,x.lease_generation)=(t,s,j,'A02',g);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.stage_launch_epoch',b.epoch::text,true);
 SELECT * INTO a FROM snapshot_v1.manifest_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_actor)=(t,s,j,b.epoch,b.reviewer_actor);
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,b.epoch)) THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a02_launch_plan(t,s,j,b.epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR (a.worker_actor,a.lease_generation,a.request_sha,a.attempt_id) IS DISTINCT FROM (w,g,request,attempt) THEN RETURN false;END IF;
 PERFORM set_config('smarton.stage_launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 IF snapshot_v1.manifest_a02_runtime_current(t,s,j,w,g,request) IS DISTINCT FROM true THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_launch_observed(tenant_id,subject,job_id,epoch,attempt_id,request_sha,payload_sha,source_sha)
 VALUES(t,s,j,b.epoch,attempt,a.request_sha,a.payload_sha,a.source_sha) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.observe_stage_a02_launch(text,text,text,text,bigint,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.stage_launch_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_stage_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a02_launch_plan(text,text,text,bigint)','962446cf44819ded4324bd97a91565a7e278d338c6bb3ebbf945e1df56820e31',false,'v',false),
 ('snapshot_v1.stage_launch_reviewer_acl()','a1c0d0d541f63dfd6827ab343c63edd3229e65ac3850fabd5f7dc331afd75506',false,'s',false),
 ('snapshot_v1.approve_stage_a02_launch(text,text,text,bigint,text,text,text,text,timestamptz)','848d6ec5edf54e74d33673b29651a0aa786aa2b38cbc8831fddd65babfbb4e26',true,'v',true),
 ('snapshot_v1.revoke_stage_a02_launch(text,text,text,bigint)','4bebc094e1b1a4a3aa1fc57a980b2b2e4502e39941b14bc725c7e10ef85cc8b9',true,'v',true),
 ('snapshot_v1.observe_stage_a02_launch(text,text,text,text,bigint,text,text)','90596a1ccaf49f83b068a52351976ed65738fb6fc6874625f920582a66859656',false,'v',false)
 ) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_launch_binding'::regclass,'snapshot_v1.manifest_stage_launch_approval'::regclass,'snapshot_v1.manifest_stage_launch_revoked'::regclass,'snapshot_v1.manifest_stage_launch_observed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=9 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_stage_launch_binding'::regclass,'snapshot_v1.manifest_stage_launch_approval'::regclass,'snapshot_v1.manifest_stage_launch_revoked'::regclass,'snapshot_v1.manifest_stage_launch_observed'::regclass) AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd IN ('r','a'))
 AND (SELECT count(*)=4 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.manifest_stage_launch_binding'::regclass,'snapshot_v1.manifest_stage_launch_approval'::regclass,'snapshot_v1.manifest_stage_launch_revoked'::regclass,'snapshot_v1.manifest_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND (SELECT count(*)=3 FROM pg_constraint x WHERE x.contype='u' AND x.conrelid IN ('snapshot_v1.manifest_stage_launch_binding'::regclass,'snapshot_v1.manifest_stage_launch_approval'::regclass,'snapshot_v1.manifest_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='UNIQUE (tenant_id, subject, job_id)');
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_launch_prereqs() FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_observe_presend() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.manifest_launch_approval%ROWTYPE;p jsonb;ok boolean;
BEGIN
 IF session_user<>'role_attempt_runtime' OR NEW.state<>'PRESEND' OR OLD.state='PRESEND' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);PERFORM set_config('smarton.launch_job',NEW.job_id,true);
 -- An immutable deferred A02 stage has no eligible old singleton launch.
 -- Even a missing plan/map cannot turn that job into a legacy PRESEND path.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest mm WHERE (mm.tenant_id,mm.subject)=(NEW.tenant_id,NEW.subject)
  AND snapshot_v1.customer_strategy_stage_key(mm.request_key,'A02')=NEW.job_id
  AND mm.envelope->'A02'->>'source_version_sha' IS NOT DISTINCT FROM snapshot_v1.manifest_a02_late_marker(NEW.tenant_id,NEW.subject,mm.request_key))
 THEN
  IF snapshot_v1.observe_stage_a02_launch(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256,NEW.attempt_id) IS DISTINCT FROM true THEN RAISE EXCEPTION 'late A02 stage-specific launch not current' USING ERRCODE='42501';END IF;
  RETURN NEW;
 END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN RETURN NEW;END IF;
 IF NOT snapshot_v1.manifest_launch_prerequisites() THEN RAISE EXCEPTION 'launch existing runtime/deny prerequisites changed' USING ERRCODE='42501';END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||NEW.tenant_id||':'||NEW.job_id,0)) THEN RAISE EXCEPTION 'launch observation busy' USING ERRCODE='42501';END IF;
 IF a.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN RAISE EXCEPTION 'independent launch metadata revoked or expired' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(NEW.tenant_id,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RAISE EXCEPTION 'launch reviewer inactive' USING ERRCODE='42501';END IF;
 p:=snapshot_v1.manifest_launch_plan(NEW.tenant_id,NEW.subject,NEW.job_id,a.stage);
 IF p IS NULL OR a.reviewer_actor IN (a.subject,p->>'owner_actor',p->>'operator_actor',p->>'worker_actor') OR
 (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint)
 OR NEW.request_sha256<>a.request_sha THEN RAISE EXCEPTION 'launch metadata differs' USING ERRCODE='42501';END IF;
 CASE a.stage
 WHEN 'A01' THEN ok:=snapshot_v1.manifest_a01_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 WHEN 'A02' THEN ok:=snapshot_v1.manifest_a02_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 WHEN 'A13' THEN ok:=snapshot_v1.manifest_a13_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 END CASE;
 IF ok IS DISTINCT FROM true THEN RAISE EXCEPTION 'launch stage current authority denied' USING ERRCODE='42501';END IF;
 INSERT INTO snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id,attempt_id,request_sha,payload_sha) VALUES(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.attempt_id,a.request_sha,a.payload_sha) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE EXCEPTION 'launch observation already used' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND snapshot_v1.stage_launch_prereqs()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','24aebfb20fb25d295de08db00ac5627f620c1f8bb10186379769033c2528b5d7',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','ffac07f0478a0b01f6e2450fe4489132c4fbd1c656cbc26204f89e5b910f0e8a',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','5cd841c1d961fdc9b0484a070f20d7bd39c95d6cda86b5da4ccf2b8e6fbb50a6',true,'v',false),
('snapshot_v1.stage_launch_prereqs()','f24dd045996f86c93e052c75918542b309d937c8074620464029eb17e1d8289c',false,'s',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'stage launch exact pins differ';END IF;END $post$;
COMMIT;
