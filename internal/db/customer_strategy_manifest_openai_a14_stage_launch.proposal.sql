-- Review-only separate A14 per-job independent launch and metadata-only PRESEND.
-- Prior V5 remained HOLD, this exact new profile never authorizes provider send.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_a14_stage_launch_reviewer' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'A14 independent launch reviewer prerequisites';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() OR NOT snapshot_v1.stage_a13_wire_prereqs() OR NOT snapshot_v1.managed_a13_response_prereqs()
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a14_attempt_fence()','35e04d366f63582dd0daf10925fb47c5b9513002819fa210626c9e54c8a07505'),
 ('snapshot_v1.manifest_a14_derivation_pins()','f88099e1567e516c59a6ef61d2403200e3c254f19c0a107c8966cc49d3b849a2'),
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df'),
 ('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','80718648a801729920dd8d37c6a5fff5a9003a7e5c4dc3957a783f0988936023')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>4 THEN RAISE EXCEPTION 'A14 launch exact prior V9 held profile differs';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a14_stage_launch_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage='A14'),epoch bigint NOT NULL CHECK(epoch>0),lease_generation bigint NOT NULL CHECK(lease_generation=1),
 reviewer_login name NOT NULL CHECK(reviewer_login='customer_strategy_a14_stage_launch_reviewer'),reviewer_actor snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),CHECK(reviewer_actor<>subject));
CREATE TABLE snapshot_v1.manifest_a14_stage_launch_approval(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 request_key snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A14'),reviewer_actor snapshot_v1.label NOT NULL,
 plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),credential_ref text NOT NULL,credential_generation bigint NOT NULL CHECK(credential_generation>0),
 provider text NOT NULL CHECK(provider='openai'),model text NOT NULL CHECK(model~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model NOT LIKE 'gpt-fixture%'),
 cap_micro bigint NOT NULL CHECK(cap_micro>0),worker_actor snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL CHECK(lease_generation=1),
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),expires_at timestamptz NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_launch_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a14_stage_launch_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_launch_approval(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a14_stage_launch_observed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),request_sha text NOT NULL,payload_sha text NOT NULL,source_sha text NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_launch_approval(tenant_id,subject,job_id,epoch));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a14_stage_launch_binding','manifest_a14_stage_launch_approval','manifest_a14_stage_launch_revoked','manifest_a14_stage_launch_observed'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY a14_stage_launch_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_a14_stage_launch_reviewer'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY a14_stage_launch_binding_offline_read ON snapshot_v1.manifest_a14_stage_launch_binding FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner');
 CREATE POLICY a14_stage_launch_binding_offline_insert ON snapshot_v1.manifest_a14_stage_launch_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_launch_job',true));
 FOREACH tab IN ARRAY ARRAY['manifest_a14_stage_launch_approval','manifest_a14_stage_launch_revoked'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_launch_review_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_a14_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_launch_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_launch_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY a14_stage_launch_runtime_observe ON snapshot_v1.manifest_a14_stage_launch_observed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_launch_job',true) AND epoch::text=current_setting('smarton.a14_stage_launch_epoch',true));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_launch_reviewer_manifest_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a14_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND request_key=current_setting(''smarton.a14_stage_launch_request'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a14_late_source','manifest_a14_late_source_revoked','customer_strategy_manifest_a14_plan'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_launch_reviewer_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a14_stage_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY a14_stage_launch_reviewer_map_read ON snapshot_v1.customer_strategy_run_job FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_a14_stage_launch_reviewer' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_key=current_setting('smarton.a14_stage_launch_job',true));
 CREATE POLICY a14_stage_launch_exact_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a14_stage_launch_actor',true));
 CREATE POLICY a14_stage_launch_exact_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a14_stage_launch_actor',true)) WITH CHECK(false);
 CREATE POLICY a14_stage_launch_exact_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.a14_stage_launch_job',true));
 CREATE POLICY a14_stage_launch_exact_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.a14_stage_launch_job',true)) WITH CHECK(false);
 CREATE POLICY a14_stage_launch_exact_attempt_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_launch_job',true));
 CREATE POLICY a14_stage_launch_exact_attempt_lock ON snapshot_v1.role_attempt FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_launch_job',true)) WITH CHECK(false);
END $p$;
CREATE FUNCTION snapshot_v1.stage_a14_launch_plan(t text,s text,j text,ep bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_launch_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a14_late_source%ROWTYPE;
 p snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;a snapshot_v1.role_attempt%ROWTYPE;w jsonb;v jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a14_stage_launch_reviewer','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR session_user='customer_strategy_a14_stage_launch_reviewer' AND b.reviewer_login<>session_user THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_launch_request',b.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',b.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,b.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(b.request_key,'A14') IS DISTINCT FROM j OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,b.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A14';IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,b.request_key) OR w->>'provider' IS DISTINCT FROM 'openai' THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.late_a14_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',b.request_key,true);
 SELECT * INTO l FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(t,s,b.request_key,j,m.owner_actor);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,b.request_key,j)) THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,b.request_key,j,'A14')) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(t,s,b.request_key,j,l.execution_plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') THEN RETURN NULL;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');v:=p.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.model,g.active,g.fixture_only,g.lease_generation) IS DISTINCT FROM (t,s,j,'A14'::text,w->>'model',true,false,b.lease_generation)
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<=0 OR g.reserved_microusd>(w->>'cap_micro')::bigint OR b.reviewer_actor IN (s,m.owner_actor,m.operator_actor,g.worker_actor)
 OR coalesce(v->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(v->>'payload_sha256','')!~'^[a-f0-9]{64}$' THEN RETURN NULL;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation,x.lease_owner)=(t,s,j,'RUNNING',g.lease_generation,g.worker_actor) FOR SHARE NOWAIT;
 IF NOT FOUND OR job.lease_until<=clock_timestamp() THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.request_sha256,x.authority_sha256)=(t,s,j,g.lease_generation,g.worker_actor,v->>'request_sha256',g.authority_sha256) AND x.state IN ('CLAIMED','PRESEND') FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('request_key',b.request_key,'plan_sha',p.execution_plan_sha,'source_sha',l.source_sha,'request_sha',v->>'request_sha256','payload_sha',v->>'payload_sha256','configuration_sha',w->>'config_sha','credential_ref',w->>'credential_ref','credential_generation',(w->>'credential_generation')::bigint,'provider',w->>'provider','model',g.model,'cap_micro',g.reserved_microusd,'worker_actor',g.worker_actor,'generation',g.lease_generation,'attempt_id',a.attempt_id,'attempt_state',a.state,'expires_at',least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM m.expires_at))::bigint),'reviewer_actor',b.reviewer_actor);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a14_launch_plan(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_launch_reviewer_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a14_stage_launch_reviewer' AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz)'),to_regprocedure('snapshot_v1.revoke_stage_a14_launch(text,text,text,bigint)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_launch_reviewer_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.approve_stage_a14_launch(t text,s text,j text,ep bigint,expected_plan text,expected_source text,expected_request text,expected_payload text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p jsonb;
BEGIN
 IF NOT snapshot_v1.a14_stage_launch_reviewer_acl() OR snapshot_v1.a14_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() OR expires IS NULL OR expires<=clock_timestamp() OR ep IS NULL OR ep<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a14_launch_plan(t,s,j,ep);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'CLAIMED' OR (expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha') OR expires>to_timestamp((p->>'expires_at')::bigint) THEN RETURN false;END IF;
 PERFORM set_config('smarton.a14_stage_launch_actor',p->>'reviewer_actor',true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,p->>'reviewer_actor','customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_launch_approval(tenant_id,subject,job_id,epoch,request_key,stage,reviewer_actor,plan_sha,source_sha,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,provider,model,cap_micro,worker_actor,lease_generation,attempt_id,expires_at)
 VALUES(t,s,j,ep,p->>'request_key','A14',p->>'reviewer_actor',expected_plan,expected_source,expected_request,expected_payload,p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id',expires) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a14_stage_launch_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz) TO customer_strategy_a14_stage_launch_reviewer;
CREATE FUNCTION snapshot_v1.revoke_stage_a14_launch(t text,s text,j text,ep bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_launch_binding%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.a14_stage_launch_reviewer_acl() OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_login)=(t,s,j,ep,session_user);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_actor)=(t,s,j,ep,b.reviewer_actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_launch_revoked(tenant_id,subject,job_id,epoch) VALUES(t,s,j,ep) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_stage_a14_launch(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_stage_a14_launch(text,text,text,bigint) TO customer_strategy_a14_stage_launch_reviewer;
CREATE FUNCTION snapshot_v1.observe_stage_a14_launch(t text,s text,j text,w text,g bigint,request text,attempt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_launch_binding%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;p jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR snapshot_v1.a14_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_launch_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.stage,x.lease_generation)=(t,s,j,'A14',g);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.a14_stage_launch_epoch',b.epoch::text,true);
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.reviewer_actor)=(t,s,j,b.epoch,b.reviewer_actor);
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,b.epoch)) THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a14_launch_plan(t,s,j,b.epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'CLAIMED' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR (a.worker_actor,a.lease_generation,a.request_sha,a.attempt_id) IS DISTINCT FROM (w,g,request,attempt) THEN RETURN false;END IF;
 PERFORM set_config('smarton.a14_stage_launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 IF snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,request) IS DISTINCT FROM true THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_launch_observed(tenant_id,subject,job_id,epoch,attempt_id,request_sha,payload_sha,source_sha)
 VALUES(t,s,j,b.epoch,attempt,a.request_sha,a.payload_sha,a.source_sha) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.observe_stage_a14_launch(text,text,text,text,bigint,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_launch_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_a14_stage_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a14_launch_plan(text,text,text,bigint)','8735745d51d251c35f78ed9f7482efc99f679d077646e24858a1a8a581cbc650',false,'v',false),
 ('snapshot_v1.a14_stage_launch_reviewer_acl()','0b74bd585f06e431aa4e8a5f8a9e2b0a0625a62287652d8c3bed82f61b892851',false,'s',false),
 ('snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz)','a70b98825c39186cfd350a065d6b22a32b2bc3bfb542c613dd551132b0a8db23',true,'v',true),
 ('snapshot_v1.revoke_stage_a14_launch(text,text,text,bigint)','45316b8d859b6177b5cdce0fdb072076168bf6a8cc4394eb3b25e4b8f9750b59',true,'v',true),
 ('snapshot_v1.observe_stage_a14_launch(text,text,text,text,bigint,text,text)','ade4ce66f9d05c4a50be9b8fafde2853f9bab467ccdbf73907dd8f4c56f3cd77',false,'v',false)
 ) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=9 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd IN ('r','a'))
 AND (SELECT count(*)=4 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND (SELECT count(*)=3 FROM pg_constraint x WHERE x.contype='u' AND x.conrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='UNIQUE (tenant_id, subject, job_id)');
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_launch_prereqs() FROM PUBLIC;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE base text;k text;old_role text;old_job text;
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a14_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A14 current attempt authority changed' USING ERRCODE='42501';END IF;
 IF session_user='role_attempt_runtime' AND NEW.state='PRESEND' THEN
 SELECT m.envelope->'A14'->>'source_version_sha',m.request_key INTO base,k FROM snapshot_v1.customer_strategy_manifest_a14_plan p JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE (p.tenant_id,p.subject,p.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN
  old_role:=current_setting('smarton.managed_rpc_role',true);old_job:=current_setting('smarton.managed_rpc_job',true);
  PERFORM set_config('smarton.managed_rpc_role','A14',true);PERFORM set_config('smarton.managed_rpc_job',NEW.job_id,true);
  SELECT m.envelope->'A14'->>'source_version_sha',m.request_key INTO base,k FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(m.request_key,'A14')=NEW.job_id;
  PERFORM set_config('smarton.managed_rpc_role',coalesce(old_role,''),true);PERFORM set_config('smarton.managed_rpc_job',coalesce(old_job,''),true);
 END IF;
 IF k IS NOT NULL AND base IS NOT DISTINCT FROM snapshot_v1.manifest_a14_late_marker(NEW.tenant_id,NEW.subject,k) THEN
  IF snapshot_v1.a14_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.observe_stage_a14_launch(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256,NEW.attempt_id) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed late A14 independent launch remains held' USING ERRCODE='42501';END IF;
 END IF;
 END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_derivation_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.a14_stage_launch_prereqs()') AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='c415a9b9c070ba5dddb220c52c8ce861d490e599ea4c3922baa046d59bc3263c' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND EXISTS(SELECT FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.customer_strategy_manifest_a14_plan'::regclass AND x.tgname='manifest_a14_late_plan_fence' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_a14_late_plan_fence()') AND x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0) AND count(*)=21 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a14_%' AND a.grantee<>x.proowner)))),false)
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
 ('snapshot_v1.manifest_a14_dispatch_stopped()','9007bceab3a21665980da5bcb09a20e80182f48d62d932c3014011b82483ea49',true)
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
   ('snapshot_v1.manifest_a14_derivation_pins()','3ca507075bd12d32038fa4948a90c8152c7eea07998447c5b48675980c4a665c'),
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
DO $post$ BEGIN IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() OR NOT snapshot_v1.a14_stage_launch_prereqs() OR NOT snapshot_v1.manifest_a01_runtime_pins() OR NOT snapshot_v1.manifest_a02_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_pins() OR NOT snapshot_v1.stage_a13_wire_prereqs() THEN RAISE EXCEPTION 'A14 launch exact coordinated pins differ';END IF;END $post$;
COMMIT;
