-- A14 separate stage-bound proposal. Later independent exact plan approval is required; bounded hold only, not full automatic handover.
-- No changes to A01/generic gate privilege, no raw source access for stage gate, no provider grant or send.
BEGIN;
DO $pre$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='customer_strategy_manifest_a14_gate' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'A14 gate prerequisites';END IF;END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.customer_strategy_manifest_a14_plan(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
CREATE TABLE snapshot_v1.customer_strategy_manifest_a14_binding(
 gate_login name PRIMARY KEY CHECK(gate_login='customer_strategy_manifest_a14_gate'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest_a14_plan(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a14_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a14_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a14_binding FROM PUBLIC;
CREATE POLICY manifest_a14_binding_read ON snapshot_v1.customer_strategy_manifest_a14_binding FOR SELECT TO snapshot_owner USING(session_user=gate_login OR session_user='snapshot_owner');
CREATE POLICY manifest_a14_binding_write ON snapshot_v1.customer_strategy_manifest_a14_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a14_plan ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a14_plan FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a14_plan FROM PUBLIC;
CREATE POLICY manifest_a14_plan_read ON snapshot_v1.customer_strategy_manifest_a14_plan FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','customer_strategy_limit_admin','customer_strategy_manifest_a14_gate','a14_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a14_plan_write ON snapshot_v1.customer_strategy_manifest_a14_plan FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_limit_admin' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE FUNCTION snapshot_v1.approve_manifest_a14_plan(s text,k text,j text,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;t text;q snapshot_v1.queue_grant%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR j IS NULL OR p IS NULL OR jsonb_typeof(p)<>'object' OR octet_length(p::text)>16384 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 t:=actor.tenant_id;PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND x.owner_actor=actor.actor;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.duty='START' AND x.actor=m.operator_actor AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')))<>2 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,q.expires_at,m.expires_at)<=clock_timestamp() OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage,y.state,y.generation)=(t,s,k,j,'A14','PLANNED',0))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,k,'A13','ACCEPTED')) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_a14_plan(tenant_id,subject,request_key,job_id,owner_actor,execution_plan_sha,execution_plan) VALUES(t,s,k,j,actor.actor,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_manifest_a14_plan(text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_a14_plan(text,text,text,jsonb) TO customer_strategy_limit_admin;
CREATE TABLE snapshot_v1.customer_strategy_manifest_a14_prepared(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,prepared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a14_prepared ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a14_prepared FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a14_prepared FROM PUBLIC;
CREATE POLICY manifest_a14_prepared_read ON snapshot_v1.customer_strategy_manifest_a14_prepared FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a14_gate','a14_hold_writer') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a14_prepared_add ON snapshot_v1.customer_strategy_manifest_a14_prepared FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a14_gate' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a14_job',true),''));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit','membership','queue_grant','queue_job','deepseek_vault','deepseek_execution_configuration'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_manifest_a14_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 CREATE POLICY manifest_a14_insert ON snapshot_v1.a14_hold_approval FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a14_gate' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a14_job',true),''));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','deepseek_vault','deepseek_execution_configuration'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_hold_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user=''customer_strategy_manifest_a14_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
END $pol$;
CREATE FUNCTION snapshot_v1.manifest_a14_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_a14_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;cfg snapshot_v1.deepseek_execution_configuration%ROWTYPE;proof jsonb;provider jsonb;stop bigint;n bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_a14_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR p IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)')::oid])) AND has_function_privilege(session_user,f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_a14_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key,b.job_id) IS DISTINCT FROM (t,s,k,j) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a14_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.envelope->'A14' IS DISTINCT FROM w OR w->>'provider'<>'deepseek' OR w->>'model'<>'deepseek-flash'
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan o WHERE (o.tenant_id,o.subject,o.request_key,o.job_id,o.owner_actor,o.execution_plan)=(t,s,k,j,m.owner_actor,p)) OR jsonb_typeof(p)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(p))<>2
 OR jsonb_typeof(p->'grant')<>'object' OR jsonb_typeof(p->'provider')<>'object' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.policy_version,g.model,g.route,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed,g.reservation_generation)
 IS DISTINCT FROM (t,s,j,1::bigint,'A14'::text,'marketing-analytics'::text,'w10-v1'::text,'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'::text,'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'::text,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'::text,'role-artifact-v2'::text,'deepseek-flash'::text,'gpt-primary'::text,false,true,true,true,1::bigint)
 OR g.worker_actor IS NULL OR g.scope_grant_id IS NULL OR g.scope_generation IS NULL OR g.scope_generation<1 OR g.reservation_id IS NULL OR g.idempotency_key IS NULL
 OR g.role_job_sha256 IS NULL OR g.authority_sha256 IS NULL OR g.role_job_sha256!~'^[a-f0-9]{64}$' OR g.authority_sha256!~'^[a-f0-9]{64}$'
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<10000 OR g.reserved_microusd%10000<>0 OR g.reserved_microusd>(w->>'cap_micro')::bigint
 OR g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.max_input_tokens<1 OR g.max_output_tokens NOT BETWEEN 1 AND 4096 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>1048576
 OR ceil((g.max_input_tokens::numeric*300000+g.max_output_tokens::numeric*1200000)/1000000)>g.reserved_microusd
 OR (SELECT count(*) FROM jsonb_object_keys(provider))<>3 OR coalesce(provider->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(provider->>'payload_sha256','')!~'^[a-f0-9]{64}$' OR jsonb_typeof(provider->'evidence_sha256')<>'array' THEN RETURN false;END IF;
 -- Same independently enrolled principal/member/grant locks and common tenant policy lock as metadata admission.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A14')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A14')))<>4 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,'A14')) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE) THEN RETURN false;END IF;
 SELECT * INTO cfg FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=t AND x.configuration_sha256=w->>'config_sha' AND x.active FOR SHARE;
 IF NOT FOUND OR cfg.rate_version<>'deepseek-peak-2026-12-24' THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state,y.request_key)=(t,s,k,'A13','ACCEPTED',job.predecessor)) THEN RETURN false;END IF;
 -- Current source proof deliberately belongs to canonical holder, not this gate.
 IF jsonb_array_length(provider->'evidence_sha256')<>3 OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(provider->'evidence_sha256') v WHERE v !~ '^[a-f0-9]{64}$') OR (SELECT count(DISTINCT v) FROM jsonb_array_elements_text(provider->'evidence_sha256') v)<>3 THEN RETURN false;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=floor(extract(epoch FROM least(m.expires_at,q.expires_at,l.valid_until,cfg.expires_at,job.deadline)))::bigint;
 IF g.lease_until IS NULL OR g.grant_expires_at IS NULL OR g.reservation_expires_at IS NULL OR g.lease_until<=n OR g.lease_until>n+60 OR g.lease_until>least(g.grant_expires_at,g.reservation_expires_at)
 OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>stop OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=n THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.prepare_manifest_a14(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.manifest_a14_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,k,'A14',g.reserved_microusd)) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.manifest_a14_job',j,true);PERFORM set_config('smarton.tenant',t,true);
 INSERT INTO snapshot_v1.a14_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until)
 VALUES(t,s,j,g.worker_actor,1,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd/10000,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until);
 INSERT INTO snapshot_v1.customer_strategy_manifest_a14_prepared(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan) VALUES(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p);
 RETURN true;
END;$f$;
-- Existing A14 holder remains the only budget mutation path. A revoked/ended manifest must roll back its attempted hold binding
-- in the same transaction as budget_apply (including the reservation and outbox), rather than leave money held.
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_holder_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''a14_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a14_holder_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='a14_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a14_hold_binding_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a14_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;proof text;digests text[];src_expiry bigint;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;plan_key text;queue_until timestamptz;config_until timestamptz;job_until timestamptz;
BEGIN
 IF session_user<>'a14_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 -- Primary identity is immutable owner plan, not mutable stage mapping.
 SELECT x.request_key INTO plan_key FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN
  IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key)
    WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A14')) THEN
   RAISE EXCEPTION 'manifest A14 independent plan missing' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest mm WHERE (mm.tenant_id,mm.subject,mm.request_key)=(NEW.tenant_id,NEW.subject,plan_key);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 hold manifest missing' USING ERRCODE='42501';END IF;
 -- Same shared policy lock as all owner revocations, version changes and manifest approval.
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||NEW.tenant_id,0)) THEN RAISE EXCEPTION 'manifest A14 hold policy busy' USING ERRCODE='42501';END IF;
 w:=m.envelope->'A14';
 -- Existing canonical holder locks this vault row by ref; bind exact current generation too.
 PERFORM 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 hold credential generation changed' USING ERRCODE='42501';END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 SELECT x.expires_at INTO config_until FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=NEW.tenant_id AND x.configuration_sha256=w->>'config_sha' AND x.active AND x.expires_at>clock_timestamp() AND x.rate_version='deepseek-peak-2026-12-24' FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 hold configuration changed' USING ERRCODE='42501';END IF;
 SELECT x.expires_at INTO queue_until FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(NEW.tenant_id,NEW.subject) AND x.active AND x.expires_at>clock_timestamp() FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 hold queue grant changed' USING ERRCODE='42501';END IF;
 SELECT x.deadline INTO job_until FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation)=(NEW.tenant_id,NEW.subject,NEW.job_id,'PLANNED',0) FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 hold queue job changed' USING ERRCODE='42501';END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=NEW.tenant_id ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,m.expires_at)<=clock_timestamp()
 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(NEW.tenant_id,NEW.subject,m.request_key)
 OR NOT snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.job_id)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(NEW.tenant_id,NEW.subject,m.request_key,'A13','ACCEPTED'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')))<>3
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.generation=(w->>'credential_generation')::bigint AND x.key_ref=w->>'credential_ref')
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=NEW.tenant_id AND x.configuration_sha256=w->>'config_sha' AND x.active AND x.expires_at>clock_timestamp())
 THEN RAISE EXCEPTION 'manifest A14 hold authority changed' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,(SELECT plan_row.execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a14_plan plan_row WHERE (plan_row.tenant_id,plan_row.subject,plan_row.request_key,plan_row.job_id)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id)));
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 preparation receipt missing' USING ERRCODE='42501';END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,queue_until,config_until,job_until)))::bigint
 OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'manifest A14 hold expiry bounds changed' USING ERRCODE='42501';END IF;
 SELECT * INTO h FROM snapshot_v1.a14_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 OR h.amount*10000>(w->>'cap_micro')::bigint OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used u WHERE
 (u.tenant_id,u.subject,u.request_key,u.stage,u.cap_micro)=(NEW.tenant_id,NEW.subject,m.request_key,'A14',h.amount*10000))
 THEN RAISE EXCEPTION 'manifest A14 hold receipt mismatch' USING ERRCODE='42501';END IF;
 -- Canonical holder already holds source and budget locks, independently checks A13 lineage/history.
 src_expiry:=snapshot_v1.a14_sources_current(NEW.tenant_id,NEW.subject,NEW.job_id,g.worker_actor,NEW.generation,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(x.source_kind,x.receipt_id,x.digest,x.producer_id) ORDER BY x.source_kind)::text,'UTF8')),'hex'),array_agg(x.digest ORDER BY x.digest)
 INTO proof,digests FROM snapshot_v1.a14_worker_source_rows(NEW.tenant_id,NEW.subject,NEW.job_id,g.worker_actor,NEW.generation,g.scope_grant_id,g.scope_generation,g.role_job_sha256) x;
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry OR cardinality(digests) IS DISTINCT FROM 3
 OR proof IS DISTINCT FROM w->>'source_version_sha' OR digests IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(p.execution_plan->'provider'->'evidence_sha256') x)
 THEN RAISE EXCEPTION 'manifest A14 current source mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(NEW.tenant_id,NEW.reservation_id) FOR SHARE;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,h.period_start,h.amount) THEN RAISE EXCEPTION 'manifest A14 reservation mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(NEW.tenant_id,NEW.reservation_id) FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RAISE EXCEPTION 'manifest A14 not held' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_hold_binding_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a14_hold_binding_fence BEFORE INSERT ON snapshot_v1.a14_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_hold_binding_fence();
-- Even with exact derived authority, no autonomous provider send may occur in this proposal.
CREATE FUNCTION snapshot_v1.manifest_a14_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan pp WHERE (pp.tenant_id,pp.subject,pp.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A14') )
 THEN RAISE EXCEPTION 'manifest A14 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE POLICY manifest_a14_dispatch_check ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE TRIGGER manifest_a14_dispatch_stopped BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_dispatch_stopped();
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_plan_current(text,text,text,text,jsonb,jsonb),snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb),snapshot_v1.manifest_a14_dispatch_stopped() FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_manifest_a14_gate;
GRANT EXECUTE ON FUNCTION snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb) TO customer_strategy_manifest_a14_gate;
COMMIT;
