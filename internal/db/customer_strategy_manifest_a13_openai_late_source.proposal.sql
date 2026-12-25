-- Review-only A13 parallel branch late owner source commitment.
-- Original immutable owner descriptor explicitly opts into a domain marker; this marker is not evidence.
-- Existing bound A13 owner RPC atomically validates canonical actual form2 source proof and exact plan;
-- no new owner approval grant. A13 runtime/send intentionally HOLD pending coordinated repin.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_seams() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a13_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','ad9450fe538fcc308c3022eae16dbe88de114c007e8488e4591d71f05e1f13e3'),
 ('snapshot_v1.manifest_a13_plan_current(text,text,text,text,jsonb,jsonb)','12d11692e0dcaa8cb8abbbe69e02df0dcbbaf325d9d9393036521186dc73bb44'),
 ('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)','589aa761d0f5b01af63291fb3c42948d7a837433cd4a2b6d91567a392048ae65'),
 ('snapshot_v1.manifest_a13_hold_binding_fence()','164db500baba4a3b4ca81edfc1393d6e86f556d6e5856b2d33b2628f631b17e0'),
 ('snapshot_v1.manifest_a13_runtime_pins()','de281de47c8d618273aaf19c01c7518ce1ce0991d3079e5c525f31d5fd24fcd2')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>5 THEN RAISE EXCEPTION 'exact prior A13 late source profile differs';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a13_late_source(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,descriptor_sha text NOT NULL CHECK(descriptor_sha~'^[a-f0-9]{64}$'),
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 ga4_receipt_sha text NOT NULL CHECK(ga4_receipt_sha~'^[a-f0-9]{64}$'),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key));
CREATE TABLE snapshot_v1.manifest_a13_late_source_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_a13_late_source(tenant_id,subject,job_id));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a13_late_source','manifest_a13_late_source_revoked'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY late_a13_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_a13_owner'',''customer_strategy_manifest_a13_gate'',''a13_hold_writer'',''customer_strategy_limit_admin'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.late_a13_job'',true))',tab);
 END LOOP;
 CREATE POLICY late_a13_owner_insert ON snapshot_v1.manifest_a13_late_source FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a13_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a13_job',true));
 CREATE POLICY late_a13_owner_revoke ON snapshot_v1.manifest_a13_late_source_revoked FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a13_job',true));
END $p$;
CREATE FUNCTION snapshot_v1.manifest_a13_late_marker(t text,s text,k text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',t,s,k,'A13')::text,'UTF8')),'hex')
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_late_marker(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a13_effective_descriptor(t text,s text,k text,j text,base jsonb) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a13_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a13_owner','customer_strategy_manifest_a13_gate','a13_hold_writer','role_attempt_runtime') OR base IS NULL THEN RETURN NULL;END IF;
 IF base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a13_late_marker(t,s,k) THEN RETURN base;END IF;
 IF session_user='role_attempt_runtime' THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.late_a13_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a13_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND OR b.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(base::text,'UTF8')),'hex') OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j)) THEN RETURN NULL;END IF;
 IF session_user='customer_strategy_manifest_a13_owner' THEN
 IF b.execution_plan_sha IS DISTINCT FROM nullif(current_setting('smarton.late_a13_plan_sha',true),'') THEN RETURN NULL;END IF;
 ELSE
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(t,s,k,j,b.execution_plan_sha);
 IF NOT FOUND THEN RETURN NULL;END IF;
 IF session_user='customer_strategy_manifest_a13_gate' AND b.execution_plan_sha IS DISTINCT FROM nullif(current_setting('smarton.late_a13_plan_sha',true),'') THEN RETURN NULL;END IF;
 END IF;
 RETURN jsonb_set(base,'{source_version_sha}',to_jsonb(b.source_sha),false);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.revoke_manifest_a13_late_source(s text,k text,j text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR j IS NULL THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',actor.tenant_id,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.late_a13_job',j,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||actor.tenant_id,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_a13_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(actor.tenant_id,s,k,j,actor.actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a13_late_source_revoked(tenant_id,subject,request_key,job_id) VALUES(actor.tenant_id,s,k,j) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_manifest_a13_late_source(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_manifest_a13_late_source(text,text,text) TO customer_strategy_limit_admin;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_openai_config(t text,s text,k text,j text,w jsonb,g snapshot_v1.role_attempt_grant) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_review_binding%ROWTYPE;r snapshot_v1.managed_openai_review_configuration%ROWTYPE;d jsonb;c jsonb;ma snapshot_v1.customer_strategy_manifest%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','a13_hold_writer','role_attempt_runtime')
 OR w->>'provider' IS DISTINCT FROM 'openai' OR g.model IS DISTINCT FROM w->>'model' OR g.model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%'
 OR (g.tenant_id,g.subject,g.job_id,g.role) IS DISTINCT FROM (t,s,j,'A13'::text)
 OR (g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.reserved_microusd IS NULL)
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('managed-openai-config:'||t||':'||(w->>'config_sha'),0))
 THEN RETURN NULL;END IF;
 SELECT * INTO ma FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR snapshot_v1.manifest_a13_effective_descriptor(t,s,k,j,ma.envelope->'A13') IS DISTINCT FROM w OR NOT snapshot_v1.manifest_a13_runtime_pins() THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.managed_openai_review_binding x
 WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.stage,x.configuration_sha,x.source_sha,x.max_input_tokens,x.max_output_tokens,x.cap_micro)
 =(t,s,k,j,'A13',w->>'config_sha',w->>'source_version_sha',g.max_input_tokens,g.max_output_tokens,g.reserved_microusd);
 IF NOT FOUND OR b.reviewer_actor IN (ma.owner_actor,ma.operator_actor,s,g.worker_actor) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.openai_a13_reviewer',b.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership WHERE tenant_id=t AND subject=b.reviewer_actor AND member_role='artifact_reviewer_A15' AND active FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO r FROM snapshot_v1.managed_openai_review_configuration x WHERE (x.tenant_id,x.configuration_sha,x.reviewed_by)=(t,b.configuration_sha,b.reviewer_actor);
 IF NOT FOUND OR r.configuration_sha<>encode(sha256(convert_to(r.config_body,'UTF8')),'hex')
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked x WHERE (x.tenant_id,x.configuration_sha)=(t,b.configuration_sha)) THEN RETURN NULL;END IF;
 d:=r.config_body::jsonb;c:=d->'configuration';
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(d))<>2 OR d->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(c))<>10
 OR NOT(c ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (c->>'tenant',c->>'provider',c->>'model') IS DISTINCT FROM (t,'openai'::text,g.model)
 OR coalesce(c->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(c->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) z WHERE jsonb_typeof(c->z) IS DISTINCT FROM 'number' OR coalesce(c->>z,'')!~'^[1-9][0-9]{0,12}$')
 THEN RETURN NULL; END IF;
 IF (c->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR (c->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000
 OR g.max_input_tokens NOT BETWEEN 1 AND 100000 OR g.max_output_tokens NOT BETWEEN 1 AND 4096
 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>(c->>'context_tokens')::bigint OR g.max_output_tokens>(c->>'max_output_tokens')::bigint
 OR (c->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (c->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR ceil((g.max_input_tokens::numeric*(c->>'input_rate_microusd_per_million')::numeric+g.max_output_tokens::numeric*(c->>'output_rate_microusd_per_million')::numeric)/1000000)>g.reserved_microusd
 OR (c->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 OR (c->>'expires_at')::bigint<greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)
 OR (c->>'expires_at')::bigint<=extract(epoch FROM clock_timestamp())
 THEN RETURN NULL; END IF;
 PERFORM 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint
 AND x.monthly_cap_minor::numeric*10000>=g.reserved_microusd FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN c;
EXCEPTION WHEN data_exception THEN RETURN NULL;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_a13_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;pol snapshot_v1.owner_monthly_spend_policy%ROWTYPE;budget_row snapshot_v1.budget%ROWTYPE;v_cap bigint;allocated bigint;total numeric;cfg jsonb;proof jsonb;provider jsonb;stop bigint;n bigint;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner') OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR p IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[CASE WHEN session_user='customer_strategy_manifest_a13_owner' THEN to_regprocedure('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)')::oid ELSE to_regprocedure('snapshot_v1.prepare_manifest_a13(text,text,text,text,jsonb,jsonb)')::oid END,CASE WHEN session_user='customer_strategy_manifest_a13_owner' THEN to_regprocedure('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)')::oid ELSE to_regprocedure('snapshot_v1.derive_manifest_a13(text,text,text,text,jsonb,jsonb)')::oid END])) AND has_function_privilege(session_user,f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_a13_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key,b.job_id) IS DISTINCT FROM (t,s,k,j) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a13_job',j,true);PERFORM set_config('smarton.late_a13_plan_sha',encode(sha256(convert_to(p::text,'UTF8')),'hex'),true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR b.actor IS DISTINCT FROM (CASE session_user WHEN 'customer_strategy_manifest_a13_owner' THEN m.owner_actor ELSE m.operator_actor END) OR snapshot_v1.manifest_a13_effective_descriptor(t,s,k,j,m.envelope->'A13') IS DISTINCT FROM w OR NOT snapshot_v1.manifest_a13_runtime_pins() OR w->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR w->>'model' LIKE 'gpt-fixture%'
 OR jsonb_typeof(p)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(p))<>2
 OR jsonb_typeof(p->'grant')<>'object' OR jsonb_typeof(p->'provider')<>'object' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.policy_version,g.model,g.route,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed,g.reservation_generation)
 IS DISTINCT FROM (t,s,j,1::bigint,'A13'::text,'marketing-attribution'::text,'w10-v1'::text,'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'::text,'3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da'::text,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'::text,'policy-1'::text,w->>'model','gpt-primary'::text,false,true,true,true,1::bigint)
 OR g.worker_actor IS NULL OR g.scope_grant_id IS NULL OR g.scope_generation IS NULL OR g.scope_generation<1 OR g.reservation_id IS NULL OR g.idempotency_key IS NULL
 OR g.role_job_sha256 IS NULL OR g.authority_sha256 IS NULL OR g.role_job_sha256!~'^[a-f0-9]{64}$' OR g.authority_sha256!~'^[a-f0-9]{64}$'
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<10000 OR g.reserved_microusd%10000<>0 OR g.reserved_microusd>(w->>'cap_micro')::bigint
 OR g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.max_input_tokens NOT BETWEEN 1 AND 100000 OR g.max_output_tokens NOT BETWEEN 1 AND 4096 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>1048576
 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>200000
 OR (SELECT count(*) FROM jsonb_object_keys(provider))<>3 OR coalesce(provider->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(provider->>'payload_sha256','')!~'^[a-f0-9]{64}$' OR jsonb_typeof(provider->'evidence_sha256')<>'array' THEN RETURN false;END IF;
 -- Same independently enrolled principal/member/grant locks and common tenant policy lock as metadata admission.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A13')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A13')))<>4 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,'A13')) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t,172017)) THEN RETURN false;END IF;
 SELECT x.monthly_cap_minor INTO v_cap FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;
 IF NOT FOUND OR v_cap IS NULL OR g.reserved_microusd>v_cap::numeric*10000 THEN RETURN false;END IF;
 SELECT * INTO pol FROM snapshot_v1.owner_monthly_spend_policy x WHERE x.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date FOR SHARE NOWAIT;
 IF NOT FOUND OR pol.server_charge_minor IS NULL OR pol.server_receipt_sha256 IS NULL THEN RETURN false;END IF;
 SELECT coalesce(sum(x.allocation_minor::numeric),0),max(x.allocation_minor) FILTER(WHERE x.tenant_id=t) INTO total,allocated FROM snapshot_v1.tenant_model_allocation x WHERE x.period_start=pol.period_start;
 IF allocated IS NULL OR allocated<=0 OR total+pol.server_charge_minor>pol.cap_minor THEN RETURN false;END IF;
 SELECT * INTO budget_row FROM snapshot_v1.budget x WHERE (x.tenant_id,x.kind,x.period_start,x.currency)=(t,'operating',pol.period_start,'USD') FOR SHARE NOWAIT;
 IF NOT FOUND OR budget_row.cap>least(allocated,v_cap) THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a13_openai_config(t,s,k,j,w,g);
 IF cfg IS NULL THEN RETURN false;END IF;
 proof:=snapshot_v1.manifest_a13_source_proof(t,s,j,g);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha'
 OR jsonb_array_length(provider->'evidence_sha256')<>3 OR (SELECT count(DISTINCT e) FROM jsonb_array_elements_text(provider->'evidence_sha256') e WHERE e~'^[a-f0-9]{64}$')<>3 OR NOT (provider->'evidence_sha256' ? (proof->>'digest')) THEN RETURN false;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=least(floor(extract(epoch FROM least(m.expires_at,q.expires_at,l.valid_until,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint,(proof->>'expires')::bigint);
 IF g.lease_until IS NULL OR g.grant_expires_at IS NULL OR g.reservation_expires_at IS NULL OR g.lease_until<=n OR g.lease_until>n+60 OR g.lease_until>least(g.grant_expires_at,g.reservation_expires_at)
 OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>stop OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=n THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.approve_manifest_a13_plan(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_a13_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;c snapshot_v1.a13_provider_consent%ROWTYPE;base jsonb;plan_sha text;
BEGIN
 IF session_user<>'customer_strategy_manifest_a13_owner' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR p IS NULL THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_a13_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key,b.job_id) IS DISTINCT FROM (t,s,k,j) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a13_job',j,true);PERFORM set_config('smarton.late_a13_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,k,b.actor);
 IF NOT FOUND THEN RETURN false;END IF;base:=m.envelope->'A13';
 IF base->>'source_version_sha' IS NOT DISTINCT FROM snapshot_v1.manifest_a13_late_marker(t,s,k) THEN
  IF base->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'source_version_sha','')!~'^[a-f0-9]{64}$' OR w->>'source_version_sha' IS NOT DISTINCT FROM base->>'source_version_sha'
   OR jsonb_set(base,'{source_version_sha}',to_jsonb(w->>'source_version_sha'),false) IS DISTINCT FROM w OR jsonb_typeof(p) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  SELECT * INTO c FROM snapshot_v1.a13_provider_consent x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.provider)=(t,s,j,1,'openai');
  IF NOT FOUND THEN RETURN false;END IF;
  plan_sha:=encode(sha256(convert_to(p::text,'UTF8')),'hex');
  -- This candidate exists only within the same transaction as the full current
  -- canonical source proof and independent owner exact plan. Wrong hashes,
  -- stale GA4, config, cap, role or owner/source revocation roll it back.
  BEGIN
   INSERT INTO snapshot_v1.manifest_a13_late_source(tenant_id,subject,request_key,job_id,owner_actor,descriptor_sha,execution_plan_sha,source_sha,ga4_receipt_sha)
   VALUES(t,s,k,j,b.actor,encode(sha256(convert_to(base::text,'UTF8')),'hex'),plan_sha,w->>'source_version_sha',encode(c.ga4_receipt_sha256,'hex')) ON CONFLICT DO NOTHING;
   IF NOT FOUND THEN RETURN false;END IF;
   IF snapshot_v1.manifest_a13_plan_current(t,s,k,j,w,p) IS DISTINCT FROM true THEN RAISE EXCEPTION 'A13 late source proof/plan denied' USING ERRCODE='Z1301';END IF;
   INSERT INTO snapshot_v1.customer_strategy_manifest_a13_plan(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan)
   VALUES(t,s,k,j,plan_sha,p) ON CONFLICT DO NOTHING;
   IF NOT FOUND THEN RAISE EXCEPTION 'A13 late source plan duplicate' USING ERRCODE='Z1301';END IF;
  EXCEPTION WHEN SQLSTATE 'Z1301' THEN RETURN false;
  END;
  RETURN true;
 END IF;
 IF NOT snapshot_v1.manifest_a13_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_a13_plan(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan)
 VALUES(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_hold_binding_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE proof jsonb;m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;h snapshot_v1.a13_hold_approval%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a13_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;
BEGIN
 IF session_user<>'a13_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 SELECT mm.* INTO m FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A13');
 IF NOT FOUND THEN RETURN NEW;END IF;
 -- Same shared policy lock as all owner revocations, version changes and manifest approval.
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||NEW.tenant_id,0)) THEN RAISE EXCEPTION 'manifest A13 hold policy busy' USING ERRCODE='42501';END IF;
 w:=snapshot_v1.manifest_a13_effective_descriptor(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,m.envelope->'A13');
 IF w IS NULL OR NOT snapshot_v1.manifest_a13_runtime_pins() THEN RAISE EXCEPTION 'manifest A13 late source not current' USING ERRCODE='42501';END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;

 -- Lock the exact current credential generation (not ciphertext) through commit, including hold binding.
 PERFORM 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.generation=(w->>'credential_generation')::bigint AND x.key_ref=w->>'credential_ref' FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A13 hold credential changed' USING ERRCODE='42501';END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=NEW.tenant_id ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,m.expires_at)<=clock_timestamp()
 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(NEW.tenant_id,NEW.subject,m.request_key)
 OR NOT snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.job_id)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')))<>3
 THEN RAISE EXCEPTION 'manifest A13 hold authority changed' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a13_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A13 preparation receipt missing' USING ERRCODE='42501';END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,p.execution_plan_sha,p.execution_plan)) THEN RAISE EXCEPTION 'A13 approved exact plan missing' USING ERRCODE='42501';END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 IF snapshot_v1.manifest_a13_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g) IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed' USING ERRCODE='42501'; END IF;
 proof:=snapshot_v1.manifest_a13_source_proof(NEW.tenant_id,NEW.subject,NEW.job_id,g);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha' OR (proof->>'expires')::bigint<g.lease_until THEN RAISE EXCEPTION 'A13 source proof changed' USING ERRCODE='42501';END IF;
 SELECT * INTO h FROM snapshot_v1.a13_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 OR h.amount*10000>(w->>'cap_micro')::bigint OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used u WHERE
 (u.tenant_id,u.subject,u.request_key,u.stage,u.cap_micro)=(NEW.tenant_id,NEW.subject,m.request_key,'A13',h.amount*10000))
 THEN RAISE EXCEPTION 'manifest A13 hold receipt mismatch' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a13_late_marker(text,text,text)') AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5dbd7bfd3e78051c9d30ab1399b6adb35c477c7060a9fe6373c17c64b7709c22' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND count(*)=15 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a13_%' AND a.grantee<>x.proowner) OR (v.sig='snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_manifest_a13_owner')::oid)) OR (v.sig='snapshot_v1.revoke_manifest_a13_late_source(text,text,text)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid))))),false)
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
 ('snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','5e7650d3fb0bc86632808f15aa856bade0f46ec0e961bf6ff3d535d8b4a9df0f',false),
 ('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)','282e3aa9bc809b8e65f90eb364a434821c1dbf46ed3737b20ab76b27226111d6',true),
 ('snapshot_v1.revoke_manifest_a13_late_source(text,text,text)','f3412fe8013f95e281bdaa3f0b18cea590f1f1a891e23c12196a891e721434ca',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_seams() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A13 late source exact pins differ';END IF;END $post$;
COMMIT;
