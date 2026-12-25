-- Review-only, additive A14 late owner source refinement. No real provider authorization or send.
-- Install only atop exact coinstalled A14 OpenAI/form2 profile and after independent review.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams()
 OR NOT snapshot_v1.manifest_a01_runtime_pins() OR NOT snapshot_v1.manifest_a02_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_pins()
 THEN RAISE EXCEPTION 'A14 late-source prior reviewed profile differs';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a14_late_source(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,descriptor_sha text NOT NULL CHECK(descriptor_sha~'^[a-f0-9]{64}$'),execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),
 source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),source_job snapshot_v1.label NOT NULL,source_generation bigint NOT NULL,
 aggregate_sha text NOT NULL CHECK(aggregate_sha~'^[a-f0-9]{64}$'),campaign_receipt text NOT NULL,experiment_receipt text NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,subject,source_job) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key));
CREATE TABLE snapshot_v1.manifest_a14_late_source_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_a14_late_source(tenant_id,subject,job_id));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a14_late_source','manifest_a14_late_source_revoked'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY exact_late_a14_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_limit_admin','customer_strategy_manifest_a14_gate','a14_hold_writer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a14_job',true))$q$,tab);
 EXECUTE format($q$CREATE POLICY exact_late_a14_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a14_job',true))$q$,tab);
 END LOOP;
END $p$;
-- Only internal owner refinement can see independently sealed metadata. No raw history/source access granted.
CREATE POLICY late_a14_owner_seal ON snapshot_v1.a14_source_seal FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a14_job',true));
CREATE POLICY late_a14_owner_handoff ON snapshot_v1.a14_aggregate_handoff FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND target_job=current_setting('smarton.late_a14_job',true));
CREATE POLICY late_a14_owner_history_revoked ON snapshot_v1.a14_history_revocation FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true));
CREATE FUNCTION snapshot_v1.manifest_a14_late_marker(t text,s text,k text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',t,s,k,'A14')::text,'UTF8')),'hex')
$f$;
CREATE FUNCTION snapshot_v1.manifest_a14_late_descriptor(t text,s text,k text,j text,base jsonb) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_late_source%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_limit_admin','customer_strategy_manifest_a14_gate','a14_hold_writer','role_attempt_runtime') OR base IS NULL THEN RETURN NULL;END IF;
 IF base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,k) THEN RETURN base;END IF;
 PERFORM set_config('smarton.late_a14_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND OR b.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(base::text,'UTF8')),'hex')
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j))
 OR NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a14_plan p WHERE (p.tenant_id,p.subject,p.request_key,p.job_id,p.execution_plan_sha)=(t,s,k,j,b.execution_plan_sha)) THEN RETURN NULL;END IF;
 RETURN jsonb_set(base,'{source_version_sha}',to_jsonb(b.source_sha),false);
END;$f$;
CREATE FUNCTION snapshot_v1.manifest_a14_late_plan_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE base jsonb;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.late_a14_job',NEW.job_id,true);
 SELECT m.envelope->'A14' INTO base FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.request_key);
 IF base->>'source_version_sha' IS NOT DISTINCT FROM snapshot_v1.manifest_a14_late_marker(NEW.tenant_id,NEW.subject,NEW.request_key)
 AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor,x.execution_plan_sha)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.job_id,NEW.owner_actor,NEW.execution_plan_sha))
 THEN RAISE EXCEPTION 'A14 late marker requires exact independent owner refinement' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE TRIGGER manifest_a14_late_plan_fence BEFORE INSERT ON snapshot_v1.customer_strategy_manifest_a14_plan FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_late_plan_fence();
CREATE FUNCTION snapshot_v1.approve_manifest_a14_late_plan(s text,k text,j text,w jsonb,p jsonb) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;z snapshot_v1.a14_source_seal%ROWTYPE;handoff snapshot_v1.a14_aggregate_handoff%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;t text;base jsonb;source text;digests text[];
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR p IS NULL OR jsonb_typeof(p) IS DISTINCT FROM 'object' OR octet_length(p::text)>16384 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;t:=actor.tenant_id;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.late_a14_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s,340101)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,k,actor.actor);IF NOT FOUND THEN RETURN false;END IF;
 base:=m.envelope->'A14';
 IF base->>'provider' IS DISTINCT FROM 'openai' OR base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,k)
 OR coalesce(w->>'source_version_sha','') !~ '^[a-f0-9]{64}$' OR w->>'source_version_sha' IS NOT DISTINCT FROM base->>'source_version_sha'
 OR jsonb_set(base,'{source_version_sha}',to_jsonb(w->>'source_version_sha'),false) IS DISTINCT FROM w
 OR jsonb_typeof(p->'grant') IS DISTINCT FROM 'object' OR jsonb_typeof(p->'provider') IS DISTINCT FROM 'object' OR jsonb_typeof(p->'provider'->'evidence_sha256') IS DISTINCT FROM 'array' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.lease_generation,g.model,g.fixture_only) IS DISTINCT FROM (t,s,j,'A14'::text,1::bigint,w->>'model',false)
 OR g.reserved_microusd IS NULL OR g.reserved_microusd NOT BETWEEN 1 AND (w->>'cap_micro')::bigint THEN RETURN false;END IF;
 SELECT * INTO z FROM snapshot_v1.a14_source_seal x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.worker_actor,x.scope_id,x.scope_generation,x.job_sha)=(t,s,j,1,g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO handoff FROM snapshot_v1.a14_aggregate_handoff x WHERE (x.tenant_id,x.subject,x.target_job,x.worker_actor,x.digest)=(t,s,j,g.worker_actor,z.aggregate_digest);
 IF NOT FOUND OR handoff.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.a14_history_revocation x WHERE (x.tenant_id,x.subject)=(t,s) AND x.receipt_id IN (z.campaign_id,z.experiment_id)) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job q ON (a.tenant_id,a.subject,a.job_key)=(q.tenant_id,q.subject,q.request_key) JOIN snapshot_v1.queue_job dest ON (dest.tenant_id,dest.subject,dest.request_key)=(t,s,j)
 WHERE (a.tenant_id,a.subject,a.request_key,a.stage,a.job_key,q.state,q.generation,q.producer,dest.predecessor,dest.state,dest.generation)=(t,s,k,'A13',handoff.source_job,'ACCEPTED',handoff.source_generation,z.aggregate_producer,handoff.source_job,'PLANNED',0)) THEN RETURN false;END IF;
 SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(kind,id,digest,producer) ORDER BY kind)::text,'UTF8')),'hex'),array_agg(digest ORDER BY digest) INTO source,digests FROM (VALUES
 ('A13_validated_aggregates'::text,'a13-aggregate-'||z.aggregate_digest,z.aggregate_digest,z.aggregate_producer::text),
 ('campaign_receipts',z.campaign_id,z.campaign_sha,NULL::text),('experiment_definitions',z.experiment_id,z.experiment_sha,NULL::text)) v(kind,id,digest,producer);
 IF source IS DISTINCT FROM w->>'source_version_sha' OR digests IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(p->'provider'->'evidence_sha256') x) THEN RETURN false;END IF;
 BEGIN
 INSERT INTO snapshot_v1.manifest_a14_late_source(tenant_id,subject,request_key,job_id,owner_actor,descriptor_sha,execution_plan_sha,source_sha,source_job,source_generation,aggregate_sha,campaign_receipt,experiment_receipt)
 VALUES(t,s,k,j,actor.actor,encode(sha256(convert_to(base::text,'UTF8')),'hex'),encode(sha256(convert_to(p::text,'UTF8')),'hex'),source,handoff.source_job,handoff.source_generation,z.aggregate_digest,z.campaign_id,z.experiment_id) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 IF NOT snapshot_v1.approve_manifest_a14_plan(s,k,j,p) THEN RAISE EXCEPTION 'A14 independent plan unavailable' USING ERRCODE='P0001';END IF;
 RETURN true;
 EXCEPTION WHEN raise_exception THEN RETURN false;END;
EXCEPTION WHEN data_exception THEN RETURN false;
END;$f$;
CREATE FUNCTION snapshot_v1.revoke_manifest_a14_late_source(s text,k text,j text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',actor.tenant_id,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.late_a14_job',j,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||actor.tenant_id,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(actor.tenant_id,s,k,j,actor.actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_late_source_revoked(tenant_id,subject,request_key,job_id) VALUES(actor.tenant_id,s,k,j) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_late_marker(text,text,text),snapshot_v1.manifest_a14_late_descriptor(text,text,text,text,jsonb),snapshot_v1.manifest_a14_late_plan_fence(),snapshot_v1.approve_manifest_a14_late_plan(text,text,text,jsonb,jsonb),snapshot_v1.revoke_manifest_a14_late_source(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_a14_late_plan(text,text,text,jsonb,jsonb),snapshot_v1.revoke_manifest_a14_late_source(text,text,text) TO customer_strategy_limit_admin;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_openai_config(t text,s text,k text,j text,w jsonb,g snapshot_v1.role_attempt_grant) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_a14_review_binding%ROWTYPE;r snapshot_v1.managed_openai_review_configuration%ROWTYPE;d jsonb;c jsonb;ma snapshot_v1.customer_strategy_manifest%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a14_gate','a14_hold_writer','role_attempt_runtime')
 OR w->>'provider' IS DISTINCT FROM 'openai' OR g.model IS DISTINCT FROM w->>'model' OR g.model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%'
 OR (g.tenant_id,g.subject,g.job_id,g.role) IS DISTINCT FROM (t,s,j,'A14'::text)
 OR (g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.reserved_microusd IS NULL)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger tr JOIN pg_proc fn ON fn.oid=tr.tgfoid WHERE tr.tgrelid='snapshot_v1.managed_openai_review_config_revoked'::regclass AND tr.tgname='manifest_a13_openai_config_revocation_lock' AND tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0 AND fn.oid=to_regprocedure('snapshot_v1.manifest_a13_openai_config_revocation_lock()') AND fn.prosecdef AND pg_get_userbyid(fn.proowner)='snapshot_owner' AND encode(sha256(convert_to(fn.prosrc,'UTF8')),'hex')='eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1')
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('managed-openai-config:'||t||':'||(w->>'config_sha'),0))
 THEN RETURN NULL;END IF;
 SELECT * INTO ma FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR snapshot_v1.manifest_a14_late_descriptor(t,s,k,j,ma.envelope->'A14') IS DISTINCT FROM w THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.managed_openai_a14_review_binding x
 WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.stage,x.configuration_sha,x.source_sha,x.max_input_tokens,x.max_output_tokens,x.cap_micro)
 =(t,s,k,j,'A14',w->>'config_sha',w->>'source_version_sha',g.max_input_tokens,g.max_output_tokens,g.reserved_microusd);
 IF NOT FOUND OR b.reviewer_actor IN (ma.owner_actor,ma.operator_actor,s,g.worker_actor) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.openai_a14_reviewer',b.reviewer_actor,true);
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

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_a14_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;cfg jsonb;proof jsonb;provider jsonb;stop bigint;n bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_a14_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR p IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)')::oid])) AND has_function_privilege(session_user,f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_a14_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key,b.job_id) IS DISTINCT FROM (t,s,k,j) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a14_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR snapshot_v1.manifest_a14_late_descriptor(t,s,k,j,m.envelope->'A14') IS DISTINCT FROM w OR w->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR w->>'model' LIKE 'gpt-fixture%'
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan o WHERE (o.tenant_id,o.subject,o.request_key,o.job_id,o.owner_actor,o.execution_plan)=(t,s,k,j,m.owner_actor,p)) OR jsonb_typeof(p)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(p))<>2
 OR jsonb_typeof(p->'grant')<>'object' OR jsonb_typeof(p->'provider')<>'object' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.policy_version,g.model,g.route,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed,g.reservation_generation)
 IS DISTINCT FROM (t,s,j,1::bigint,'A14'::text,'marketing-analytics'::text,'w10-v1'::text,'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'::text,'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'::text,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'::text,'role-artifact-v2'::text,w->>'model','gpt-primary'::text,false,true,true,true,1::bigint)
 OR g.worker_actor IS NULL OR g.scope_grant_id IS NULL OR g.scope_generation IS NULL OR g.scope_generation<1 OR g.reservation_id IS NULL OR g.idempotency_key IS NULL
 OR g.role_job_sha256 IS NULL OR g.authority_sha256 IS NULL OR g.role_job_sha256!~'^[a-f0-9]{64}$' OR g.authority_sha256!~'^[a-f0-9]{64}$'
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<10000 OR g.reserved_microusd%10000<>0 OR g.reserved_microusd>(w->>'cap_micro')::bigint
 OR g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.max_input_tokens NOT BETWEEN 1 AND 100000 OR g.max_output_tokens NOT BETWEEN 1 AND 4096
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
 cfg:=snapshot_v1.manifest_a14_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state,y.request_key)=(t,s,k,'A13','ACCEPTED',job.predecessor)) THEN RETURN false;END IF;
 -- Current source proof deliberately belongs to canonical holder, not this gate.
 IF jsonb_array_length(provider->'evidence_sha256')<>3 OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(provider->'evidence_sha256') v WHERE v !~ '^[a-f0-9]{64}$') OR (SELECT count(DISTINCT v) FROM jsonb_array_elements_text(provider->'evidence_sha256') v)<>3 THEN RETURN false;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=floor(extract(epoch FROM least(m.expires_at,q.expires_at,l.valid_until,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint;
 IF g.lease_until IS NULL OR g.grant_expires_at IS NULL OR g.reservation_expires_at IS NULL OR g.lease_until<=n OR g.lease_until>n+60 OR g.lease_until>least(g.grant_expires_at,g.reservation_expires_at)
 OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>stop OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=n THEN RETURN false;END IF;
 RETURN true;
END;$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_hold_binding_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a14_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;proof text;digests text[];src_expiry bigint;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;plan_key text;queue_until timestamptz;config_until timestamptz;job_until timestamptz;cfg jsonb;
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
 w:=snapshot_v1.manifest_a14_late_descriptor(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,m.envelope->'A14');IF w IS NULL THEN RAISE EXCEPTION 'A14 late refinement unavailable' USING ERRCODE='42501';END IF;
 -- Existing canonical holder locks this vault row by ref; bind exact current generation too.
 PERFORM 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 hold credential generation changed' USING ERRCODE='42501';END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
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
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.generation=(w->>'credential_generation')::bigint AND x.key_ref=w->>'credential_ref')

 THEN RAISE EXCEPTION 'manifest A14 hold authority changed' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,(SELECT plan_row.execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a14_plan plan_row WHERE (plan_row.tenant_id,plan_row.subject,plan_row.request_key,plan_row.job_id)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id)));
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 preparation receipt missing' USING ERRCODE='42501';END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 cfg:=snapshot_v1.manifest_a14_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g);
 IF cfg IS NULL THEN RAISE EXCEPTION 'manifest A14 hold configuration changed' USING ERRCODE='42501';END IF;
 config_until:=to_timestamp((cfg->>'expires_at')::bigint);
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

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_derive_at_hold() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;prep snapshot_v1.customer_strategy_manifest_a14_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;w jsonb;provider jsonb;cfg jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;
BEGIN
 IF session_user<>'a14_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN RETURN NEW;END IF;
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() THEN RAISE EXCEPTION 'manifest A14 derivation prerequisite changed' USING ERRCODE='42501';END IF;
 -- The two pinned-scope BEFORE guards have just secured exact current plan, source seal, form2 credential and tenant policy. Existing reserve has actually written HELD, and binding is now present for canonical issuer guards.
 SELECT * INTO prep FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(plan.tenant_id,plan.subject,plan.request_key,plan.job_id,plan.execution_plan_sha,plan.execution_plan);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 derivation prepared proof missing' USING ERRCODE='42501';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(plan.tenant_id,plan.subject,plan.request_key,plan.owner_actor);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 derivation owner manifest missing' USING ERRCODE='42501';END IF;
 w:=snapshot_v1.manifest_a14_late_descriptor(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,m.envelope->'A14');IF w IS NULL THEN RAISE EXCEPTION 'A14 late refinement unavailable' USING ERRCODE='42501';END IF;g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,prep.execution_plan->'grant');provider:=prep.execution_plan->'provider';
 SELECT * INTO h FROM snapshot_v1.a14_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.model,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed) IS DISTINCT FROM (NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,'A14'::text,w->>'model',false,true,true,true)
 OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 THEN RAISE EXCEPTION 'manifest A14 derivation bound hold mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(NEW.tenant_id,NEW.reservation_id) FOR SHARE;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RAISE EXCEPTION 'manifest A14 derivation current hold mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(NEW.tenant_id,NEW.reservation_id) FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RAISE EXCEPTION 'manifest A14 derivation not HELD' USING ERRCODE='42501';END IF;
 cfg:=snapshot_v1.manifest_a14_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'manifest A14 OpenAI review changed' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.manifest_a14_derived_job',NEW.job_id,true);
 INSERT INTO snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,worker_actor,lease_generation,role,skill,version,skill_sha256,envelope_sha256,manifest_sha256,role_job_sha256,authority_sha256,policy_version,scope_grant_id,scope_generation,reservation_id,reservation_generation,reserved_microusd,model,route,idempotency_key,deadline,lease_until,grant_expires_at,reservation_expires_at,max_input_tokens,max_output_tokens,fixture_only,active,kill_switch_clear,inputs_reviewed)
 VALUES(g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.role_job_sha256,g.authority_sha256,g.policy_version,g.scope_grant_id,g.scope_generation,g.reservation_id,g.reservation_generation,g.reserved_microusd,g.model,g.route,g.idempotency_key,g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,g.max_input_tokens,g.max_output_tokens,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed);
 INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
 VALUES(NEW.tenant_id,NEW.subject,NEW.job_id,1,g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until));
 RETURN NEW;
END;$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg jsonb;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof text;digests text[];
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A14'));
 END IF;
 PERFORM set_config('smarton.manifest_a14_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,plan.request_key,plan.owner_actor);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RETURN false;END IF;
 w:=snapshot_v1.manifest_a14_late_descriptor(t,s,plan.request_key,j,m.envelope->'A14');IF w IS NULL THEN RETURN false;END IF;g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A14'::text) OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A14')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A14')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,plan.request_key,'A13','ACCEPTED')) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a14_openai_config(t,s,plan.request_key,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,to_timestamp((cfg->>'expires_at')::bigint))))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A14',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'openai'::text) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen)) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a14_hold_approval a JOIN snapshot_v1.a14_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 -- Same canonical source verifier and locks with its original runtime session identity; do not reimplement canonical history/lineage/result consent.
 src_expiry:=snapshot_v1.a14_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(x.source_kind,x.receipt_id,x.digest,x.producer_id) ORDER BY x.source_kind)::text,'UTF8')),'hex'),array_agg(x.digest ORDER BY x.digest)
 INTO proof,digests FROM snapshot_v1.a14_worker_source_rows(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) x;
 IF cardinality(digests) IS DISTINCT FROM 3 OR proof IS DISTINCT FROM w->>'source_version_sha' OR digests IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 RETURN snapshot_v1.manifest_a14_runtime_form2_current(t,s,j,gen,g.reservation_id);
END;$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a14_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A14 current attempt authority changed' USING ERRCODE='42501';END IF;
 IF session_user='role_attempt_runtime' AND NEW.state='PRESEND' THEN
  PERFORM set_config('smarton.late_a14_job',NEW.job_id,true);
  IF EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN RAISE EXCEPTION 'A14 late source PRESEND remains held' USING ERRCODE='42501';END IF;
 END IF;
 RETURN NEW;
END;$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_derivation_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.customer_strategy_manifest_a14_plan'::regclass AND x.tgname='manifest_a14_late_plan_fence' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_a14_late_plan_fence()') AND x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0) AND count(*)=21 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a14_%' AND a.grantee<>x.proowner)))),false)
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
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','c3348e7b6eeb6d5f3284ecd4bbe103e66bfddb0f348cd3c2d3541322d7a39d2f',false),
 ('snapshot_v1.manifest_a14_attempt_fence()','35e04d366f63582dd0daf10925fb47c5b9513002819fa210626c9e54c8a07505',true),
 ('snapshot_v1.manifest_a14_late_plan_fence()','00b6434feb7ec709f680e491ff911c9bb1abd9b04ea807a6183433871e7dc3ab',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() THEN RAISE EXCEPTION 'A14 late exact fences differ';END IF;END $p$;
COMMIT;
