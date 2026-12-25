-- OPENAI fresh alternate A01 profile, co-install after verified A13 alternate config lock.
-- Separate A01 derivation proposal. Default-off unless the single owner envelope commits an exact A01 plan hash.
-- No broad issuer login, source minting, or capability to register a provider configuration.
-- Provider send remains explicitly disabled for auto-derived rows pending a separate complete send-time guard.
BEGIN;
DO $pre$ BEGIN IF to_regclass('snapshot_v1.managed_openai_review_configuration') IS NULL OR to_regprocedure('snapshot_v1.manifest_a13_openai_config_revocation_lock()') IS NULL THEN RAISE EXCEPTION 'OpenAI A13 shared registry/revocation prerequisite';END IF;END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
-- A durable prepare receipt is created atomically with the canonical hold approval.
-- A generic metadata admission receipt alone cannot authorize a hold, nor a later provider grant.
CREATE TABLE snapshot_v1.customer_strategy_manifest_a01_prepared(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,prepared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a01_prepared ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a01_prepared FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a01_prepared FROM PUBLIC;
CREATE POLICY manifest_a01_prepared_read ON snapshot_v1.customer_strategy_manifest_a01_prepared FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_gate','a01_hold_writer') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a01_prepared_add ON snapshot_v1.customer_strategy_manifest_a01_prepared FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_gate' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a01_job',true),''));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a01_public_approval','a01_public_snapshot','a01_public_revocation','a01_hold_approval','a01_hold_binding','role_attempt_grant','production_provider_approval','reservation','outbox'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_manifest_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a01_hold_approval','role_attempt_grant','production_provider_approval'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_manifest_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.manifest_a01_job'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['reservation','outbox'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_hold_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user=''customer_strategy_manifest_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
END $pol$;
-- Read existing independent approvals; mirror exact canonical kinds, freshness and same receipt advisory locks, not new approvals.

-- A13 retains its original single independent metadata reader binding. A01
-- has a distinct immutable offline stage-review row; no new runtime login.
CREATE TABLE snapshot_v1.managed_openai_a01_review_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A01'),reviewer_actor snapshot_v1.label NOT NULL,
 configuration_sha text NOT NULL,source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 max_input_tokens bigint NOT NULL CHECK(max_input_tokens BETWEEN 1 AND 100000),
 max_output_tokens bigint NOT NULL CHECK(max_output_tokens BETWEEN 1 AND 4096),
 cap_micro bigint NOT NULL CHECK(cap_micro BETWEEN 1 AND 99999999),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,configuration_sha) REFERENCES snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha),
 CHECK(reviewer_actor<>subject));
ALTER TABLE snapshot_v1.managed_openai_a01_review_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.managed_openai_a01_review_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.managed_openai_a01_review_binding FROM PUBLIC;
CREATE POLICY openai_a01_review_offline_binding ON snapshot_v1.managed_openai_a01_review_binding FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.openai_meta_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_meta_subject',true),'') AND request_key=nullif(current_setting('smarton.openai_meta_request',true),''));
-- Exact provider-specific current reviewed configuration, bound to the A01 plan.
-- No direct grants; same config revocation lock used by independent offline revoke.
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['managed_openai_review_configuration','managed_openai_review_config_revoked','managed_openai_a01_review_binding'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_openai_registry_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_gate'',''a01_hold_writer'',''role_attempt_runtime'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a01_openai_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_gate','a01_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_a01_reviewer',true),''));
CREATE POLICY manifest_a01_openai_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_gate','a01_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_a01_reviewer',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a01_openai_vault_read ON snapshot_v1.customer_api_vault FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_gate','a01_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),''));
CREATE POLICY manifest_a01_openai_vault_lock ON snapshot_v1.customer_api_vault FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_gate','a01_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a01_openai_config(t text,s text,k text,j text,w jsonb,g snapshot_v1.role_attempt_grant) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_a01_review_binding%ROWTYPE;r snapshot_v1.managed_openai_review_configuration%ROWTYPE;d jsonb;c jsonb;ma snapshot_v1.customer_strategy_manifest%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_gate','a01_hold_writer','role_attempt_runtime')
 OR w->>'provider' IS DISTINCT FROM 'openai' OR g.model IS DISTINCT FROM w->>'model' OR g.model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%'
 OR (g.tenant_id,g.subject,g.job_id,g.role) IS DISTINCT FROM (t,s,j,'A01'::text)
 OR (g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.reserved_microusd IS NULL)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger tr JOIN pg_proc fn ON fn.oid=tr.tgfoid WHERE tr.tgrelid='snapshot_v1.managed_openai_review_config_revoked'::regclass AND tr.tgname='manifest_a13_openai_config_revocation_lock' AND tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0 AND fn.oid=to_regprocedure('snapshot_v1.manifest_a13_openai_config_revocation_lock()') AND fn.prosecdef AND pg_get_userbyid(fn.proowner)='snapshot_owner' AND encode(sha256(convert_to(fn.prosrc,'UTF8')),'hex')='eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1')
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('managed-openai-config:'||t||':'||(w->>'config_sha'),0))
 THEN RETURN NULL;END IF;
 SELECT * INTO ma FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR ma.envelope->'A01' IS DISTINCT FROM w THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.managed_openai_a01_review_binding x
 WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.stage,x.configuration_sha,x.source_sha,x.max_input_tokens,x.max_output_tokens,x.cap_micro)
 =(t,s,k,j,'A01',w->>'config_sha',w->>'source_version_sha',g.max_input_tokens,g.max_output_tokens,g.reserved_microusd);
 IF NOT FOUND OR b.reviewer_actor IN (ma.owner_actor,ma.operator_actor,s,g.worker_actor) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.openai_a01_reviewer',b.reviewer_actor,true);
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
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant) FROM PUBLIC;


CREATE FUNCTION snapshot_v1.manifest_a01_source_proof(t text,s text,j text,g snapshot_v1.role_attempt_grant) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.a01_public_approval%ROWTYPE;v snapshot_v1.a01_public_snapshot%ROWTYPE;ids text[];rid text;seen text[]:=ARRAY[]::text[];
 rows_value jsonb:='[]'::jsonb;digests jsonb:='[]'::jsonb;captured bigint;n bigint;stop bigint:=253402300799;
BEGIN
 IF session_user<>'customer_strategy_manifest_gate' THEN RETURN NULL;END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a01_public_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,1);
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL;END IF;
 FOREACH rid IN ARRAY ids LOOP
  PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
  SELECT * INTO a FROM snapshot_v1.a01_public_approval x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid);
  IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
   IS DISTINCT FROM (j,g.worker_actor,1::bigint,g.scope_grant_id,g.scope_generation,g.role_job_sha256,'openai'::text)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid)) THEN RETURN NULL;END IF;
  SELECT * INTO v FROM snapshot_v1.a01_public_snapshot x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid);
  IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 OR a.kind=ANY(seen) THEN RETURN NULL;END IF;
  captured:=(convert_from(v.content,'UTF8')::jsonb->>'capturedAtUtcEpoch')::bigint;
  n:=floor(extract(epoch FROM clock_timestamp()));
  IF captured IS NULL OR captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN NULL;END IF;
  stop:=least(stop,a.consent_until,captured+604800);seen:=array_append(seen,a.kind);
  rows_value:=rows_value||jsonb_build_array(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at));
  digests:=digests||to_jsonb(a.normalized_sha256);
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(seen) AND 'lawful_ad_library_observations'=ANY(seen)) OR stop<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('sha',encode(sha256(convert_to(rows_value::text,'UTF8')),'hex'),'digests',digests,'expires',stop);
END;$f$;
-- No source approval, worker enrollment, or configuration writes occur. All dynamic plan fields are owner-committed, then independently checked.
CREATE FUNCTION snapshot_v1.manifest_a01_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_gate_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;cfg jsonb;proof jsonb;provider jsonb;stop bigint;n bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR p IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)')::oid,to_regprocedure('snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb)')::oid,to_regprocedure('snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb)')::oid])) AND has_function_privilege(session_user,f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_gate_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key) IS DISTINCT FROM (t,s,k) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a01_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.envelope->'A01' IS DISTINCT FROM w OR w->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR w->>'model' LIKE 'gpt-fixture%'
 OR coalesce(w->>'execution_plan_sha','') IS DISTINCT FROM encode(sha256(convert_to(p::text,'UTF8')),'hex') OR jsonb_typeof(p)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(p))<>2
 OR jsonb_typeof(p->'grant')<>'object' OR jsonb_typeof(p->'provider')<>'object' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.policy_version,g.model,g.route,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed,g.reservation_generation)
 IS DISTINCT FROM (t,s,j,1::bigint,'A01'::text,'marketing-competitor-profiling'::text,'w10-v1'::text,'29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2'::text,'e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853'::text,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'::text,'role-artifact-v2'::text,w->>'model','gpt-primary'::text,false,true,true,true,1::bigint)
 OR g.worker_actor IS NULL OR g.scope_grant_id IS NULL OR g.scope_generation IS NULL OR g.scope_generation<1 OR g.reservation_id IS NULL OR g.idempotency_key IS NULL
 OR g.role_job_sha256 IS NULL OR g.authority_sha256 IS NULL OR g.role_job_sha256!~'^[a-f0-9]{64}$' OR g.authority_sha256!~'^[a-f0-9]{64}$'
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<10000 OR g.reserved_microusd%10000<>0 OR g.reserved_microusd>(w->>'cap_micro')::bigint
 OR g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.max_input_tokens<1 OR g.max_output_tokens NOT BETWEEN 1 AND 4096 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>1048576
 OR g.max_input_tokens>100000
 OR (SELECT count(*) FROM jsonb_object_keys(provider))<>3 OR coalesce(provider->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(provider->>'payload_sha256','')!~'^[a-f0-9]{64}$' OR jsonb_typeof(provider->'evidence_sha256')<>'array' THEN RETURN false;END IF;
 -- Same independently enrolled principal/member/grant locks and common tenant policy lock as metadata admission.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A01')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A01')))<>4 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,'A01')) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a01_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 proof:=snapshot_v1.manifest_a01_source_proof(t,s,j,g);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha'
 OR (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(proof->'digests') x) IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=least(floor(extract(epoch FROM least(m.expires_at,q.expires_at,l.valid_until,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint,(proof->>'expires')::bigint);
 IF g.lease_until IS NULL OR g.grant_expires_at IS NULL OR g.reservation_expires_at IS NULL OR g.lease_until<=n OR g.lease_until>n+60 OR g.lease_until>least(g.grant_expires_at,g.reservation_expires_at)
 OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>stop OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=n THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.prepare_manifest_a01(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.manifest_a01_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');
 IF NOT snapshot_v1.admit_customer_strategy_manifest_stage(t,s,k,j,'A01',w,g.reserved_microusd) THEN RETURN false;END IF;
 PERFORM set_config('smarton.manifest_a01_job',j,true);PERFORM set_config('smarton.tenant',t,true);
 INSERT INTO snapshot_v1.a01_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until)
 VALUES(t,s,j,g.worker_actor,1,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd/10000,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until);
 INSERT INTO snapshot_v1.customer_strategy_manifest_a01_prepared(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan) VALUES(t,s,k,j,w->>'execution_plan_sha',p);
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.derive_manifest_a01(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;h snapshot_v1.a01_hold_approval%ROWTYPE;provider jsonb;cfg jsonb;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.manifest_a01_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,k,j,w->>'execution_plan_sha',p))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,k,'A01',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a01_hold_approval a JOIN snapshot_v1.a01_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,1);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 -- Canonical budget lock key; try-lock to avoid a tenant/reservation lock cycle with the holder's in-progress transaction.
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.reserved_microusd/10000) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,1)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,worker_actor,lease_generation,role,skill,version,skill_sha256,envelope_sha256,manifest_sha256,role_job_sha256,authority_sha256,policy_version,scope_grant_id,scope_generation,reservation_id,reservation_generation,reserved_microusd,model,route,idempotency_key,deadline,lease_until,grant_expires_at,reservation_expires_at,max_input_tokens,max_output_tokens,fixture_only,active,kill_switch_clear,inputs_reviewed)
 VALUES(g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.role_job_sha256,g.authority_sha256,g.policy_version,g.scope_grant_id,g.scope_generation,g.reservation_id,g.reservation_generation,g.reserved_microusd,g.model,g.route,g.idempotency_key,g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,g.max_input_tokens,g.max_output_tokens,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed);
 cfg:=snapshot_v1.manifest_a01_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed';END IF;
 INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
 VALUES(t,s,j,1,g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until));
 RETURN true;
END;$f$;
-- Existing A01 holder remains the only budget mutation path. A revoked/ended manifest must roll back its attempted hold binding
-- in the same transaction as budget_apply (including the reservation and outbox), rather than leave money held.
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_holder_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''a01_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a01_holder_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='a01_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a01_hold_binding_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;h snapshot_v1.a01_hold_approval%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a01_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;
BEGIN
 IF session_user<>'a01_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 SELECT mm.* INTO m FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A01') AND mm.envelope->'A01'?'execution_plan_sha';
 IF NOT FOUND THEN RETURN NEW;END IF;
 -- Same shared policy lock as all owner revocations, version changes and manifest approval.
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||NEW.tenant_id,0)) THEN RAISE EXCEPTION 'manifest A01 hold policy busy' USING ERRCODE='42501';END IF;
 w:=m.envelope->'A01';
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;

 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=NEW.tenant_id ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,m.expires_at)<=clock_timestamp()
 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(NEW.tenant_id,NEW.subject,m.request_key)
 OR NOT snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.job_id)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')))<>3
 THEN RAISE EXCEPTION 'manifest A01 hold authority changed' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w->>'execution_plan_sha');
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A01 preparation receipt missing' USING ERRCODE='42501';END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 IF snapshot_v1.manifest_a01_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g) IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed' USING ERRCODE='42501'; END IF;
 SELECT * INTO h FROM snapshot_v1.a01_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 OR h.amount*10000>(w->>'cap_micro')::bigint OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used u WHERE
 (u.tenant_id,u.subject,u.request_key,u.stage,u.cap_micro)=(NEW.tenant_id,NEW.subject,m.request_key,'A01',h.amount*10000))
 THEN RAISE EXCEPTION 'manifest A01 hold receipt mismatch' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_hold_binding_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a01_hold_binding_fence BEFORE INSERT ON snapshot_v1.a01_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a01_hold_binding_fence();
-- Even with exact derived authority, no autonomous provider send may occur in this proposal.
CREATE FUNCTION snapshot_v1.manifest_a01_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A01') AND m.envelope->'A01'?'execution_plan_sha')
 THEN RAISE EXCEPTION 'manifest A01 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE POLICY manifest_a01_dispatch_check ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE TRIGGER manifest_a01_dispatch_stopped BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a01_dispatch_stopped();
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_source_proof(text,text,text,snapshot_v1.role_attempt_grant),snapshot_v1.manifest_a01_plan_current(text,text,text,text,jsonb,jsonb),snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb),snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb),snapshot_v1.manifest_a01_dispatch_stopped() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb),snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb) TO customer_strategy_manifest_gate;
COMMIT;
