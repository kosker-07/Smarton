-- OPENAI-ONLY FRESH REVIEW PROFILE; mutually exclusive with original pinned DeepSeek overlay.
-- A13 isolated exact-plan derivation: separate stage owner/gate logins, no source or result consent creation,
-- no normal provider dispatch, no actual role creation. Existing owner immutable manifest must exist.
-- Only current authorized GA4 aggregate has independently verified source provenance here.
-- The other two A13 evidence digests (metric definitions and matching currency/period) are
-- owner-committed exact bytes; this proposal does not independently certify their source provenance.
-- No full three-source acceptance or automatic handover; send remains fenced.
BEGIN;
DO $pre$ BEGIN
 IF (SELECT count(*) FROM pg_roles r WHERE rolname IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner') AND NOT has_schema_privilege(r.rolname,'snapshot_v1','USAGE') AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>2
 OR to_regclass('snapshot_v1.managed_openai_review_binding') IS NULL OR to_regclass('snapshot_v1.ga4_live_setup_proof') IS NULL THEN RAISE EXCEPTION 'A13 gate prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.customer_strategy_manifest_a13_binding(
 gate_login name PRIMARY KEY CHECK(gate_login IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner')),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,actor snapshot_v1.label NOT NULL,
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a13_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a13_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a13_binding FROM PUBLIC;
CREATE POLICY manifest_a13_binding_read ON snapshot_v1.customer_strategy_manifest_a13_binding FOR SELECT TO snapshot_owner USING(session_user=gate_login OR session_user='snapshot_owner');
CREATE POLICY manifest_a13_binding_add ON snapshot_v1.customer_strategy_manifest_a13_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE TABLE snapshot_v1.customer_strategy_manifest_a13_plan(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a13_plan ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a13_plan FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a13_plan FROM PUBLIC;
CREATE POLICY manifest_a13_plan_read ON snapshot_v1.customer_strategy_manifest_a13_plan FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','a13_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a13_plan_add ON snapshot_v1.customer_strategy_manifest_a13_plan FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a13_owner' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a13_job',true),''));
CREATE TABLE snapshot_v1.customer_strategy_manifest_a13_prepared(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,prepared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a13_prepared ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a13_prepared FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a13_prepared FROM PUBLIC;
CREATE POLICY manifest_a13_prepared_read ON snapshot_v1.customer_strategy_manifest_a13_prepared FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a13_gate','a13_hold_writer') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a13_prepared_add ON snapshot_v1.customer_strategy_manifest_a13_prepared FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a13_gate' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a13_job',true),''));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','membership','queue_grant','customer_strategy_limit','queue_job','customer_api_vault','budget','a13_provider_consent','a13_consent_revocation','a13_hold_approval','a13_hold_binding','role_attempt_grant','production_provider_approval','reservation','outbox','ga4_live_observation','ga4_live_ok','ga4_live_binding','connector_grant','ga4_live_request_form','ga4_live_setup_proof','ga4_live_credential'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_a13_gate'',''customer_strategy_manifest_a13_owner'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a13_hold_approval','role_attempt_grant','production_provider_approval'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_manifest_a13_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.manifest_a13_job'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','customer_api_vault','budget','reservation','outbox','ga4_live_binding','connector_grant','ga4_live_credential'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_a13_gate'',''customer_strategy_manifest_a13_owner'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['owner_monthly_spend_policy','tenant_model_allocation'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_global_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_a13_gate'',''customer_strategy_manifest_a13_owner''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof','ga4_live_credential'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_holder_proof ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''a13_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),''''))',tab);
 END LOOP;
END $pol$;
CREATE POLICY manifest_a13_global_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner')) WITH CHECK(false);
CREATE POLICY manifest_a13_holder_vault_lock ON snapshot_v1.customer_api_vault FOR UPDATE TO snapshot_owner USING(session_user='a13_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a13_holder_credential_lock ON snapshot_v1.ga4_live_credential FOR UPDATE TO snapshot_owner USING(session_user='a13_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a13_use ON snapshot_v1.customer_strategy_manifest_used FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a13_gate' AND stage='A13' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));

-- Exact provider-specific current reviewed configuration, bound to the A13 plan.
-- No direct grants; same config revocation lock used by independent offline revoke.
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['managed_openai_review_configuration','managed_openai_review_config_revoked','managed_openai_review_binding'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_openai_registry_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_a13_gate'',''customer_strategy_manifest_a13_owner'',''a13_hold_writer'',''role_attempt_runtime'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a13_openai_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('a13_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_a13_reviewer',true),''));
CREATE POLICY manifest_a13_openai_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('a13_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_a13_reviewer',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a13_openai_vault_read ON snapshot_v1.customer_api_vault FOR SELECT TO snapshot_owner USING(session_user IN ('a13_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),''));
CREATE POLICY manifest_a13_openai_vault_lock ON snapshot_v1.customer_api_vault FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a13_openai_config_revocation_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('managed-openai-config:'||NEW.tenant_id||':'||NEW.configuration_sha,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_openai_config_revocation_lock() FROM PUBLIC;
CREATE TRIGGER manifest_a13_openai_config_revocation_lock BEFORE INSERT ON snapshot_v1.managed_openai_review_config_revoked FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a13_openai_config_revocation_lock();
CREATE FUNCTION snapshot_v1.manifest_a13_openai_config(t text,s text,k text,j text,w jsonb,g snapshot_v1.role_attempt_grant) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_review_binding%ROWTYPE;r snapshot_v1.managed_openai_review_configuration%ROWTYPE;d jsonb;c jsonb;ma snapshot_v1.customer_strategy_manifest%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','a13_hold_writer','role_attempt_runtime')
 OR w->>'provider' IS DISTINCT FROM 'openai' OR g.model IS DISTINCT FROM w->>'model' OR g.model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%'
 OR (g.tenant_id,g.subject,g.job_id,g.role) IS DISTINCT FROM (t,s,j,'A13'::text)
 OR (g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.reserved_microusd IS NULL)
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('managed-openai-config:'||t||':'||(w->>'config_sha'),0))
 THEN RETURN NULL;END IF;
 SELECT * INTO ma FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR ma.envelope->'A13' IS DISTINCT FROM w THEN RETURN NULL;END IF;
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
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.manifest_a13_source_proof(t text,s text,j text,g snapshot_v1.role_attempt_grant) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c snapshot_v1.a13_provider_consent%ROWTYPE;o snapshot_v1.ga4_live_observation%ROWTYPE;b snapshot_v1.ga4_live_binding%ROWTYPE;
 x snapshot_v1.connector_grant%ROWTYPE;f snapshot_v1.ga4_live_request_form%ROWTYPE;p snapshot_v1.ga4_live_setup_proof%ROWTYPE;v snapshot_v1.ga4_live_credential%ROWTYPE;stop bigint;n bigint;normalized text;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','a13_hold_writer') THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) THEN RETURN NULL;END IF;
 SELECT * INTO c FROM snapshot_v1.a13_provider_consent z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,1);
 IF NOT FOUND OR (c.worker_actor,c.scope_grant_id,c.scope_generation,c.job_sha256,c.provider) IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,'openai'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,1)) THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(jsonb_build_array('smarton-ga4-v1',t,s,c.ga4_account)::text,0)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.connector_subject',s,true);
 SELECT z.* INTO o FROM snapshot_v1.ga4_live_observation z JOIN snapshot_v1.ga4_live_ok k USING(tenant_id,subject,receipt_sha256)
 WHERE (z.tenant_id,z.subject,z.account,z.receipt_sha256)=(t,s,c.ga4_account,c.ga4_receipt_sha256) AND k.decision='OK';
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding z WHERE (z.tenant_id,z.subject,z.account,z.grant_generation,z.binding_generation,z.binding_sha256)=(t,s,o.account,o.grant_generation,o.binding_generation,o.binding_sha256) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT b.active OR (b.property_id,b.stream_id) IS DISTINCT FROM (c.ga4_property_id,c.ga4_stream_id) THEN RETURN NULL;END IF;
 SELECT * INTO x FROM snapshot_v1.connector_grant z WHERE (z.tenant_id,z.subject,z.source,z.account,z.generation)=(t,s,'ga4_firebase',o.account,o.grant_generation) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT x.active OR x.scope<>'property:read:sessions'
 OR x.generation IS DISTINCT FROM (SELECT max(z.generation) FROM snapshot_v1.connector_grant z WHERE (z.tenant_id,z.subject,z.source,z.account)=(t,s,'ga4_firebase',o.account))
 OR b.binding_generation IS DISTINCT FROM (SELECT max(z.binding_generation) FROM snapshot_v1.ga4_live_binding z WHERE (z.tenant_id,z.subject,z.account,z.grant_generation)=(t,s,o.account,o.grant_generation)) THEN RETURN NULL;END IF;
 SELECT * INTO f FROM snapshot_v1.ga4_live_request_form z WHERE (z.tenant_id,z.subject,z.receipt_sha256)=(t,s,o.receipt_sha256);
 IF NOT FOUND OR f.form<>2 THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.ga4_live_setup_proof z WHERE (z.tenant_id,z.subject,z.receipt_sha256)=(t,s,o.receipt_sha256);
 IF NOT FOUND OR p.observed_at>o.as_of OR p.observed_at<o.as_of-120 OR p.request_sha256 IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RETURN NULL;END IF;
 SELECT * INTO v FROM snapshot_v1.ga4_live_credential z WHERE (z.tenant_id,z.subject,z.account,z.grant_generation,z.binding_generation)=(t,s,o.account,o.grant_generation,o.binding_generation) ORDER BY z.credential_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT v.active OR (v.credential_generation,v.credential_sha256,v.property_id,v.stream_id) IS DISTINCT FROM (f.credential_generation,f.credential_sha256,b.property_id,b.stream_id) THEN RETURN NULL;END IF;
 IF o.receipt_sha256 IS DISTINCT FROM sha256(convert_to(jsonb_build_array('ga4-stream-proven-1',t,s,o.account,o.grant_generation,o.binding_generation,encode(o.binding_sha256,'hex'),b.property_id,b.stream_id,b.platform,encode(o.request_sha256,'hex'),encode(o.response_sha256,'hex'),to_char(o.day,'YYYY-MM-DD'),o.as_of,o.total,encode(f.credential_sha256,'hex'),f.credential_generation,encode(p.request_sha256,'hex'),encode(p.response_sha256,'hex'),p.observed_at,'OK')::text,'UTF8')) THEN RETURN NULL;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=least(c.consent_until,floor(extract(epoch FROM b.expires_at))::bigint,floor(x.expires_at)::bigint,o.as_of+172800,floor(extract(epoch FROM v.expires_at))::bigint);
 IF o.as_of>n OR stop<=n THEN RETURN NULL;END IF;
 normalized:=format('{"asOf":"%s","day":"%s","provider":"GA4 Data API","quality":"observed_not_final","receiptSha":"%s","sessions":%s}',to_char(to_timestamp(o.as_of) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),to_char(o.day,'YYYY-MM-DD'),encode(o.receipt_sha256,'hex'),o.total);
 RETURN jsonb_build_object('sha',encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(o),to_jsonb(b),to_jsonb(x),to_jsonb(f),to_jsonb(p),to_jsonb(v))::text,'UTF8')),'hex'),'digest',encode(sha256(convert_to(normalized,'UTF8')),'hex'),'expires',stop);
END;$f$;
CREATE FUNCTION snapshot_v1.manifest_a13_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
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
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a13_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR b.actor IS DISTINCT FROM (CASE session_user WHEN 'customer_strategy_manifest_a13_owner' THEN m.owner_actor ELSE m.operator_actor END) OR m.envelope->'A13' IS DISTINCT FROM w OR w->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR w->>'model' LIKE 'gpt-fixture%'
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
CREATE FUNCTION snapshot_v1.approve_manifest_a13_plan(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'customer_strategy_manifest_a13_owner' OR NOT snapshot_v1.manifest_a13_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_a13_plan(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan)
 VALUES(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.prepare_manifest_a13(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;plan_hash text;
BEGIN
 IF session_user<>'customer_strategy_manifest_a13_gate' OR NOT snapshot_v1.manifest_a13_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');
 plan_hash:=encode(sha256(convert_to(p::text,'UTF8')),'hex');
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,k,j,plan_hash,p)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR g.reserved_microusd+coalesce((SELECT sum(x.cap_micro) FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)),0)>m.total_cap_micro THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_used VALUES(t,s,k,'A13',clock_timestamp(),g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.manifest_a13_job',j,true);PERFORM set_config('smarton.tenant',t,true);
 INSERT INTO snapshot_v1.a13_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until)
 VALUES(t,s,j,g.worker_actor,1,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd/10000,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until);
 INSERT INTO snapshot_v1.customer_strategy_manifest_a13_prepared(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan) VALUES(t,s,k,j,plan_hash,p);
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.derive_manifest_a13(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;h snapshot_v1.a13_hold_approval%ROWTYPE;provider jsonb;cfg jsonb;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_manifest_a13_gate' OR NOT snapshot_v1.manifest_a13_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,k,'A13',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a13_hold_approval a JOIN snapshot_v1.a13_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,1);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 -- Canonical budget lock key; try-lock to avoid a tenant/reservation lock cycle with the holder's in-progress transaction.
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.reserved_microusd/10000) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.budget b WHERE (b.tenant_id,b.kind,b.period_start,b.currency)=(t,'operating',r.period_start,'USD') AND b.held>=r.amount) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,1)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,worker_actor,lease_generation,role,skill,version,skill_sha256,envelope_sha256,manifest_sha256,role_job_sha256,authority_sha256,policy_version,scope_grant_id,scope_generation,reservation_id,reservation_generation,reserved_microusd,model,route,idempotency_key,deadline,lease_until,grant_expires_at,reservation_expires_at,max_input_tokens,max_output_tokens,fixture_only,active,kill_switch_clear,inputs_reviewed)
 VALUES(g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.role_job_sha256,g.authority_sha256,g.policy_version,g.scope_grant_id,g.scope_generation,g.reservation_id,g.reservation_generation,g.reserved_microusd,g.model,g.route,g.idempotency_key,g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,g.max_input_tokens,g.max_output_tokens,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed);
 cfg:=snapshot_v1.manifest_a13_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed';END IF;
 INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at,provider)
 VALUES(t,s,j,1,g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until),'openai');
 RETURN true;
END;$f$;
-- Existing A13 holder remains the only budget mutation path. A revoked/ended manifest must roll back its attempted hold binding
-- in the same transaction as budget_apply (including the reservation and outbox), rather than leave money held.
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_holder_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''a13_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a13_holder_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='a13_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a13_hold_binding_fence() RETURNS trigger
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
 w:=m.envelope->'A13';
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
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_hold_binding_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a13_hold_binding_fence BEFORE INSERT ON snapshot_v1.a13_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a13_hold_binding_fence();
-- Even with exact derived authority, no autonomous provider send may occur in this proposal.
CREATE FUNCTION snapshot_v1.manifest_a13_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
 WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A13'))
 THEN RAISE EXCEPTION 'manifest A13 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE POLICY manifest_a13_dispatch_check ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE TRIGGER manifest_a13_dispatch_stopped BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a13_dispatch_stopped();
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_source_proof(text,text,text,snapshot_v1.role_attempt_grant),snapshot_v1.manifest_a13_plan_current(text,text,text,text,jsonb,jsonb),snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb),snapshot_v1.prepare_manifest_a13(text,text,text,text,jsonb,jsonb),snapshot_v1.derive_manifest_a13(text,text,text,text,jsonb,jsonb),snapshot_v1.manifest_a13_dispatch_stopped() FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_manifest_a13_owner,customer_strategy_manifest_a13_gate;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb) TO customer_strategy_manifest_a13_owner;
GRANT EXECUTE ON FUNCTION snapshot_v1.prepare_manifest_a13(text,text,text,text,jsonb,jsonb),snapshot_v1.derive_manifest_a13(text,text,text,text,jsonb,jsonb) TO customer_strategy_manifest_a13_gate;
COMMIT;
