-- Isolated OpenAI managed metadata review. NOT a provider or source permit.
-- Installer creates exactly one offline-bound metadata reader login; no new
-- provider/attempt/issuer/queue/hold/transport grants and no existing function changes.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_manifest') IS NULL
 OR to_regprocedure('snapshot_v1.customer_strategy_manifest_map_exact(text,text,text)') IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='customer_strategy_openai_metadata_reader'
 AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'OpenAI metadata review prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- The independent offline reviewer registers exact canonical bytes (same new
-- domain/version as openai_managed_preflight.py) + digest, not an API key.
CREATE TABLE snapshot_v1.managed_openai_review_configuration(
 tenant_id snapshot_v1.label NOT NULL,configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),
 config_body text NOT NULL CHECK(octet_length(config_body) BETWEEN 1 AND 4096),
 reviewed_by snapshot_v1.label NOT NULL,reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,configuration_sha),
 FOREIGN KEY(tenant_id,reviewed_by) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK(configuration_sha=encode(sha256(convert_to(config_body,'UTF8')),'hex')));
CREATE TABLE snapshot_v1.managed_openai_review_config_revoked(
 tenant_id snapshot_v1.label NOT NULL,configuration_sha text NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,configuration_sha),
 FOREIGN KEY(tenant_id,configuration_sha) REFERENCES snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha));
CREATE TABLE snapshot_v1.managed_openai_review_binding(
 reader_login name PRIMARY KEY CHECK(reader_login='customer_strategy_openai_metadata_reader'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14','GM')),
 reviewer_actor snapshot_v1.label NOT NULL,configuration_sha text NOT NULL,source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 max_input_tokens bigint NOT NULL CHECK(max_input_tokens BETWEEN 1 AND 100000),
 max_output_tokens bigint NOT NULL CHECK(max_output_tokens BETWEEN 1 AND 100000),
 cap_micro bigint NOT NULL CHECK(cap_micro BETWEEN 1 AND 99999999),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,configuration_sha) REFERENCES snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha),
 CHECK(reviewer_actor<>subject));
DO $rls$ DECLARE tab text;
 tenant_scope constant text:='tenant_id=nullif(current_setting(''smarton.openai_meta_tenant'',true),'''')';
 subject_scope constant text:=tenant_scope||' AND subject=nullif(current_setting(''smarton.openai_meta_subject'',true),'''')';
 run_scope constant text:=subject_scope||' AND request_key=nullif(current_setting(''smarton.openai_meta_request'',true),'''')';
 reader constant text:='session_user=''customer_strategy_openai_metadata_reader'' AND ';
 installer constant text:='session_user=''snapshot_owner'' AND ';
BEGIN
 FOREACH tab IN ARRAY ARRAY['managed_openai_review_configuration','managed_openai_review_config_revoked','managed_openai_review_binding'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 END LOOP;
 CREATE POLICY openai_review_binding_read ON snapshot_v1.managed_openai_review_binding FOR SELECT TO snapshot_owner
 USING(session_user=reader_login OR (session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.openai_meta_tenant',true),'')));
 EXECUTE format('CREATE POLICY openai_review_offline_binding ON snapshot_v1.managed_openai_review_binding FOR INSERT TO snapshot_owner WITH CHECK(%s)',installer||run_scope);
 FOREACH tab IN ARRAY ARRAY['managed_openai_review_configuration','managed_openai_review_config_revoked'] LOOP
  EXECUTE format('CREATE POLICY openai_review_registry_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING((%s OR %s) AND %s)',tab,'session_user=''snapshot_owner''','session_user=''customer_strategy_openai_metadata_reader''',tenant_scope);
  EXECUTE format('CREATE POLICY openai_review_registry_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',tab,installer||tenant_scope);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked','customer_strategy_end'] LOOP
  EXECUTE format('CREATE POLICY openai_review_scope ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,reader||run_scope);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','customer_strategy_limit','customer_api_vault'] LOOP
  EXECUTE format('CREATE POLICY openai_review_scope ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,reader||tenant_scope);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['queue_grant','queue_job'] LOOP
  EXECUTE format('CREATE POLICY openai_review_scope ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,reader||subject_scope);
 END LOOP;
END $rls$;
-- Explicit one bound metadata-only entrypoint. No caller-supplied tenant or
-- actor and no plaintext/ciphertext, model input, attempt, grant or hold output.
CREATE FUNCTION snapshot_v1.attest_managed_openai_review_metadata(
 expected_config text,expected_source text,expected_model text,
 expected_generation bigint,expected_input bigint,expected_output bigint,expected_cap bigint
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_review_binding%ROWTYPE;
 d jsonb;cfg jsonb;w jsonb;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 registry snapshot_v1.managed_openai_review_configuration%ROWTYPE;
 v_cap bigint;now_at timestamptz;
BEGIN
 IF session_user<>'customer_strategy_openai_metadata_reader'
 OR expected_config IS NULL OR expected_source IS NULL OR expected_model IS NULL
 OR expected_generation IS NULL OR expected_input IS NULL OR expected_output IS NULL OR expected_cap IS NULL
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members a WHERE a.member=r.oid OR a.roleid=r.oid))
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext')
 AND p.oid<>to_regprocedure('snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)')
 AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext')
 AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.managed_openai_review_binding x WHERE x.reader_login=session_user;
 IF NOT FOUND OR (b.configuration_sha,b.source_sha,b.max_input_tokens,b.max_output_tokens,b.cap_micro) IS DISTINCT FROM
 (expected_config,expected_source,expected_input,expected_output,expected_cap)
 THEN RETURN false; END IF;
 -- Scope from the pinned offline binding, never from caller session variables.
 PERFORM set_config('smarton.openai_meta_tenant',b.tenant_id,true);
 PERFORM set_config('smarton.openai_meta_subject',b.subject,true);
 PERFORM set_config('smarton.openai_meta_request',b.request_key,true);
 PERFORM set_config('smarton.run_tenant',b.tenant_id,true);
 PERFORM set_config('smarton.request_subject',b.subject,true);
 SELECT * INTO registry FROM snapshot_v1.managed_openai_review_configuration c
 WHERE (c.tenant_id,c.configuration_sha,c.reviewed_by)=(b.tenant_id,b.configuration_sha,b.reviewer_actor);
 IF NOT FOUND OR b.configuration_sha<>encode(sha256(convert_to(registry.config_body,'UTF8')),'hex')
 THEN RETURN false; END IF;
 d:=registry.config_body::jsonb; cfg:=d->'configuration';
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(d))<>2
 OR d->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(cfg) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(cfg))<>10
 OR NOT(cfg ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (cfg->>'tenant',cfg->>'provider',cfg->>'model') IS DISTINCT FROM (b.tenant_id::text,'openai'::text,expected_model)
 OR coalesce(cfg->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR cfg->>'model' LIKE 'gpt-fixture%'
 OR coalesce(cfg->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(cfg->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) k
 WHERE jsonb_typeof(cfg->k) IS DISTINCT FROM 'number' OR coalesce(cfg->>k,'')!~'^[1-9][0-9]{0,12}$')
 THEN RETURN false; END IF;
 IF (cfg->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647
 OR expected_input+expected_output>(cfg->>'context_tokens')::bigint
 OR (cfg->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000 OR expected_output>(cfg->>'max_output_tokens')::bigint
 OR (cfg->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR (cfg->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR ceil((expected_input::numeric*(cfg->>'input_rate_microusd_per_million')::numeric
 +expected_output::numeric*(cfg->>'output_rate_microusd_per_million')::numeric)/1000000)>expected_cap
 OR (cfg->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799
 THEN RETURN false; END IF;
 -- Single current snapshot for bound owner manifest, membership, vault identity
 -- and budget cap. No HELD reservation or active dispatch is created or claimed.
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x
 WHERE (x.tenant_id,x.subject,x.request_key)=(b.tenant_id,b.subject,b.request_key);
 IF NOT FOUND OR b.reviewer_actor IN (m.owner_actor,m.operator_actor,m.subject)
 OR NOT snapshot_v1.customer_strategy_manifest_valid(m.envelope,m.total_cap_micro)
 THEN RETURN false; END IF;
 w:=m.envelope->b.stage;
 IF (w->>'provider',w->>'model',w->>'config_sha',w->>'source_version_sha',
  (w->>'credential_generation')::bigint,w->>'purpose') IS DISTINCT FROM
 ('openai'::text,expected_model,expected_config,expected_source,expected_generation,'strategy-draft:'||b.stage)
 OR (w->>'cap_micro')::bigint<expected_cap OR m.total_cap_micro<expected_cap
 OR coalesce(w->>'credential_ref','')!~'^ref-[A-Za-z0-9_-]{1,90}$'
 THEN RETURN false; END IF;
 now_at:=clock_timestamp();
 RETURN EXISTS(
  SELECT 1 FROM snapshot_v1.customer_strategy_manifest mm
  JOIN snapshot_v1.customer_strategy_run r USING(tenant_id,subject,request_key)
  JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
  JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
  JOIN snapshot_v1.queue_grant q ON (q.tenant_id,q.subject)=(mm.tenant_id,mm.subject)
  JOIN snapshot_v1.customer_api_vault v ON v.tenant_id=mm.tenant_id
  JOIN snapshot_v1.managed_openai_review_configuration conf ON (conf.tenant_id,conf.configuration_sha)=(mm.tenant_id,b.configuration_sha)
  JOIN LATERAL (SELECT * FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=mm.tenant_id ORDER BY version DESC LIMIT 1) lim ON true
  JOIN LATERAL (SELECT * FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=mm.tenant_id ORDER BY version DESC LIMIT 1) pol ON true
  WHERE (mm.tenant_id,mm.subject,mm.request_key,x.job_key,x.stage)=(b.tenant_id,b.subject,b.request_key,b.job_id,b.stage)
  AND mm.envelope=m.envelope AND mm.owner_actor=m.owner_actor AND mm.operator_actor=m.operator_actor
  AND r.operator=mm.operator_actor AND r.policy_version=mm.run_policy_version
  AND pol.version=r.policy_version AND pol.max_minutes>=r.minutes
  AND lim.version=mm.limit_version AND lim.max_open>0 AND lim.max_day>0
  AND least(mm.expires_at,r.deadline,pol.valid_until,lim.valid_until,q.expires_at,j.deadline,to_timestamp((cfg->>'expires_at')::bigint))>now_at
  AND q.active AND j.state='PLANNED' AND j.generation=0
  AND snapshot_v1.customer_strategy_manifest_map_exact(b.tenant_id,b.subject,b.request_key)
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(b.tenant_id,b.subject,b.request_key))
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(b.tenant_id,b.subject,b.request_key))
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(b.tenant_id,b.configuration_sha))
  AND conf.config_body=registry.config_body AND conf.reviewed_by=b.reviewer_actor
  AND v.active AND v.generation=expected_generation AND v.key_ref=w->>'credential_ref'
  AND v.monthly_cap_minor IS NOT NULL AND v.monthly_cap_minor::numeric*10000>=expected_cap
  AND (SELECT count(*) FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=b.tenant_id AND p.active
   AND ((p.duty='POLICY' AND p.actor=mm.owner_actor) OR (p.duty='START' AND p.actor=mm.operator_actor)))=2
  AND (SELECT count(*) FROM snapshot_v1.membership mem WHERE mem.tenant_id=b.tenant_id AND mem.active
   AND ((mem.subject=mm.owner_actor AND mem.member_role='customer_strategy_owner')
   OR (mem.subject=mm.operator_actor AND mem.member_role='customer_strategy_operator')
   OR (mem.subject=mm.subject AND mem.member_role='viewer')
   OR (mem.subject=b.reviewer_actor AND mem.member_role='artifact_reviewer_A15')))=4
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job zz ON (z.tenant_id,z.subject,z.job_key)=(zz.tenant_id,zz.subject,zz.request_key)
   WHERE (z.tenant_id,z.subject,z.request_key)=(b.tenant_id,b.subject,b.request_key)
   AND zz.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT'))
  AND (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job zz ON (z.tenant_id,z.subject,z.job_key)=(zz.tenant_id,zz.subject,zz.request_key)
   WHERE (z.tenant_id,z.subject,z.request_key)=(b.tenant_id,b.subject,b.request_key)
   AND (((b.stage='A02' AND z.stage='A01') OR (b.stage='A14' AND z.stage='A13') OR (b.stage='GM' AND z.stage<>'GM')) AND zz.state='ACCEPTED'))
   = CASE b.stage WHEN 'A02' THEN 1 WHEN 'A14' THEN 1 WHEN 'GM' THEN 4 ELSE 0 END
 );
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range OR data_exception THEN RETURN false;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_openai_metadata_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint) TO customer_strategy_openai_metadata_reader;
COMMIT;
