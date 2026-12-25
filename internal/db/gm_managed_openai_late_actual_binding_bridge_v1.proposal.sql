-- Install only after all baseline GM plan/raw/hold/phase and claim SQL prerequisites,
-- without prior enrollment or scope use on a real catalog. Offline review-only.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_managed_openai_v1.current_plan()') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='10a4e1c26c887f3a2bcae56a75010cb2e45188a96f3ee7f417ea0fddead05efa' AND pg_get_userbyid(p.proowner)='snapshot_owner') THEN RAISE EXCEPTION 'GM late exact prior body differs';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='d64f648695af5fd9745a268e0926e45bb9279a9d68031548eb11ab731ec19a6f' AND pg_get_userbyid(p.proowner)='snapshot_owner') THEN RAISE EXCEPTION 'GM late exact prior body differs';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_raw_openai_purpose_v1.scope_matches(gm_raw_openai_purpose_v1.enrollment)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='fc5fd7c79c6e927cdbf4d84d66985d2378769b894d09d006e676a7e771cbd7f8' AND pg_get_userbyid(p.proowner)='snapshot_owner') THEN RAISE EXCEPTION 'GM late exact prior body differs';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_raw_openai_purpose_v1.plan_pinned()') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='1425f76842ec9f2ffc4ea5ff5938778ad5122e3af43c7bdc1c73ce6de78c05bd' AND pg_get_userbyid(p.proowner)='snapshot_owner') THEN RAISE EXCEPTION 'GM late exact prior body differs';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_openai_phase_review_v1.scope_matches(gm_raw_openai_purpose_v1.enrollment,text,bigint)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='4bfdc98b8343d0b91799a59866656915f7417a66348c936ae66f22a6c9260406' AND pg_get_userbyid(p.proowner)='snapshot_owner') THEN RAISE EXCEPTION 'GM late exact prior body differs';END IF;
END $p$;
-- Independent actual-GM metadata binding. The historical A01 singleton is
-- never deleted, replaced, repurposed or granted to the new principal.
DO $gm_actual$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles p WHERE p.rolname='customer_strategy_gm_openai_metadata_reader' AND p.rolcanlogin
 AND NOT (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolinherit OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members x WHERE x.member=p.oid OR x.roleid=p.oid)) THEN
 RAISE EXCEPTION 'GM actual independent metadata reader missing';END IF;
END $gm_actual$;
CREATE TABLE snapshot_v1.managed_gm_actual_review_binding(
 reader_login name PRIMARY KEY CHECK(reader_login='customer_strategy_gm_openai_metadata_reader'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='GM' AND request_key=job_id),
 reviewer_actor snapshot_v1.label NOT NULL,configuration_sha text NOT NULL,source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 max_input_tokens bigint NOT NULL CHECK(max_input_tokens BETWEEN 1 AND 100000),
 max_output_tokens bigint NOT NULL CHECK(max_output_tokens BETWEEN 1 AND 100000),
 cap_micro bigint NOT NULL CHECK(cap_micro BETWEEN 1 AND 99999999),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,configuration_sha) REFERENCES snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha),
 CHECK(reviewer_actor<>subject));
ALTER TABLE snapshot_v1.managed_gm_actual_review_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.managed_gm_actual_review_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.managed_gm_actual_review_binding FROM PUBLIC;
CREATE POLICY gm_actual_offline_binding_insert ON snapshot_v1.managed_gm_actual_review_binding FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='snapshot_owner' AND (tenant_id,subject,request_key)=(current_setting('smarton.openai_meta_tenant',true),current_setting('smarton.openai_meta_subject',true),current_setting('smarton.openai_meta_request',true)));
CREATE POLICY gm_actual_binding_read ON snapshot_v1.managed_gm_actual_review_binding FOR SELECT TO snapshot_owner USING(
 session_user=reader_login OR gm_managed_openai_v1.enrolled(tenant_id,subject,job_id)
 OR (session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver','gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer')
 AND EXISTS(SELECT FROM gm_raw_openai_purpose_v1.enrollment a WHERE (a.tenant,a.subject,a.run_key,a.job)=(managed_gm_actual_review_binding.tenant_id,managed_gm_actual_review_binding.subject,managed_gm_actual_review_binding.request_key,managed_gm_actual_review_binding.job_id))));
-- The reader is restricted to the independently enrolled run from its
-- immutable binding, never to an arbitrary caller-supplied tenant or job.
DO $gm_actual$ DECLARE tab text;
 tenant_scope constant text:='tenant_id=nullif(current_setting(''smarton.openai_meta_tenant'',true),'''')';
 subject_scope constant text:=tenant_scope||' AND subject=nullif(current_setting(''smarton.openai_meta_subject'',true),'''')';
 run_scope constant text:=subject_scope||' AND request_key=nullif(current_setting(''smarton.openai_meta_request'',true),'''')';
 reader constant text:='session_user=''customer_strategy_gm_openai_metadata_reader'' AND ';
BEGIN
 FOREACH tab IN ARRAY ARRAY['managed_openai_review_configuration','managed_openai_review_config_revoked','customer_strategy_principal','customer_strategy_limit','customer_strategy_run_policy','membership','customer_api_vault'] LOOP
 EXECUTE format('CREATE POLICY gm_actual_metadata_exact ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,reader||tenant_scope);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked','customer_strategy_end','customer_strategy_run','customer_strategy_run_job'] LOOP
 EXECUTE format('CREATE POLICY gm_actual_metadata_exact ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,reader||run_scope);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['queue_grant','queue_job'] LOOP
 EXECUTE format('CREATE POLICY gm_actual_metadata_exact ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,reader||subject_scope);
 END LOOP;
END $gm_actual$;
CREATE POLICY gm_actual_metadata_enrollment ON gm_commitment_v1.enrollment FOR SELECT TO snapshot_owner USING(
 session_user='customer_strategy_gm_openai_metadata_reader' AND (tenant,subject,job)=(current_setting('smarton.openai_meta_tenant',true),current_setting('smarton.openai_meta_subject',true),current_setting('smarton.openai_meta_request',true)));
CREATE POLICY gm_actual_metadata_decisions ON gm_commitment_v1.decision FOR SELECT TO snapshot_owner USING(
 session_user='customer_strategy_gm_openai_metadata_reader' AND EXISTS(SELECT FROM gm_commitment_v1.enrollment e WHERE gm_commitment_v1.enrollment_sha(e)=decision.enrollment_sha));
CREATE OR REPLACE FUNCTION gm_managed_openai_v1.current_plan() RETURNS TABLE(
 plan_sha256 text,enrollment_sha256 text,source_tuple_sha256 text,configuration_sha256 text,
 input_ceiling bigint,output_ceiling bigint,cost_ceiling_microusd bigint,expires_at bigint,
 canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean,execution_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE e gm_commitment_v1.enrollment%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 b snapshot_v1.managed_openai_review_binding%ROWTYPE;c snapshot_v1.managed_openai_review_configuration%ROWTYPE;u snapshot_v1.customer_strategy_run%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;pol snapshot_v1.customer_strategy_run_policy%ROWTYPE;v record;
 g record;f record;w jsonb;raw jsonb;cfg jsonb;x jsonb;quoted numeric;expiry bigint;plan_hash text;
BEGIN
 IF session_user<>'gm_plan_projector' OR gm_witness_v1.role_ok(session_user) IS DISTINCT FROM true OR gm_managed_openai_v1.pins() IS DISTINCT FROM true
 OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR NOT has_schema_privilege(session_user,'gm_managed_openai_v1','USAGE') OR has_schema_privilege(session_user,'gm_managed_openai_v1','CREATE')
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_managed_openai_v1' AND p.oid<>to_regprocedure('gm_managed_openai_v1.current_plan()') AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_managed_openai_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE NOWAIT;
 IF NOT FOUND OR e.provider IS DISTINCT FROM 'openai' OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 PERFORM set_config('smarton.run_tenant',e.tenant,true);PERFORM set_config('smarton.request_subject',e.subject,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest a WHERE (a.tenant_id,a.subject,a.request_key)=(e.tenant,e.subject,e.job);
 IF NOT FOUND OR gm_commitment_v1.approved(e) IS DISTINCT FROM true OR snapshot_v1.customer_strategy_manifest_valid(m.envelope,m.total_cap_micro) IS DISTINCT FROM true THEN RETURN;END IF;
 -- Owner/operator principal and membership before shared limit lock: same
 -- lock order as manifest owner revocation. NOWAIT fails closed on contention.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=e.tenant AND p.active AND ((p.duty='POLICY' AND p.actor=m.owner_actor) OR (p.duty='START' AND p.actor=m.operator_actor)) ORDER BY p.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=e.tenant AND p.active AND ((p.duty='POLICY' AND p.actor=m.owner_actor) OR (p.duty='START' AND p.actor=m.operator_actor)))<>2 THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership z WHERE z.tenant_id=e.tenant AND z.active AND ((z.subject=m.owner_actor AND z.member_role='customer_strategy_owner') OR (z.subject=m.operator_actor AND z.member_role='customer_strategy_operator') OR (z.subject=e.subject AND z.member_role='viewer') OR (z.subject=e.worker AND z.member_role='artifact_producer_GM')) ORDER BY z.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership z WHERE z.tenant_id=e.tenant AND z.active AND ((z.subject=m.owner_actor AND z.member_role='customer_strategy_owner') OR (z.subject=m.operator_actor AND z.member_role='customer_strategy_operator') OR (z.subject=e.subject AND z.member_role='viewer') OR (z.subject=e.worker AND z.member_role='artifact_producer_GM')))<>4 THEN RETURN;END IF;
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||e.tenant,0)) THEN RETURN;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=e.tenant ORDER BY z.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open<=0 OR l.max_day<=0 OR l.valid_until<to_timestamp(e.expiry) OR m.expires_at<to_timestamp(e.expiry)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(e.tenant,e.subject,e.job))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(e.tenant,e.subject,e.job))
 OR snapshot_v1.customer_strategy_run_open(e.tenant,e.subject,e.job) IS DISTINCT FROM true OR snapshot_v1.customer_strategy_manifest_map_exact(e.tenant,e.subject,e.job) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(e.tenant,e.subject,e.job);
 IF NOT FOUND OR (u.operator,u.policy_version) IS DISTINCT FROM (m.operator_actor,m.run_policy_version) OR u.deadline<to_timestamp(e.expiry) THEN RETURN;END IF;
 SELECT * INTO pol FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=e.tenant ORDER BY z.version DESC LIMIT 1;
 IF NOT FOUND OR pol.version IS DISTINCT FROM u.policy_version OR pol.max_minutes<u.minutes OR pol.valid_until<to_timestamp(e.expiry) THEN RETURN;END IF;
 FOR x IN SELECT z FROM jsonb_array_elements(e.sources) z WHERE z->>0 LIKE 'A%' LOOP
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job j WHERE (j.tenant_id,j.subject,j.request_key,j.stage,j.job_key)=(e.tenant,e.subject,e.job,left(x->>0,3),x->>3)) THEN RETURN;END IF;
 END LOOP;
 SELECT * INTO g FROM gm_projection_v1.source_parity();
 IF NOT FOUND OR (g.enrollment_sha256,g.seal_sha256,g.source_tuple_sha256,g.expires_at,g.canonical_sources_current,g.source_access_authorized,g.storage_read_authorized)
 IS DISTINCT FROM (gm_commitment_v1.enrollment_sha(e),e.seal,e.source_tuple,e.expiry,true,false,false) THEN RETURN;END IF;
 SELECT * INTO f FROM gm_form2_v1.current();
 IF NOT FOUND OR (f.enrollment_sha256,f.expires_at,f.form2_current,f.source_access_authorized,f.storage_read_authorized) IS DISTINCT FROM (g.enrollment_sha256,e.expiry,true,false,false) THEN RETURN;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='792c3158a3b597844078ac1a2ea525dee1769f04c6042b64a27456603010d1a7' AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_gm_late_marker(text,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='50c24342cd154cc533b2fe45bc91df2a20ffcb379a53fa83c5c33e3ca8b01a83' AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RETURN;END IF;
 w:=snapshot_v1.manifest_gm_late_descriptor(e.tenant,e.subject,e.job,m.envelope->'GM');
 IF w IS NULL THEN RETURN;END IF;
 IF m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(e.tenant,e.subject,e.job) THEN
  SELECT * INTO b FROM snapshot_v1.managed_gm_actual_review_binding z WHERE z.reader_login='customer_strategy_gm_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(e.tenant,e.subject,e.job,e.job,'GM');
 ELSE
  SELECT * INTO b FROM snapshot_v1.managed_openai_review_binding z WHERE z.reader_login='customer_strategy_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(e.tenant,e.subject,e.job,e.job,'GM');
 END IF;
 IF NOT FOUND OR b.reviewer_actor IN (m.owner_actor,m.operator_actor,e.subject,e.worker) OR (w->>'provider',w->>'model',w->>'config_sha',w->>'source_version_sha',w->>'purpose') IS DISTINCT FROM ('openai',e.model,b.configuration_sha,e.source_tuple,'strategy-draft:GM')
 OR b.source_sha<>e.source_tuple OR b.cap_micro>(w->>'cap_micro')::bigint OR b.cap_micro>m.total_cap_micro THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership z WHERE z.tenant_id=e.tenant AND z.subject=b.reviewer_actor AND z.member_role='artifact_reviewer_A15' AND z.active FOR SHARE NOWAIT;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(e.tenant,b.configuration_sha)) THEN RETURN;END IF;
 SELECT * INTO c FROM snapshot_v1.managed_openai_review_configuration z WHERE (z.tenant_id,z.configuration_sha,z.reviewed_by)=(e.tenant,b.configuration_sha,b.reviewer_actor) FOR UPDATE NOWAIT;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(e.tenant,b.configuration_sha)) OR c.configuration_sha<>encode(sha256(convert_to(c.config_body,'UTF8')),'hex') THEN RETURN;END IF;
 raw:=c.config_body::jsonb;cfg:=raw->'configuration';
 IF jsonb_typeof(raw) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(raw))<>2 OR raw->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(cfg) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(cfg))<>10
 OR NOT(cfg ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (cfg->>'tenant',cfg->>'provider',cfg->>'model') IS DISTINCT FROM (e.tenant,'openai',e.model)
 OR coalesce(cfg->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(cfg->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) k WHERE jsonb_typeof(cfg->k) IS DISTINCT FROM 'number' OR coalesce(cfg->>k,'')!~'^[1-9][0-9]{0,12}$') THEN RETURN;END IF;
 IF (cfg->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR b.max_input_tokens+b.max_output_tokens>(cfg->>'context_tokens')::bigint
 OR (cfg->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000 OR b.max_output_tokens>(cfg->>'max_output_tokens')::bigint
 OR (cfg->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (cfg->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR (cfg->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 THEN RETURN;END IF;
 quoted:=ceil((b.max_input_tokens::numeric*(cfg->>'input_rate_microusd_per_million')::numeric+b.max_output_tokens::numeric*(cfg->>'output_rate_microusd_per_million')::numeric)/1000000);
 IF quoted>b.cap_micro THEN RETURN;END IF;
 SELECT z.key_ref,z.generation,z.monthly_cap_minor INTO v FROM snapshot_v1.customer_api_vault z WHERE z.tenant_id=e.tenant AND z.active AND (z.key_ref,z.generation)=(w->>'credential_ref',(w->>'credential_generation')::bigint) FOR SHARE NOWAIT;
 IF NOT FOUND OR v.monthly_cap_minor IS NULL OR v.monthly_cap_minor::numeric*10000<b.cap_micro THEN RETURN;END IF;
 expiry:=least(e.expiry,(cfg->>'expires_at')::bigint);
 IF expiry<=extract(epoch FROM clock_timestamp()) OR gm_commitment_v1.approved(e) IS DISTINCT FROM true THEN RETURN;END IF;
 plan_hash:=encode(sha256(convert_to(jsonb_build_array('gm-managed-openai-plan-v1',g.enrollment_sha256,e.seal,e.source_tuple,g.brand_sha256,g.goals_caps_sha256,encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex'),b.configuration_sha,b.reviewer_actor,e.model,w->>'credential_ref',v.generation,b.max_input_tokens,b.max_output_tokens,b.cap_micro,quoted,expiry)::text,'UTF8')),'hex');
 RETURN QUERY SELECT plan_hash,g.enrollment_sha256,e.source_tuple,b.configuration_sha,b.max_input_tokens,b.max_output_tokens,quoted::bigint,expiry,true,false,false,false;
EXCEPTION WHEN data_exception OR lock_not_available OR deadlock_detected THEN RETURN;
END;$f$;

CREATE FUNCTION snapshot_v1.attest_actual_gm_openai_review_metadata(
 expected_config text,expected_source text,expected_model text,
 expected_generation bigint,expected_input bigint,expected_output bigint,expected_cap bigint
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_gm_actual_review_binding%ROWTYPE;
 d jsonb;cfg jsonb;w jsonb;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 registry snapshot_v1.managed_openai_review_configuration%ROWTYPE;
 v_cap bigint;now_at timestamptz;
BEGIN
 IF session_user<>'customer_strategy_gm_openai_metadata_reader'
 OR expected_config IS NULL OR expected_source IS NULL OR expected_model IS NULL
 OR expected_generation IS NULL OR expected_input IS NULL OR expected_output IS NULL OR expected_cap IS NULL
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members a WHERE a.member=r.oid OR a.roleid=r.oid))
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext')
 AND p.oid<>to_regprocedure('snapshot_v1.attest_actual_gm_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)')
 AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext')
 AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.managed_gm_actual_review_binding x WHERE x.reader_login=session_user;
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
 IF b.stage<>'GM' OR w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_gm_late_marker(b.tenant_id,b.subject,b.request_key) THEN RETURN false;END IF;
 IF b.stage='GM' THEN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='792c3158a3b597844078ac1a2ea525dee1769f04c6042b64a27456603010d1a7' AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_gm_late_marker(text,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='50c24342cd154cc533b2fe45bc91df2a20ffcb379a53fa83c5c33e3ca8b01a83' AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
 w:=snapshot_v1.manifest_gm_late_descriptor(b.tenant_id,b.subject,b.request_key,w);
 IF w IS NULL THEN RETURN false;END IF;END IF;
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

CREATE OR REPLACE FUNCTION gm_raw_openai_purpose_v1.scope_matches(a gm_raw_openai_purpose_v1.enrollment) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE;c gm_custody_v1.enrollment%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 fs jsonb; l snapshot_v1.customer_strategy_limit%ROWTYPE; policy_row snapshot_v1.customer_strategy_run_policy%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE; runrow snapshot_v1.customer_strategy_run%ROWTYPE;
 br snapshot_v1.managed_openai_review_binding%ROWTYPE;cf snapshot_v1.managed_openai_review_configuration%ROWTYPE; raw jsonb;cfg jsonb;quoted numeric;expiry_bound bigint;brand text;goals text;wanted text;
 BEGIN
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true OR a.base_sha<>gm_commitment_v1.enrollment_sha(e)
 OR gm_commitment_v1.approved(e) IS DISTINCT FROM true
 OR (a.tenant,a.subject,a.job,a.worker,a.generation,a.provider,a.model,a.seal,a.source_tuple,a.authority_sha,a.sources)
 IS DISTINCT FROM (e.tenant,e.subject,e.job,e.worker,e.generation,e.provider,e.model,e.seal,e.source_tuple,e.authority_sha,e.sources)
 OR a.expiry>e.expiry OR a.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR a.custody_sha<>gm_custody_v1.record_sha(c)
 OR NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='approve')
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='revoke') THEN RETURN false;END IF;
 SELECT jsonb_agg(jsonb_build_array(x->>0,
 encode(sha256(convert_to(replace(jsonb_build_array(e.tenant,e.subject,x->>3,x->>5,(x->>4)::bigint,x->>2)::text,', ',','),'UTF8')),'hex')||'.json',x->>2) ORDER BY (x->>0) COLLATE "C") INTO fs
 FROM jsonb_array_elements(c.private_sources) x;
 IF a.files IS DISTINCT FROM fs THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR a.manifest_sha<>encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex')
 OR (a.owner_actor,a.operator_actor,a.policy_version,a.limit_version,a.gm_descriptor)
 IS DISTINCT FROM (m.owner_actor,m.operator_actor,m.run_policy_version,m.limit_version,snapshot_v1.manifest_gm_late_descriptor(a.tenant,a.subject,a.run_key,m.envelope->'GM'))
 OR a.provider IS DISTINCT FROM a.gm_descriptor->>'provider' OR a.model IS DISTINCT FROM a.gm_descriptor->>'model'
 OR a.job IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(a.run_key,'GM')
 OR a.expiry>extract(epoch FROM m.expires_at)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key))
 THEN RETURN false;END IF;
 -- Actual current managed run, mapping, independent principals, policy and
 -- selected key generation. These are conditions for recording approval,
 -- not a live source-read transaction witness.
 PERFORM set_config('smarton.run_tenant',a.tenant,true);
 PERFORM set_config('smarton.request_subject',a.subject,true);
 SELECT * INTO runrow FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR (runrow.operator,runrow.policy_version) IS DISTINCT FROM (a.operator_actor,a.policy_version)
 OR runrow.deadline<to_timestamp(a.expiry) THEN RETURN false; END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>a.limit_version OR l.max_open=0 OR l.max_day=0 OR l.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO policy_row FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR policy_row.version<>a.policy_version OR policy_row.max_minutes<runrow.minutes OR policy_row.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant z WHERE (z.tenant_id,z.subject)=(a.tenant,a.subject);
 IF NOT FOUND OR NOT q.active OR q.expires_at<to_timestamp(a.expiry) THEN RETURN false;END IF;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal z WHERE z.tenant_id=a.tenant AND z.active AND ((z.duty='POLICY' AND z.actor=a.owner_actor) OR (z.duty='START' AND z.actor=a.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.active AND ((z.subject=a.owner_actor AND z.member_role='customer_strategy_owner') OR (z.subject=a.operator_actor AND z.member_role='customer_strategy_operator') OR (z.subject=a.subject AND z.member_role='viewer') OR (z.subject=a.worker AND z.member_role='artifact_producer_GM')))<>4 THEN RETURN false;END IF;
 IF snapshot_v1.customer_strategy_manifest_map_exact(a.tenant,a.subject,a.run_key) IS DISTINCT FROM true
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key) WHERE (z.tenant_id,z.subject,z.request_key,z.stage,z.job_key)=(a.tenant,a.subject,a.run_key,'GM',a.job) AND j.state='PLANNED' AND j.generation=0)
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key)
 JOIN LATERAL jsonb_array_elements(a.sources) x ON (z.stage,z.job_key,j.generation,j.draft_sha256,j.producer)=(split_part(x->>0,'_',1),x->>3,(x->>4)::bigint,x->>2,x->>5)
 WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key) AND j.state='ACCEPTED' AND j.producer<>j.reviewer)<>4 THEN RETURN false;END IF;
 IF a.provider IS DISTINCT FROM 'openai' OR a.gm_descriptor->>'source_version_sha' IS DISTINCT FROM a.source_tuple
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key)) THEN RETURN false;END IF;
 IF m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(a.tenant,a.subject,a.run_key) THEN
  SELECT * INTO br FROM snapshot_v1.managed_gm_actual_review_binding z WHERE z.reader_login='customer_strategy_gm_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(a.tenant,a.subject,a.run_key,a.job,'GM');
 ELSE
  SELECT * INTO br FROM snapshot_v1.managed_openai_review_binding z WHERE z.reader_login='customer_strategy_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(a.tenant,a.subject,a.run_key,a.job,'GM');
 END IF;
 IF NOT FOUND OR (br.configuration_sha,br.source_sha,br.reviewer_actor) IS DISTINCT FROM (a.gm_descriptor->>'config_sha',a.source_tuple,a.config_reviewer)
 OR br.cap_micro>(a.gm_descriptor->>'cap_micro')::bigint OR br.cap_micro>m.total_cap_micro THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.subject=a.config_reviewer AND z.member_role='artifact_reviewer_A15' AND z.active) THEN RETURN false;END IF;
 SELECT * INTO cf FROM snapshot_v1.managed_openai_review_configuration z WHERE (z.tenant_id,z.configuration_sha,z.reviewed_by)=(a.tenant,br.configuration_sha,br.reviewer_actor);
 IF NOT FOUND OR cf.configuration_sha<>encode(sha256(convert_to(cf.config_body,'UTF8')),'hex')
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(a.tenant,br.configuration_sha)) THEN RETURN false;END IF;
 raw:=cf.config_body::jsonb;cfg:=raw->'configuration';
 IF jsonb_typeof(raw) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(raw))<>2 OR raw->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(cfg) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(cfg))<>10
 OR NOT(cfg ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (cfg->>'tenant',cfg->>'provider',cfg->>'model') IS DISTINCT FROM (a.tenant,'openai',a.model)
 OR coalesce(cfg->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(cfg->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) k WHERE jsonb_typeof(cfg->k) IS DISTINCT FROM 'number' OR coalesce(cfg->>k,'')!~'^[1-9][0-9]{0,12}$') THEN RETURN false;END IF;
 IF (cfg->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR br.max_input_tokens+br.max_output_tokens>(cfg->>'context_tokens')::bigint
 OR (cfg->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000 OR br.max_output_tokens>(cfg->>'max_output_tokens')::bigint
 OR (cfg->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (cfg->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR (cfg->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 THEN RETURN false;END IF;
 quoted:=ceil((br.max_input_tokens::numeric*(cfg->>'input_rate_microusd_per_million')::numeric+br.max_output_tokens::numeric*(cfg->>'output_rate_microusd_per_million')::numeric)/1000000);
 expiry_bound:=least(e.expiry,(cfg->>'expires_at')::bigint);
 IF quoted>br.cap_micro OR expiry_bound<>a.plan_expiry OR a.expiry>expiry_bound OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault z WHERE z.tenant_id=a.tenant AND z.active AND z.key_ref=a.gm_descriptor->>'credential_ref' AND z.generation=(a.gm_descriptor->>'credential_generation')::bigint AND z.monthly_cap_minor::numeric*10000>=br.cap_micro) THEN RETURN false;END IF;
 SELECT z->>2 INTO brand FROM jsonb_array_elements(e.sources) z WHERE z->>0='versioned_brand_facts';
 SELECT z->>2 INTO goals FROM jsonb_array_elements(e.sources) z WHERE z->>0='approved_goals_caps';
 wanted:=encode(sha256(convert_to(jsonb_build_array('gm-managed-openai-plan-v1',a.base_sha,e.seal,e.source_tuple,brand,goals,a.manifest_sha,br.configuration_sha,br.reviewer_actor,e.model,a.gm_descriptor->>'credential_ref',(a.gm_descriptor->>'credential_generation')::bigint,br.max_input_tokens,br.max_output_tokens,br.cap_micro,quoted,expiry_bound)::text,'UTF8')),'hex');
 IF wanted IS DISTINCT FROM a.plan_sha THEN RETURN false;END IF;
 RETURN true;
 EXCEPTION WHEN data_exception THEN RETURN false;
 END;$f$;

CREATE OR REPLACE FUNCTION gm_raw_openai_purpose_v1.plan_pinned() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT NOT (NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='792c3158a3b597844078ac1a2ea525dee1769f04c6042b64a27456603010d1a7' AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_gm_late_marker(text,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='50c24342cd154cc533b2fe45bc91df2a20ffcb379a53fa83c5c33e3ca8b01a83' AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))) AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_managed_openai_v1.current_plan()')
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='b2c7bdec97a4f78dd86b279c531e00b29686546332d6c9de4d78c16153228300'
 AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND has_function_privilege('gm_plan_projector',p.oid,'EXECUTE')
 AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=2 AND EXISTS(SELECT 1 FROM unnest(p.proconfig) v WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
 AND EXISTS(SELECT 1 FROM unnest(p.proconfig) v WHERE lower(v)='timezone=utc')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,to_regrole('gm_plan_projector')::oid) OR a.is_grantable AND a.grantee<>p.proowner))
 $f$;

CREATE OR REPLACE FUNCTION gm_openai_phase_review_v1.scope_matches(a gm_raw_openai_purpose_v1.enrollment,phase text,lease_value bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE;c gm_custody_v1.enrollment%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 fs jsonb; l snapshot_v1.customer_strategy_limit%ROWTYPE; policy_row snapshot_v1.customer_strategy_run_policy%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE; runrow snapshot_v1.customer_strategy_run%ROWTYPE;
 br snapshot_v1.managed_openai_review_binding%ROWTYPE;cf snapshot_v1.managed_openai_review_configuration%ROWTYPE; raw jsonb;cfg jsonb;quoted numeric;expiry_bound bigint;brand text;goals text;wanted text;
 BEGIN
 IF phase NOT IN ('PLANNED','RUNNING') OR lease_value IS NULL OR lease_value<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true OR a.base_sha<>gm_commitment_v1.enrollment_sha(e)
 OR gm_commitment_v1.approved(e) IS DISTINCT FROM true
 OR (a.tenant,a.subject,a.job,a.worker,a.generation,a.provider,a.model,a.seal,a.source_tuple,a.authority_sha,a.sources)
 IS DISTINCT FROM (e.tenant,e.subject,e.job,e.worker,e.generation,e.provider,e.model,e.seal,e.source_tuple,e.authority_sha,e.sources)
 OR a.expiry>e.expiry OR a.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR a.custody_sha<>gm_custody_v1.record_sha(c)
 OR NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='approve')
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='revoke') THEN RETURN false;END IF;
 SELECT jsonb_agg(jsonb_build_array(x->>0,
 encode(sha256(convert_to(replace(jsonb_build_array(e.tenant,e.subject,x->>3,x->>5,(x->>4)::bigint,x->>2)::text,', ',','),'UTF8')),'hex')||'.json',x->>2) ORDER BY (x->>0) COLLATE "C") INTO fs
 FROM jsonb_array_elements(c.private_sources) x;
 IF a.files IS DISTINCT FROM fs THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR a.manifest_sha<>encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex')
 OR (a.owner_actor,a.operator_actor,a.policy_version,a.limit_version,a.gm_descriptor)
 IS DISTINCT FROM (m.owner_actor,m.operator_actor,m.run_policy_version,m.limit_version,snapshot_v1.manifest_gm_late_descriptor(a.tenant,a.subject,a.run_key,m.envelope->'GM'))
 OR a.provider IS DISTINCT FROM a.gm_descriptor->>'provider' OR a.model IS DISTINCT FROM a.gm_descriptor->>'model'
 OR a.job IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(a.run_key,'GM')
 OR a.expiry>extract(epoch FROM m.expires_at)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key))
 THEN RETURN false;END IF;
 -- Actual current managed run, mapping, independent principals, policy and
 -- selected key generation. These are conditions for recording approval,
 -- not a live source-read transaction witness.
 PERFORM set_config('smarton.run_tenant',a.tenant,true);
 PERFORM set_config('smarton.request_subject',a.subject,true);
 SELECT * INTO runrow FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR (runrow.operator,runrow.policy_version) IS DISTINCT FROM (a.operator_actor,a.policy_version)
 OR runrow.deadline<to_timestamp(a.expiry) THEN RETURN false; END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>a.limit_version OR l.max_open=0 OR l.max_day=0 OR l.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO policy_row FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR policy_row.version<>a.policy_version OR policy_row.max_minutes<runrow.minutes OR policy_row.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant z WHERE (z.tenant_id,z.subject)=(a.tenant,a.subject);
 IF NOT FOUND OR NOT q.active OR q.expires_at<to_timestamp(a.expiry) THEN RETURN false;END IF;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal z WHERE z.tenant_id=a.tenant AND z.active AND ((z.duty='POLICY' AND z.actor=a.owner_actor) OR (z.duty='START' AND z.actor=a.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.active AND ((z.subject=a.owner_actor AND z.member_role='customer_strategy_owner') OR (z.subject=a.operator_actor AND z.member_role='customer_strategy_operator') OR (z.subject=a.subject AND z.member_role='viewer') OR (z.subject=a.worker AND z.member_role='artifact_producer_GM')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_job jq WHERE (jq.tenant_id,jq.subject)=(a.tenant,a.subject) AND (jq.request_key=a.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(a.sources) x WHERE x->>3=jq.request_key)) ORDER BY jq.request_key FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 IF snapshot_v1.customer_strategy_manifest_map_exact(a.tenant,a.subject,a.run_key) IS DISTINCT FROM true
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key) WHERE (z.tenant_id,z.subject,z.request_key,z.stage,z.job_key)=(a.tenant,a.subject,a.run_key,'GM',a.job) AND ((phase='PLANNED' AND j.state='PLANNED' AND j.generation+1=a.generation AND j.lease_owner IS NULL AND j.lease_until IS NULL)
 OR (phase='RUNNING' AND j.state='RUNNING' AND j.generation=a.generation AND j.lease_owner=a.worker
 AND j.lease_until=to_timestamp(lease_value) AND j.lease_until>clock_timestamp()))
 AND EXISTS(SELECT 1 FROM snapshot_v1.queue_event ev WHERE (ev.tenant_id,ev.subject,ev.request_key,ev.revision,ev.state)=(j.tenant_id,j.subject,j.request_key,j.revision,j.state)))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key)
 JOIN LATERAL jsonb_array_elements(a.sources) x ON (z.stage,z.job_key,j.generation,j.draft_sha256,j.producer)=(split_part(x->>0,'_',1),x->>3,(x->>4)::bigint,x->>2,x->>5)
 WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key) AND j.state='ACCEPTED' AND j.producer<>j.reviewer)<>4 THEN RETURN false;END IF;
 IF a.provider IS DISTINCT FROM 'openai' OR a.gm_descriptor->>'source_version_sha' IS DISTINCT FROM a.source_tuple
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key)) THEN RETURN false;END IF;
 IF m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(a.tenant,a.subject,a.run_key) THEN
  SELECT * INTO br FROM snapshot_v1.managed_gm_actual_review_binding z WHERE z.reader_login='customer_strategy_gm_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(a.tenant,a.subject,a.run_key,a.job,'GM');
 ELSE
  SELECT * INTO br FROM snapshot_v1.managed_openai_review_binding z WHERE z.reader_login='customer_strategy_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(a.tenant,a.subject,a.run_key,a.job,'GM');
 END IF;
 IF NOT FOUND OR (br.configuration_sha,br.source_sha,br.reviewer_actor) IS DISTINCT FROM (a.gm_descriptor->>'config_sha',a.source_tuple,a.config_reviewer)
 OR br.cap_micro>(a.gm_descriptor->>'cap_micro')::bigint OR br.cap_micro>m.total_cap_micro THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.subject=a.config_reviewer AND z.member_role='artifact_reviewer_A15' AND z.active) THEN RETURN false;END IF;
 SELECT * INTO cf FROM snapshot_v1.managed_openai_review_configuration z WHERE (z.tenant_id,z.configuration_sha,z.reviewed_by)=(a.tenant,br.configuration_sha,br.reviewer_actor);
 IF NOT FOUND OR cf.configuration_sha<>encode(sha256(convert_to(cf.config_body,'UTF8')),'hex')
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(a.tenant,br.configuration_sha)) THEN RETURN false;END IF;
 raw:=cf.config_body::jsonb;cfg:=raw->'configuration';
 IF jsonb_typeof(raw) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(raw))<>2 OR raw->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(cfg) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(cfg))<>10
 OR NOT(cfg ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (cfg->>'tenant',cfg->>'provider',cfg->>'model') IS DISTINCT FROM (a.tenant,'openai',a.model)
 OR coalesce(cfg->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(cfg->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) k WHERE jsonb_typeof(cfg->k) IS DISTINCT FROM 'number' OR coalesce(cfg->>k,'')!~'^[1-9][0-9]{0,12}$') THEN RETURN false;END IF;
 IF (cfg->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR br.max_input_tokens+br.max_output_tokens>(cfg->>'context_tokens')::bigint
 OR (cfg->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000 OR br.max_output_tokens>(cfg->>'max_output_tokens')::bigint
 OR (cfg->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (cfg->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR (cfg->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 THEN RETURN false;END IF;
 quoted:=ceil((br.max_input_tokens::numeric*(cfg->>'input_rate_microusd_per_million')::numeric+br.max_output_tokens::numeric*(cfg->>'output_rate_microusd_per_million')::numeric)/1000000);
 expiry_bound:=least(e.expiry,(cfg->>'expires_at')::bigint);
 IF quoted>br.cap_micro OR expiry_bound<>a.plan_expiry OR a.expiry>expiry_bound OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault z WHERE z.tenant_id=a.tenant AND z.active AND z.key_ref=a.gm_descriptor->>'credential_ref' AND z.generation=(a.gm_descriptor->>'credential_generation')::bigint AND z.monthly_cap_minor::numeric*10000>=br.cap_micro) THEN RETURN false;END IF;
 SELECT z->>2 INTO brand FROM jsonb_array_elements(e.sources) z WHERE z->>0='versioned_brand_facts';
 SELECT z->>2 INTO goals FROM jsonb_array_elements(e.sources) z WHERE z->>0='approved_goals_caps';
 wanted:=encode(sha256(convert_to(jsonb_build_array('gm-managed-openai-plan-v1',a.base_sha,e.seal,e.source_tuple,brand,goals,a.manifest_sha,br.configuration_sha,br.reviewer_actor,e.model,a.gm_descriptor->>'credential_ref',(a.gm_descriptor->>'credential_generation')::bigint,br.max_input_tokens,br.max_output_tokens,br.cap_micro,quoted,expiry_bound)::text,'UTF8')),'hex');
 IF wanted IS DISTINCT FROM a.plan_sha THEN RETURN false;END IF;
 RETURN true;
 EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;
 END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.attest_actual_gm_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_gm_openai_metadata_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.attest_actual_gm_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint) TO customer_strategy_gm_openai_metadata_reader;
DO $p$ BEGIN IF gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true THEN RAISE EXCEPTION 'late GM exact plan/descriptor pin differs';END IF;END $p$;
COMMIT;
