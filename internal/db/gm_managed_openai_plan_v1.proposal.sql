-- Review-only GM source/manifest/configuration commitment. NO hold, grant,
-- provider wire, raw source or key release. Historical independently accepted
-- synthetic source receipts are not proof of managed upstream execution.
BEGIN;
DO $p$ BEGIN
 IF to_regclass('snapshot_v1.managed_openai_review_binding') IS NULL
 OR to_regclass('snapshot_v1.customer_strategy_manifest') IS NULL
 OR to_regprocedure('gm_form2_v1.current()') IS NULL
 OR to_regprocedure('gm_projection_v1.source_parity()') IS NULL THEN RAISE EXCEPTION 'GM managed OpenAI prerequisites'; END IF;
END $p$;
CREATE SCHEMA gm_managed_openai_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_managed_openai_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION gm_managed_openai_v1.pins() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.h AND p.prosecdef=v.d AND p.provolatile::text=v.vol
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'),false)
 FROM (VALUES
 ('gm_projection_v1.source_parity()','e2fae28befc4ceb896c2533873eba95896c00e5f0bbe2cf000d391f20f818902',true,'v'),
 ('gm_form2_v1.current()','04d2434e2d1882fc8dcb74399fb5ba24e14e10546923e209095d8ed81ceeafa7',true,'v'),
 ('snapshot_v1.customer_strategy_manifest_map_exact(text,text,text)','f1624dd10d35027a4005dec9b8011142d88469e1c8d625c47a851ed6ea1c60e2',false,'v'),
 ('snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint)','eaa83fa86f6ef77bcae8d2bf6f3866839ad4c6b24f28825dcb6c74d91bfa8452',false,'i'),
 ('gm_witness_v1.role_ok(name)','2d7f392ace66adda50e81ec2e6b6b45a0734c53f8f8958fd9c1564086b9449f0',false,'s')
 ) v(sig,h,d,vol) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 $f$;
DO $p$ BEGIN IF gm_managed_openai_v1.pins() IS DISTINCT FROM true THEN RAISE EXCEPTION 'GM managed OpenAI exact source pins';END IF;END $p$;
-- The projector is independently bound to the existing singleton GM
-- enrollment, never an ambient caller tenant, subject or job.
CREATE FUNCTION gm_managed_openai_v1.enrolled(t text,s text,j text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.provider='openai' AND (e.tenant,e.subject,e.job)=(t,s,j))
 $f$;
CREATE FUNCTION gm_managed_openai_v1.enrolled_tenant(t text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.provider='openai' AND e.tenant=t)
 $f$;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked','customer_strategy_end'] LOOP
 EXECUTE format('CREATE POLICY gm_managed_openai_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(gm_managed_openai_v1.enrolled(tenant_id,subject,request_key))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit','membership','managed_openai_review_configuration','managed_openai_review_config_revoked'] LOOP
 EXECUTE format('CREATE POLICY gm_managed_openai_tenant_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(gm_managed_openai_v1.enrolled_tenant(tenant_id))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership'] LOOP
 EXECUTE format('CREATE POLICY gm_managed_openai_tenant_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(gm_managed_openai_v1.enrolled_tenant(tenant_id)) WITH CHECK(false)',tab);
 END LOOP;
 CREATE POLICY gm_managed_openai_config_lock ON snapshot_v1.managed_openai_review_configuration FOR UPDATE TO snapshot_owner USING(gm_managed_openai_v1.enrolled_tenant(tenant_id)) WITH CHECK(false);
 CREATE POLICY gm_managed_openai_binding_read ON snapshot_v1.managed_openai_review_binding FOR SELECT TO snapshot_owner USING(gm_managed_openai_v1.enrolled(tenant_id,subject,job_id) AND stage='GM' AND request_key=job_id);
END $p$;
CREATE FUNCTION gm_managed_openai_v1.current_plan() RETURNS TABLE(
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
 w:=m.envelope->'GM';
 SELECT * INTO b FROM snapshot_v1.managed_openai_review_binding z WHERE z.reader_login='customer_strategy_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(e.tenant,e.subject,e.job,e.job,'GM');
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
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_managed_openai_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_managed_openai_v1 TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_managed_openai_v1.current_plan() TO gm_plan_projector;
COMMIT;
