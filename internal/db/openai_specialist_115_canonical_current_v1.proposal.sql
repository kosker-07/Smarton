-- Generic eight-specialist canonical metadata/source gate, default HOLD.
-- No provider grant issuance, dispatch, cipher access, or existing function replacement.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_specialist_job') IS NULL
 OR to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)') IS NULL
 OR to_regprocedure('snapshot_v1.specialist_job_is_mapped(text,text,text)') IS NULL
 OR to_regprocedure('snapshot_v1.specialist_owner_decision_sha(text,text,text)') IS NULL
 OR NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid=to_regclass('snapshot_v1.production_dispatch') AND tgname='specialist_direct_dispatch_hold' AND tgenabled='O' AND NOT tgisinternal)
 OR to_regprocedure('snapshot_v1.attempt_current_row(text,text,text,text,bigint)') IS NULL
 OR to_regclass('snapshot_v1.customer_api_vault') IS NULL THEN
 RAISE EXCEPTION 'specialist canonical prerequisites unavailable'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.specialist_source_binding(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 role text NOT NULL CHECK(role IN ('A03','A06','A07','A08','A09','A10','A11','A12')),
 worker_actor snapshot_v1.label NOT NULL CHECK(worker_actor~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 reviewer_actor snapshot_v1.label NOT NULL CHECK(reviewer_actor~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 role_job_sha text NOT NULL CHECK(role_job_sha~'^[a-f0-9]{64}$'),
 source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 inputs jsonb NOT NULL CHECK(jsonb_typeof(inputs)='array' AND jsonb_array_length(inputs) BETWEEN 1 AND 8 AND octet_length(inputs::text)<=32768),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at) AND expires_at>approved_at),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK(reviewer_actor<>worker_actor AND reviewer_actor<>subject));
CREATE TABLE snapshot_v1.specialist_source_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.specialist_source_binding(tenant_id,subject,job_id));
CREATE TABLE snapshot_v1.specialist_transport_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'), authority_sha text NOT NULL CHECK(authority_sha~'^[a-f0-9]{64}$'),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 shape_sha text NOT NULL CHECK(shape_sha~'^[a-f0-9]{64}$'),configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),
 credential_ref text NOT NULL CHECK(credential_ref~'^ref-[a-f0-9]{32}$'),credential_generation bigint NOT NULL CHECK(credential_generation>=1),
 owner_decision_sha text NOT NULL CHECK(owner_decision_sha~'^[a-f0-9]{64}$'),launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 epoch bigint NOT NULL CHECK(epoch>=1),expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.specialist_source_binding(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,lease_generation));
CREATE FUNCTION snapshot_v1.specialist_source_rules()
 RETURNS TABLE(role text,kind text,provenance text,producer_role text,required boolean)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 VALUES
 ('A03','GM_strategy_brief','AGENT_ARTIFACT','GM',true),
 ('A03','A06_fact_checked_copy','AGENT_ARTIFACT','A06',true),
 ('A03','A15_exact_artifact_verdict','INDEPENDENT_VERDICT','A15',true),
 ('A06','versioned_product_facts','VERSIONED_FACTS',NULL,true),
 ('A06','approved_offer','OWNER_POLICY',NULL,true),
 ('A06','adult_audience_brief','VERIFIED_JOB_INPUT',NULL,true),
 ('A06','campaign_locale','VERIFIED_JOB_INPUT',NULL,true),
 ('A07','public_marketing_page_snapshot','PUBLIC_EVIDENCE',NULL,true),
 ('A07','authorized_aggregate_search_evidence','AUTHORIZED_AGGREGATE',NULL,false),
 ('A08','public_apple_google_listing_snapshot','PUBLIC_EVIDENCE',NULL,true),
 ('A08','authorized_app_store_aggregate','AUTHORIZED_AGGREGATE',NULL,true),
 ('A08','approved_product_facts','VERSIONED_FACTS',NULL,true),
 ('A09','public_page_snapshot','PUBLIC_EVIDENCE',NULL,true),
 ('A09','authorized_dated_answer_engine_sample','PUBLIC_EVIDENCE',NULL,true),
 ('A09','approved_brand_facts','VERSIONED_FACTS',NULL,true),
 ('A10','approved_adult_program_terms','OWNER_POLICY',NULL,true),
 ('A10','public_partner_evidence','PUBLIC_EVIDENCE',NULL,true),
 ('A11','authorized_apple_ads_aggregate','AUTHORIZED_AGGREGATE',NULL,true),
 ('A11','A13_budget_evidence','AGENT_ARTIFACT','A13',true),
 ('A11','GM_strategy','AGENT_ARTIFACT','GM',true),
 ('A11','A15_exact_artifact_verdict','INDEPENDENT_VERDICT','A15',true),
 ('A11','owner_approved_cap_if_any','OWNER_POLICY',NULL,false),
 ('A12','public_adult_facing_partner_evidence','PUBLIC_EVIDENCE',NULL,true),
 ('A12','approved_brand_policy','OWNER_POLICY',NULL,true)
 $f$;
DO $rls$ DECLARE x text;
 sc constant text:='tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''')';
 roles constant text:='session_user IN (''queue_runtime'',''role_attempt_runtime'',''specialist_response_reviewer'',''specialist_draft_promoter'',''snapshot_owner'') AND ';
BEGIN
 FOREACH x IN ARRAY ARRAY['specialist_source_binding','specialist_source_revoked','specialist_transport_binding'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',x);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',x);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',x);
  EXECUTE format('CREATE POLICY specialist_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s%s)',x,roles,sc);
  EXECUTE format('CREATE POLICY specialist_source_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND %s)',x,sc);
  EXECUTE format('CREATE POLICY specialist_source_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s%s) WITH CHECK(false)',x,roles,sc);
 END LOOP;
END $rls$;
-- No direct raw table grant. Scoped owner-definer policies for current reads.
DO $read$ DECLARE r text;p text;
 ts constant text:='session_user IN (''queue_runtime'',''role_attempt_runtime'',''specialist_response_reviewer'',''specialist_draft_promoter'') AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''')';
 bs constant text:='b.tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND b.subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND b.job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''')';
BEGIN
 FOREACH r IN ARRAY ARRAY['source','read_grant','artifact_receipt','membership','queue_job'] LOOP
  p:=CASE r
   WHEN 'source' THEN ts||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=source.source_ref)'
   WHEN 'read_grant' THEN ts||' AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=read_grant.source_ref)'
   WHEN 'artifact_receipt' THEN ts||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''receipt_id''=artifact_receipt.receipt_id)'
   WHEN 'membership' THEN ts||' AND (EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b WHERE '||bs||' AND membership.subject IN (b.subject,b.worker_actor,b.reviewer_actor)) OR EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND membership.subject IN (i->>''producer_actor'',i->>''reviewer_actor'')))'
   WHEN 'queue_job' THEN ts||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i JOIN snapshot_v1.artifact_receipt a ON (a.tenant_id,a.receipt_id)=(b.tenant_id,i->>''receipt_id'') WHERE '||bs||' AND (queue_job.subject,queue_job.request_key)=(a.job_subject,a.job_key))'
   END;
  EXECUTE format('CREATE POLICY specialist_source_current_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',r,p);
  EXECUTE format('CREATE POLICY specialist_source_current_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',r,p);
 END LOOP;
END $read$;
CREATE FUNCTION snapshot_v1.specialist_source_tuple_sha(doc jsonb) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to('smarton-specialist-input-v1'||E'\n'||coalesce(string_agg(
  concat_ws('|',i->>'kind',i->>'id',i->>'digest',i->>'provenance',coalesce(i->>'producer_role',''),
   coalesce(i->>'producer_actor',''),coalesce(i->>'reviewer_actor',''),coalesce(i->>'target_sha',''),coalesce(i->>'verdict','')),E'\n' ORDER BY (i->>'kind') COLLATE "C"),''),'UTF8')),'hex')
 FROM jsonb_array_elements(doc) i
 $f$;
CREATE FUNCTION snapshot_v1.specialist_source_revoke_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'specialist revoke unavailable' USING ERRCODE='42501';END IF;
 PERFORM FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'specialist revoke unavailable' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE TRIGGER specialist_source_revoke_lock BEFORE INSERT ON snapshot_v1.specialist_source_revoked FOR EACH ROW EXECUTE FUNCTION snapshot_v1.specialist_source_revoke_lock();

CREATE FUNCTION snapshot_v1.specialist_job_claim_source_current(t text,s text,j text,st text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime','specialist_response_reviewer','specialist_draft_promoter') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR (session_user IN ('specialist_response_reviewer','specialist_draft_promoter') AND
   (t,s,j) IS DISTINCT FROM (nullif(current_setting('smarton.specialist_output_tenant',true),''),
   nullif(current_setting('smarton.specialist_output_subject',true),''),nullif(current_setting('smarton.specialist_output_job',true),'')))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$f$;

-- One metadata-only path for all eight. Reuse the exact canonical current
-- role-attempt row (current membership/lease/HELD/operating cap/private vault).
-- A successful row is not dispatch authority and contains no key bytes.
CREATE FUNCTION snapshot_v1.specialist_canonical_transport_candidate(t text,s text,j text,w text,g bigint,st text,
 role_job_hash text,authority_hash text,source_hash text,request_hash text,payload_hash text,shape_hash text)
 RETURNS TABLE(launch_sha text,epoch bigint,owner_decision_sha text,configuration_sha text,credential_ref text,credential_generation bigint,
 expires_at bigint,approved_input integer,input_rate bigint,output_rate bigint,owner_cap bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.role_attempt_grant%ROWTYPE;b snapshot_v1.specialist_source_binding%ROWTYPE;x snapshot_v1.specialist_transport_binding%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;v snapshot_v1.customer_api_vault%ROWTYPE;z snapshot_v1.role_attempt%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR snapshot_v1.specialist_job_claim_source_current(t,s,j,st,w) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO a FROM snapshot_v1.specialist_attempt_current_row(t,s,j,w,g);
 IF NOT FOUND OR a.fixture_only OR a.role<>st OR a.policy_version<>'specialist-draft-v1' OR a.route<>'gpt-primary'
 OR (a.role_job_sha256,a.authority_sha256) IS DISTINCT FROM (role_job_hash,authority_hash) THEN RETURN;END IF;
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id)=(t,s,j) FOR SHARE;
 IF NOT FOUND OR (b.role_job_sha,b.source_sha) IS DISTINCT FROM (role_job_hash,source_hash) THEN RETURN;END IF;
 SELECT * INTO x FROM snapshot_v1.specialist_transport_binding WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR SHARE;
 IF NOT FOUND OR x.expires_at<=clock_timestamp() OR x.owner_decision_sha IS DISTINCT FROM snapshot_v1.specialist_owner_decision_sha(t,s,j) OR (x.source_sha,x.authority_sha,x.request_sha,x.payload_sha,x.shape_sha) IS DISTINCT FROM (source_hash,authority_hash,request_hash,payload_hash,shape_hash)
 THEN RETURN;END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR SHARE;
 IF NOT FOUND OR NOT p.active OR (p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref) IS DISTINCT FROM (request_hash,payload_hash,x.configuration_sha,x.credential_ref) THEN RETURN;END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR (v.key_ref,v.generation) IS DISTINCT FROM (x.credential_ref,x.credential_generation) THEN RETURN;END IF;
 SELECT * INTO z FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id,lease_generation,worker_actor)=(t,s,j,g,w) FOR SHARE;
 IF NOT FOUND OR z.state NOT IN ('CLAIMED','PRESEND') OR (z.request_sha256,z.authority_sha256,z.reservation_id,z.idempotency_key) IS DISTINCT FROM (request_hash,authority_hash,a.reservation_id,a.idempotency_key) THEN RETURN;END IF;
 RETURN QUERY SELECT x.launch_sha,x.epoch,x.owner_decision_sha,x.configuration_sha,x.credential_ref,x.credential_generation,
 least(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at,floor(extract(epoch FROM b.expires_at))::bigint,
 floor(extract(epoch FROM x.expires_at))::bigint,floor(extract(epoch FROM p.expires_at))::bigint),
 p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
END;$f$;

-- DAG-owned reserved sp1-* direct dispatch guard is a required prerequisite.
REVOKE ALL ON FUNCTION snapshot_v1.specialist_source_rules(),snapshot_v1.specialist_source_tuple_sha(jsonb),snapshot_v1.specialist_source_revoke_lock(),
 snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text),
 snapshot_v1.specialist_canonical_transport_candidate(text,text,text,text,bigint,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.specialist_canonical_transport_candidate(text,text,text,text,bigint,text,text,text,text,text,text,text) TO role_attempt_runtime;
COMMIT;
