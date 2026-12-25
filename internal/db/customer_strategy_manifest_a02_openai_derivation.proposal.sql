-- OPENAI fresh alternate A02 profile; co-install with A01/A13 alternate and shared config registry.
-- A02 separate stage-bound proposal. Later independent exact plan approval is required, not full automatic handover.
-- No changes to A01/generic gate privilege, no canonical helper override, no actual send.
BEGIN;
DO $pre$ BEGIN IF to_regclass('snapshot_v1.managed_openai_review_configuration') IS NULL OR to_regprocedure('snapshot_v1.manifest_a13_openai_config_revocation_lock()') IS NULL OR to_regprocedure('snapshot_v1.manifest_a01_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)') IS NULL THEN RAISE EXCEPTION 'OpenAI A01/A13 shared registry prerequisites';END IF;END $pre$;
DO $pre$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='customer_strategy_manifest_a02_gate' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'A02 gate prerequisites';END IF;END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
-- The mirrored lineage verifier is tied to the exact audited canonical selected-provider
-- helper bodies. Installation and use refuse any unknown replacement; do not rewrite those helpers.
CREATE FUNCTION snapshot_v1.manifest_a02_canonical_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0)),false)
 FROM (VALUES
 ('snapshot_v1.a02_sources_current(text,text,text,text,bigint,text,bigint,text)','a09c1a0070876a770be19d1b75340996bf677b86b34fb5fbe213629bc694b6e6',false),
 ('snapshot_v1.reserve_a02_operating(text,text,text,text,bigint,text,bigint,text)','25f03f47e2702565ba40f2048d1d8c288a364724b5f21c8ee5e223686b336142',true),
 ('snapshot_v1.a01_accepted_public_source(text,text,text,bigint,text)','38a3b96a2d222e12c131a4fc510e13b40b202509c2f620c95720755b93cb38de',false),
 ('snapshot_v1.a01_derived_bind(text,text)','1635361abe35c38e2cefc8401c9d16eff0b6613e2abce18565348eb0f201d5ae',false),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false)) v(sig,digest,definer)
 JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_canonical_pins() FROM PUBLIC;
DO $pin$ BEGIN IF NOT snapshot_v1.manifest_a02_canonical_pins() THEN RAISE EXCEPTION 'manifest A02 canonical source pin mismatch';END IF;END $pin$;
CREATE TABLE snapshot_v1.customer_strategy_manifest_a02_plan(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
CREATE TABLE snapshot_v1.customer_strategy_manifest_a02_binding(
 gate_login name PRIMARY KEY CHECK(gate_login='customer_strategy_manifest_a02_gate'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest_a02_plan(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a02_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a02_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a02_binding FROM PUBLIC;
CREATE POLICY manifest_a02_binding_read ON snapshot_v1.customer_strategy_manifest_a02_binding FOR SELECT TO snapshot_owner USING(session_user=gate_login OR session_user='snapshot_owner');
CREATE POLICY manifest_a02_binding_write ON snapshot_v1.customer_strategy_manifest_a02_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a02_plan ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a02_plan FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a02_plan FROM PUBLIC;
CREATE POLICY manifest_a02_plan_read ON snapshot_v1.customer_strategy_manifest_a02_plan FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','customer_strategy_limit_admin','customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a02_plan_write ON snapshot_v1.customer_strategy_manifest_a02_plan FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_limit_admin' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
-- A plan contains only the canonical grant fields and the three binding digests, never raw prompts or credentials.
CREATE FUNCTION snapshot_v1.manifest_a02_plan_shape(p jsonb) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g jsonb;v jsonb;
BEGIN
 IF p IS NULL OR jsonb_typeof(p)<>'object' OR octet_length(p::text)>16384 OR (SELECT count(*) FROM jsonb_object_keys(p))<>2 OR NOT p ?& ARRAY['grant','provider'] THEN RETURN false;END IF;
 g:=p->'grant';v:=p->'provider';
 IF jsonb_typeof(g)<>'object' OR jsonb_typeof(v)<>'object' THEN RETURN false;END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(g))<>32 OR NOT g ?& ARRAY['tenant_id','subject','job_id','worker_actor','lease_generation','role','skill','version','skill_sha256','envelope_sha256','manifest_sha256','role_job_sha256','authority_sha256','policy_version','scope_grant_id','scope_generation','reservation_id','reservation_generation','reserved_microusd','model','route','idempotency_key','deadline','lease_until','grant_expires_at','reservation_expires_at','max_input_tokens','max_output_tokens','fixture_only','active','kill_switch_clear','inputs_reviewed'] OR (SELECT count(*) FROM jsonb_object_keys(v))<>3 OR NOT v ?& ARRAY['request_sha256','payload_sha256','evidence_sha256']
 OR coalesce(v->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(v->>'payload_sha256','')!~'^[a-f0-9]{64}$' OR jsonb_typeof(v->'evidence_sha256')<>'array' THEN RETURN false;END IF;
 IF jsonb_array_length(v->'evidence_sha256')<>3 OR EXISTS(SELECT 1 FROM jsonb_array_elements(v->'evidence_sha256') x WHERE jsonb_typeof(x)<>'string' OR trim(both '"' from x::text)!~'^[a-f0-9]{64}$') THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_plan_shape(jsonb) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.approve_manifest_a02_plan(s text,k text,j text,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;t text;q snapshot_v1.queue_grant%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR j IS NULL OR NOT snapshot_v1.manifest_a02_plan_shape(p) OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.manifest_a02_canonical_pins() THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 t:=actor.tenant_id;IF (p->'grant'->>'tenant_id',p->'grant'->>'subject',p->'grant'->>'job_id',p->'grant'->>'role') IS DISTINCT FROM (t,s,j,'A02'::text) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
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
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage,y.state,y.generation)=(t,s,k,j,'A02','PLANNED',0))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,k,'A01','ACCEPTED')) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_a02_plan(tenant_id,subject,request_key,job_id,owner_actor,execution_plan_sha,execution_plan) VALUES(t,s,k,j,actor.actor,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb) TO customer_strategy_limit_admin;
CREATE TABLE snapshot_v1.customer_strategy_manifest_a02_prepared(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),execution_plan jsonb NOT NULL,prepared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 CHECK(execution_plan_sha=encode(sha256(convert_to(execution_plan::text,'UTF8')),'hex')));
ALTER TABLE snapshot_v1.customer_strategy_manifest_a02_prepared ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_a02_prepared FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_a02_prepared FROM PUBLIC;
CREATE POLICY manifest_a02_prepared_read ON snapshot_v1.customer_strategy_manifest_a02_prepared FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a02_gate','a02_hold_writer') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a02_prepared_add ON snapshot_v1.customer_strategy_manifest_a02_prepared FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_manifest_a02_gate' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a02_job',true),''));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a02_source_approval','a02_source_snapshot','a02_source_revocation','a01_public_derived','a01_public_derived_consent','a01_public_derived_revoke','a01_output_source','a01_public_approval','a01_public_snapshot','a01_public_revocation','artifact_receipt','customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit','membership','queue_grant','queue_job','customer_api_vault','a02_hold_approval','a02_hold_binding','role_attempt_grant','production_provider_approval','reservation','outbox'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_manifest_a02_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a02_hold_approval','role_attempt_grant','production_provider_approval'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_manifest_a02_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.manifest_a02_job'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['reservation','outbox','customer_strategy_principal','membership','queue_grant','queue_job' ,'customer_api_vault'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_hold_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user=''customer_strategy_manifest_a02_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
END $pol$;
CREATE FUNCTION snapshot_v1.manifest_a02_accepted_a01(t text,s text,j text,g bigint,parent_id text)
 RETURNS TABLE(summary bytea,expiry bigint,producer text,review_id text,review_sha text,review_actor text,proof_id text,proof_sha text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; verdict snapshot_v1.artifact_receipt%ROWTYPE;
 proof snapshot_v1.artifact_receipt%ROWTYPE; m snapshot_v1.membership%ROWTYPE; link snapshot_v1.a01_output_source%ROWTYPE;
 a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE; n bigint; captured bigint; rid text;
 ids text[]; shas text[]:=ARRAY[]::text[]; kinds text[]:=ARRAY[]::text[]; observations jsonb:='[]'::jsonb; expires bigint:=253402300799;
 expected_proof text; expected_verdict text; doc jsonb;
 BEGIN
 IF session_user<>'customer_strategy_manifest_a02_gate' OR NOT snapshot_v1.recovery_is_open() OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR parent_id IS NULL OR parent_id !~ '^draft-[a-f0-9]{64}$' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>g OR q.producer IS NULL OR q.reviewer IS NULL OR q.producer=q.reviewer THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=parent_id;
 IF NOT FOUND OR p.provenance<>'AGENT_ARTIFACT' OR p.actor_role<>'A01' OR p.kind<>'A01_competitor_profile'
 OR p.digest IS DISTINCT FROM q.draft_sha256 OR p.actor_id IS DISTINCT FROM q.producer THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=p.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN; END IF;
 SELECT * INTO verdict FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g
 AND target_id=p.receipt_id AND provenance='INDEPENDENT_VERDICT' AND kind='A15_exact_artifact_verdict' AND actor_role='A15'
 AND target_sha256=p.digest AND target_producer=p.actor_id AND actor_id=q.reviewer AND snapshot_v1.artifact_receipt.verdict='PASS';
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=verdict.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_reviewer_A15' OR verdict.actor_id=p.actor_id THEN RETURN; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g
 AND receipt_id=verdict.evidence_id AND provenance='VERIFIED_TEST_EVIDENCE' AND kind='exact_test_evidence'
 AND actor_role='EVIDENCE' AND target_id=p.receipt_id AND target_sha256=p.digest AND target_producer=p.actor_id;
 IF NOT FOUND OR proof.actor_id=verdict.actor_id OR proof.actor_id=p.actor_id THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=proof.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_evidence' THEN RETURN; END IF;
 SELECT array_agg(x.source_receipt_id ORDER BY x.source_receipt_id) INTO ids FROM snapshot_v1.a01_output_source x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
   SELECT * INTO link FROM snapshot_v1.a01_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND x.artifact_receipt_id=parent_id AND x.source_receipt_id=rid;
   IF NOT FOUND OR link.source_kind=ANY(kinds) THEN RETURN; END IF;
   SELECT * INTO a FROM snapshot_v1.a01_public_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.kind,a.normalized_sha256) IS DISTINCT FROM
      (j,p.actor_id::text,g,link.source_kind,link.source_sha256)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid) THEN RETURN; END IF;
   SELECT * INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 THEN RETURN; END IF;
   doc:=convert_from(v.content,'UTF8')::jsonb;
   captured:=(doc->>'capturedAtUtcEpoch')::bigint;n:=floor(extract(epoch FROM clock_timestamp()));
   IF captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN; END IF;
   expires:=least(expires,a.consent_until,captured+604800);
   kinds:=array_append(kinds,v.kind);shas:=array_append(shas,v.normalized_sha256);
   -- Only approved typed source records, never the model's free text.
   observations:=observations||jsonb_build_array(jsonb_build_object('kind',v.kind,'sourceReceiptId',rid,'sourceSha256',v.normalized_sha256,
      'sourceUrl',doc->>'sourceUrl','capturedAtUtcEpoch',captured,'observation',doc->>'observation','channel',doc->>'channel'));
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(kinds) AND 'lawful_ad_library_observations'=ANY(kinds)) THEN RETURN; END IF;
 expected_proof:=encode(sha256(convert_to('a01-public-content-v1:'||p.digest||':'||shas[1]||':'||shas[2],'UTF8')),'hex');
 expected_verdict:=encode(sha256(convert_to('a01-public-review-pass-v1:'||p.digest||':'||proof.digest||':'||verdict.actor_id,'UTF8')),'hex');
 IF proof.digest<>expected_proof OR verdict.digest<>expected_verdict OR expires<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT convert_to(jsonb_build_object('schema',1,'kind','A01_public_competitor_profile','parentArtifactSha256',p.digest,
   'independentReviewSha256',verdict.digest,'sourceObservations',observations,'audience','adult_general_only',
   'classification','public_observations_only','executionAuthorized',false)::text,'UTF8'),
   expires,p.actor_id::text,verdict.receipt_id,verdict.digest,verdict.actor_id::text,proof.receipt_id,proof.digest;
 END;$fn$;

CREATE FUNCTION snapshot_v1.manifest_a02_source_proof(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE; src record;
 ids text[]; rid text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint; m snapshot_v1.membership%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; derived_ids text[]; rows_value jsonb:='[]'::jsonb;digests jsonb:='[]'::jsonb;
 BEGIN
 IF session_user<>'customer_strategy_manifest_a02_gate'
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open()
 OR (session_user IN ('role_attempt_runtime','a02_promotion_writer') AND
     (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))) THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a02_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' THEN RETURN NULL; END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a02_source_approval x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,330202));
   SELECT * INTO a FROM snapshot_v1.a02_source_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
       IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,'openai'::text)
       OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=rid) THEN RETURN NULL; END IF;
   SELECT * INTO v FROM snapshot_v1.a02_source_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>v.normalized_sha256
       OR a.kind=ANY(seen) THEN RETURN NULL; END IF;
   n:=floor(extract(epoch FROM clock_timestamp()));
   IF a.kind='adult_audience_aggregate' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'periodEndUtcEpoch')::bigint;
     IF captured>n OR captured<n-2419200 OR v.period_start+604800<>captured THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2419200);
   ELSIF a.kind='approved_market_priorities' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'effectiveAtUtcEpoch')::bigint;
     IF captured>n OR captured<n-2592000 THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2592000);
   ELSE RETURN NULL; END IF;
   seen:=array_append(seen,a.kind); rows_value:=rows_value||jsonb_build_array(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at));digests:=digests||to_jsonb(a.normalized_sha256);
 END LOOP;
 IF NOT ('adult_audience_aggregate'=ANY(seen) AND 'approved_market_priorities'=ANY(seen)) THEN RETURN NULL; END IF;
 SELECT array_agg(x.derived_id ORDER BY x.derived_id) INTO derived_ids FROM snapshot_v1.a01_public_derived_consent x
 WHERE x.tenant_id=t AND x.subject=s AND x.target_job=j AND x.target_generation=g;
 IF cardinality(derived_ids) IS DISTINCT FROM 1 THEN RETURN NULL; END IF;
 rid:=derived_ids[1];
 SELECT x.* INTO d FROM snapshot_v1.a01_public_derived x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid;
 IF NOT FOUND OR d.source_producer=w OR encode(sha256(d.content),'hex')<>d.digest THEN RETURN NULL; END IF;
 -- 031 exact independent A15 proof, current original public source consents and
 -- accepted A01 predecessor; same lineage helper and locks, not a copied alias.
 SELECT * INTO src FROM snapshot_v1.manifest_a02_accepted_a01(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content OR src.review_id<>d.review_receipt_id OR src.review_sha<>d.review_sha256
 OR src.proof_id<>d.proof_receipt_id OR src.proof_sha<>d.proof_sha256 OR src.producer<>d.source_producer THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid||':'||j||':'||g,310101));
 SELECT x.* INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g;
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider)
 IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,d.digest,'openai'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_revoke x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g) THEN RETURN NULL; END IF;
 SELECT x.* INTO q FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job THEN RETURN NULL; END IF;
 expires:=least(expires,c.expires_epoch,src.expiry);
 IF expires<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 rows_value:=rows_value||jsonb_build_array(jsonb_build_array(to_jsonb(c),to_jsonb(d)-'content'));digests:=digests||to_jsonb(d.digest); RETURN jsonb_build_object('sha',encode(sha256(convert_to(rows_value::text,'UTF8')),'hex'),'digests',digests,'expires',expires);
 END;$fn$;

-- A13 retains its original single independent metadata reader binding. A02
-- has a distinct immutable offline stage-review row; no new runtime login.
CREATE TABLE snapshot_v1.managed_openai_a02_review_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A02'),reviewer_actor snapshot_v1.label NOT NULL,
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
ALTER TABLE snapshot_v1.managed_openai_a02_review_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.managed_openai_a02_review_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.managed_openai_a02_review_binding FROM PUBLIC;
CREATE POLICY openai_a02_review_offline_binding ON snapshot_v1.managed_openai_a02_review_binding FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.openai_meta_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_meta_subject',true),'') AND request_key=nullif(current_setting('smarton.openai_meta_request',true),''));
-- Exact provider-specific current reviewed configuration, bound to the A02 plan.
-- No direct grants; same config revocation lock used by independent offline revoke.
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['managed_openai_review_configuration','managed_openai_review_config_revoked','managed_openai_a02_review_binding'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_openai_registry_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_manifest_a02_gate'',''a02_hold_writer'',''role_attempt_runtime'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a02_openai_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_a02_reviewer',true),''));
CREATE POLICY manifest_a02_openai_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.openai_a02_reviewer',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a02_openai_vault_read ON snapshot_v1.customer_api_vault FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),''));
CREATE POLICY manifest_a02_openai_vault_lock ON snapshot_v1.customer_api_vault FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a02_openai_config(t text,s text,k text,j text,w jsonb,g snapshot_v1.role_attempt_grant) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_a02_review_binding%ROWTYPE;r snapshot_v1.managed_openai_review_configuration%ROWTYPE;d jsonb;c jsonb;ma snapshot_v1.customer_strategy_manifest%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime')
 OR w->>'provider' IS DISTINCT FROM 'openai' OR g.model IS DISTINCT FROM w->>'model' OR g.model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%'
 OR (g.tenant_id,g.subject,g.job_id,g.role) IS DISTINCT FROM (t,s,j,'A02'::text)
 OR (g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.reserved_microusd IS NULL)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger tr JOIN pg_proc fn ON fn.oid=tr.tgfoid WHERE tr.tgrelid='snapshot_v1.managed_openai_review_config_revoked'::regclass AND tr.tgname='manifest_a13_openai_config_revocation_lock' AND tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0 AND fn.oid=to_regprocedure('snapshot_v1.manifest_a13_openai_config_revocation_lock()') AND fn.prosecdef AND pg_get_userbyid(fn.proowner)='snapshot_owner' AND encode(sha256(convert_to(fn.prosrc,'UTF8')),'hex')='eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1')
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('managed-openai-config:'||t||':'||(w->>'config_sha'),0))
 THEN RETURN NULL;END IF;
 SELECT * INTO ma FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR ma.envelope->'A02' IS DISTINCT FROM w THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.managed_openai_a02_review_binding x
 WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.stage,x.configuration_sha,x.source_sha,x.max_input_tokens,x.max_output_tokens,x.cap_micro)
 =(t,s,k,j,'A02',w->>'config_sha',w->>'source_version_sha',g.max_input_tokens,g.max_output_tokens,g.reserved_microusd);
 IF NOT FOUND OR b.reviewer_actor IN (ma.owner_actor,ma.operator_actor,s,g.worker_actor) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.openai_a02_reviewer',b.reviewer_actor,true);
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
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant) FROM PUBLIC;


CREATE FUNCTION snapshot_v1.manifest_a02_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_a02_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;cfg jsonb;proof jsonb;provider jsonb;stop bigint;n bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_a02_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR NOT snapshot_v1.manifest_a02_plan_shape(p) OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.manifest_a02_canonical_pins() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)')::oid,to_regprocedure('snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb)')::oid])) AND has_function_privilege(session_user,f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_a02_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key,b.job_id) IS DISTINCT FROM (t,s,k,j) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a02_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.envelope->'A02' IS DISTINCT FROM w OR w->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR w->>'model' LIKE 'gpt-fixture%'
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan o WHERE (o.tenant_id,o.subject,o.request_key,o.job_id,o.owner_actor,o.execution_plan)=(t,s,k,j,m.owner_actor,p)) OR jsonb_typeof(p)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(p))<>2
 OR jsonb_typeof(p->'grant')<>'object' OR jsonb_typeof(p->'provider')<>'object' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.policy_version,g.model,g.route,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed,g.reservation_generation)
 IS DISTINCT FROM (t,s,j,1::bigint,'A02'::text,'marketing-customer-research'::text,'w10-v1'::text,'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0'::text,'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'::text,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'::text,'role-artifact-v2'::text,w->>'model','gpt-primary'::text,false,true,true,true,1::bigint)
 OR g.worker_actor IS NULL OR g.scope_grant_id IS NULL OR g.scope_generation IS NULL OR g.scope_generation<1 OR g.reservation_id IS NULL OR g.idempotency_key IS NULL
 OR g.role_job_sha256 IS NULL OR g.authority_sha256 IS NULL OR g.role_job_sha256!~'^[a-f0-9]{64}$' OR g.authority_sha256!~'^[a-f0-9]{64}$'
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<10000 OR g.reserved_microusd%10000<>0 OR g.reserved_microusd>(w->>'cap_micro')::bigint
 OR g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.max_input_tokens<1 OR g.max_output_tokens NOT BETWEEN 1 AND 4096 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>1048576
 OR g.max_input_tokens>100000
 OR (SELECT count(*) FROM jsonb_object_keys(provider))<>3 OR coalesce(provider->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(provider->>'payload_sha256','')!~'^[a-f0-9]{64}$' OR jsonb_typeof(provider->'evidence_sha256')<>'array' THEN RETURN false;END IF;
 -- Same independently enrolled principal/member/grant locks and common tenant policy lock as metadata admission.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A02')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A02')))<>4 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,'A02')) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a02_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state,y.request_key)=(t,s,k,'A01','ACCEPTED',job.predecessor)) THEN RETURN false;END IF;
 proof:=snapshot_v1.manifest_a02_source_proof(t,s,j,g.worker_actor,1,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha'
 OR (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(proof->'digests') x) IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=least(floor(extract(epoch FROM least(m.expires_at,q.expires_at,l.valid_until,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint,(proof->>'expires')::bigint);
 IF g.lease_until IS NULL OR g.grant_expires_at IS NULL OR g.reservation_expires_at IS NULL OR g.lease_until<=n OR g.lease_until>n+60 OR g.lease_until>least(g.grant_expires_at,g.reservation_expires_at)
 OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>stop OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=n THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.prepare_manifest_a02(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.manifest_a02_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,k,'A02',g.reserved_microusd)) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_prepared x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.manifest_a02_job',j,true);PERFORM set_config('smarton.tenant',t,true);
 INSERT INTO snapshot_v1.a02_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until)
 VALUES(t,s,j,g.worker_actor,1,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd/10000,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until);
 INSERT INTO snapshot_v1.customer_strategy_manifest_a02_prepared(tenant_id,subject,request_key,job_id,execution_plan_sha,execution_plan) VALUES(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p);
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.derive_manifest_a02(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;h snapshot_v1.a02_hold_approval%ROWTYPE;provider jsonb;cfg jsonb;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.manifest_a02_plan_current(t,s,k,j,w,p) THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,k,j,encode(sha256(convert_to(p::text,'UTF8')),'hex'),p))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,k,'A02',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a02_hold_approval a JOIN snapshot_v1.a02_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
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
 cfg:=snapshot_v1.manifest_a02_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed';END IF;
 INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
 VALUES(t,s,j,1,g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until));
 RETURN true;
END;$f$;
-- Existing A02 holder remains the only budget mutation path. A revoked/ended manifest must roll back its attempted hold binding
-- in the same transaction as budget_apply (including the reservation and outbox), rather than leave money held.
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_holder_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''a02_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a02_holder_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='a02_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a02_hold_binding_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;h snapshot_v1.a02_hold_approval%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a02_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;plan_key text;queue_until timestamptz;config_until timestamptz;job_until timestamptz;cfg jsonb;
BEGIN
 IF session_user<>'a02_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 -- The immutable approved plan is the authority marker, even if a mapped row is absent.
 SELECT x.request_key INTO plan_key FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN RETURN NEW;END IF;
 IF NOT snapshot_v1.manifest_a02_canonical_pins() THEN RAISE EXCEPTION 'manifest A02 hold canonical source pin mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest mm WHERE (mm.tenant_id,mm.subject,mm.request_key)=(NEW.tenant_id,NEW.subject,plan_key);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold manifest missing' USING ERRCODE='42501';END IF;
 -- Same shared policy lock as all owner revocations, version changes and manifest approval.
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||NEW.tenant_id,0)) THEN RAISE EXCEPTION 'manifest A02 hold policy busy' USING ERRCODE='42501';END IF;
 w:=m.envelope->'A02';
 -- Canonical holder already holds the vault row by reference. Explicitly lock and bind
 -- the exact generation; a same-ref rotation cannot borrow the old plan.
 PERFORM 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold credential generation changed' USING ERRCODE='42501';END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;

 SELECT x.expires_at INTO queue_until FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(NEW.tenant_id,NEW.subject) AND x.active AND x.expires_at>clock_timestamp() FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold queue grant changed' USING ERRCODE='42501';END IF;
 SELECT x.deadline INTO job_until FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation)=(NEW.tenant_id,NEW.subject,NEW.job_id,'PLANNED',0) FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold queue job changed' USING ERRCODE='42501';END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=NEW.tenant_id ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,m.expires_at)<=clock_timestamp()
 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(NEW.tenant_id,NEW.subject,m.request_key)
 OR NOT snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.job_id)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(NEW.tenant_id,NEW.subject,m.request_key,'A01','ACCEPTED'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')))<>3
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.generation=(w->>'credential_generation')::bigint AND x.key_ref=w->>'credential_ref')
 THEN RAISE EXCEPTION 'manifest A02 hold authority changed' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a02_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,(SELECT o.execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a02_plan o WHERE (o.tenant_id,o.subject,o.request_key,o.job_id)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id)));
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 preparation receipt missing' USING ERRCODE='42501';END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 cfg:=snapshot_v1.manifest_a02_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed' USING ERRCODE='42501';END IF;
 config_until:=to_timestamp((cfg->>'expires_at')::bigint);
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,queue_until,config_until,job_until)))::bigint
 OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'manifest A02 hold expiry bounds changed' USING ERRCODE='42501';END IF;
 SELECT * INTO h FROM snapshot_v1.a02_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 OR h.amount*10000>(w->>'cap_micro')::bigint OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used u WHERE
 (u.tenant_id,u.subject,u.request_key,u.stage,u.cap_micro)=(NEW.tenant_id,NEW.subject,m.request_key,'A02',h.amount*10000))
 THEN RAISE EXCEPTION 'manifest A02 hold receipt mismatch' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_hold_binding_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a02_hold_binding_fence BEFORE INSERT ON snapshot_v1.a02_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a02_hold_binding_fence();
-- Even with exact derived authority, no autonomous provider send may occur in this proposal.
CREATE FUNCTION snapshot_v1.manifest_a02_dispatch_stopped() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan pp WHERE (pp.tenant_id,pp.subject,pp.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 THEN RAISE EXCEPTION 'manifest A02 send remains disabled' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE TRIGGER manifest_a02_dispatch_stopped BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a02_dispatch_stopped();
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_source_proof(text,text,text,text,bigint,text,bigint,text),snapshot_v1.manifest_a02_accepted_a01(text,text,text,bigint,text),snapshot_v1.manifest_a02_plan_current(text,text,text,text,jsonb,jsonb),snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb),snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb),snapshot_v1.manifest_a02_dispatch_stopped() FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_manifest_a02_gate;
GRANT EXECUTE ON FUNCTION snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb),snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb) TO customer_strategy_manifest_a02_gate;
COMMIT;
