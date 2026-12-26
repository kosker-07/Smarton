-- Corrected115 new scoped application metadata model, owner-only review.
-- No actual reviewer role or grants, no legacy singleton binding/transport,
-- no key/ciphertext reads, network/provider or GM changes. Default-off.
BEGIN;
DO $install$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_metadata_admission_v1') IS NOT NULL
 OR to_regnamespace('current115_metadata_owner_v1') IS NULL
 OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM false
 OR (SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker m
  WHERE m.scope='SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1'
    AND m.plan_sha256='e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58'
    AND m.system_identifier=(SELECT system_identifier::text FROM pg_control_system()))<>1
 OR (SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal)<>230
 OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true
 OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a','v'),
 ('snapshot_v1.manifest_transport_identity(text,text,text)','e8b6f8f83124612d1d674f3d5cb78fe6d09aab115dd9f4fb74a8937c68d98511','v'),
 ('snapshot_v1.manifest_transport_catalog()','e5b02e670dae09f91cb1c271e3c763e93400b9489b2107fc322d8f60451b3524','s'),
 ('snapshot_v1.manifest_launch_prerequisites()','09b553d4af5a71afae9106a5b66eedac2bfc37e8a658faab237319763f5296fd','s'),
 ('snapshot_v1.broker_metadata_prerequisites()','2f4f8619f9bc6ff7dffb7692438aecb2f9056e1ae82254a85ea47c8e69efe51e','s')
 ) v(sig,digest,vol) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.provolatile::text=v.vol
 AND NOT p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1
 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>5
 OR EXISTS(SELECT FROM current115_metadata_owner_v1.owner_decision)
 OR EXISTS(SELECT FROM current115_metadata_owner_v1.revoked)
 OR EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding)
 OR EXISTS(SELECT FROM snapshot_v1.production_dispatch)
 OR EXISTS(SELECT FROM snapshot_v1.production_usage_receipt)
 THEN RAISE EXCEPTION 'current115 metadata application review unavailable'; END IF;
END $install$;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_metadata_admission_v1;
REVOKE ALL ON SCHEMA current115_metadata_admission_v1 FROM PUBLIC;
CREATE FUNCTION current115_metadata_admission_v1.enabled() RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;

CREATE TABLE current115_metadata_admission_v1.review_challenge(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 intent_sha text NOT NULL CHECK(intent_sha~'^[a-f0-9]{64}$'),intent jsonb NOT NULL,
 nonce_sha text NOT NULL UNIQUE CHECK(nonce_sha~'^[a-f0-9]{64}$'),
 identity_policy_sha text NOT NULL CHECK(identity_policy_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(intent_sha),CHECK(expires_at>opened_at)
);
CREATE TABLE current115_metadata_admission_v1.review_decision(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 intent_sha text NOT NULL UNIQUE CHECK(intent_sha~'^[a-f0-9]{64}$'),nonce_sha text NOT NULL UNIQUE CHECK(nonce_sha~'^[a-f0-9]{64}$'),
 reviewer_actor snapshot_v1.label NOT NULL,identity_policy_sha text NOT NULL CHECK(identity_policy_sha~'^[a-f0-9]{64}$'),
 action_sha text NOT NULL UNIQUE CHECK(action_sha~'^[a-f0-9]{64}$'),action_until bigint NOT NULL CHECK(action_until>0),
 identity_sha text NOT NULL UNIQUE CHECK(identity_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),CHECK(expires_at>reviewed_at AND expires_at<=to_timestamp(action_until)),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES current115_metadata_admission_v1.review_challenge(tenant_id,subject,request_key)
);
CREATE TABLE current115_metadata_admission_v1.enrollment(
 epoch bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 generation bigint NOT NULL CHECK(generation=1),worker_actor snapshot_v1.label NOT NULL,reviewer_actor snapshot_v1.label NOT NULL,broker_actor snapshot_v1.label NOT NULL,
 intent_sha text NOT NULL UNIQUE CHECK(intent_sha~'^[a-f0-9]{64}$'),manifest_sha text NOT NULL CHECK(manifest_sha~'^[a-f0-9]{64}$'),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),action_sha text NOT NULL CHECK(action_sha~'^[a-f0-9]{64}$'),identity_sha text NOT NULL CHECK(identity_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 metadata_only boolean NOT NULL DEFAULT true CHECK(metadata_only),execution_authorized boolean NOT NULL DEFAULT false CHECK(NOT execution_authorized),
 legacy_binding_authorized boolean NOT NULL DEFAULT false CHECK(NOT legacy_binding_authorized),
 UNIQUE(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id,generation),CHECK(expires_at>enrolled_at),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key)
);
CREATE TABLE current115_metadata_admission_v1.revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 revoked_by snapshot_v1.label NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES current115_metadata_admission_v1.review_challenge(tenant_id,subject,request_key)
);
DO $policies$
DECLARE rel text;scope constant text:='tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['review_challenge','review_decision','enrollment','revoked'] LOOP
  EXECUTE format('ALTER TABLE current115_metadata_admission_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_metadata_admission_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_metadata_admission_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY exact_read ON current115_metadata_admission_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_starter'',''customer_strategy_limit_admin'',''role_attempt_runtime'',''customer_strategy_metadata_review_service'') AND %s)',rel,scope);
 END LOOP;
 EXECUTE format('CREATE POLICY challenge_insert ON current115_metadata_admission_v1.review_challenge FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_starter'' AND %s)',scope);
 EXECUTE format('CREATE POLICY decision_insert ON current115_metadata_admission_v1.review_decision FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_metadata_review_service'' AND %s)',scope);
 EXECUTE format('CREATE POLICY enrollment_insert ON current115_metadata_admission_v1.enrollment FOR INSERT TO snapshot_owner WITH CHECK(session_user=''role_attempt_runtime'' AND %s)',scope);
 EXECUTE format('CREATE POLICY revoke_insert ON current115_metadata_admission_v1.revoked FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_limit_admin'' AND %s)',scope);
 CREATE POLICY challenge_exact_nonce_lookup ON current115_metadata_admission_v1.review_challenge FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_metadata_review_service' AND nonce_sha=nullif(current_setting('smarton.metadata_admit_nonce',true),''));
 -- Add read-only policies only to the NEW owner-decision schema, never legacy.
 FOREACH rel IN ARRAY ARRAY['owner_decision','revoked'] LOOP
  EXECUTE format('CREATE POLICY metadata_current_scope_read ON current115_metadata_owner_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_starter'',''role_attempt_runtime'',''customer_strategy_metadata_review_service'') AND %s)',rel,scope);
 END LOOP;
END $policies$;
CREATE FUNCTION current115_metadata_admission_v1.immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'metadata review record immutable';END;$f$;
DO $triggers$
DECLARE rel text;BEGIN
 FOREACH rel IN ARRAY ARRAY['review_challenge','review_decision','enrollment','revoked'] LOOP
  EXECUTE format('CREATE TRIGGER immutable_record BEFORE UPDATE OR DELETE ON current115_metadata_admission_v1.%I FOR EACH ROW EXECUTE FUNCTION current115_metadata_admission_v1.immutable()',rel);
 END LOOP;
END $triggers$;
CREATE FUNCTION current115_metadata_admission_v1.scope_set(t text,s text,k text) RETURNS void
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.metadata_admit_tenant',t,true);PERFORM set_config('smarton.metadata_admit_subject',s,true);
 PERFORM set_config('smarton.metadata_admit_request',k,true);
END;$f$;
CREATE FUNCTION current115_metadata_admission_v1.capture_scope() RETURNS jsonb LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT jsonb_object_agg(guc,coalesce(current_setting(guc,true),''))
 FROM unnest(ARRAY['smarton.tenant','smarton.strategy_actor','smarton.run_tenant','smarton.request_subject','smarton.metadata_admit_tenant','smarton.metadata_admit_subject','smarton.metadata_admit_request','smarton.metadata_admit_nonce','smarton.metadata_ui_state','smarton.broker_job','smarton.metadata_owner_tenant','smarton.metadata_owner_subject','smarton.metadata_owner_request','smarton.manifest_transport_job','smarton.manifest_a01_runtime_job','smarton.manifest_a01_runtime_plan','smarton.union_subject','smarton.a01_subject','smarton.budget_subject','smarton.launch_job','smarton.launch_request','smarton.launch_actor','smarton.openai_a01_reviewer','smarton.manifest_a01_job']) guc
$f$;
CREATE FUNCTION current115_metadata_admission_v1.restore_scope(prior jsonb) RETURNS void LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE n text;BEGIN FOR n IN SELECT jsonb_object_keys(prior) LOOP PERFORM set_config(n,prior->>n,true);END LOOP;END;$f$;

-- Exact prior pure intent schema; no arbitrary extra keys, raw key, URL,
-- payload bytes or caller epoch. Commit raw canonical input from owner decision.
CREATE FUNCTION current115_metadata_admission_v1.parse_intent(raw text,expected_sha text) RETURNS jsonb
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE root json;v jsonb;field text;actors text[];
BEGIN
 IF raw IS NULL OR octet_length(raw) NOT BETWEEN 1 AND 8192 OR expected_sha IS NULL
 OR encode(sha256(convert_to(raw,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN RETURN NULL;END IF;
 root:=raw::json;
 IF json_typeof(root) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM json_each(root))<>2
 OR (SELECT count(DISTINCT key) FROM json_each(root))<>2 OR root->>'purpose' IS DISTINCT FROM 'SMARTON_CURRENT115_A01_METADATA_REVIEW_INTENT_V1'
 OR json_typeof(root->'intent') IS DISTINCT FROM 'object' OR (SELECT count(*) FROM json_each(root->'intent'))<>51
 OR (SELECT count(DISTINCT key) FROM json_each(root->'intent'))<>51 THEN RETURN NULL;END IF;
 v:=(root->'intent')::jsonb;
 IF NOT (v ?& ARRAY['tenant_id','subject','request_key','job_id','stage','worker_actor','generation','attempt_id','attempt_state','manifest_sha','launch_sha','plan_sha','source_sha','request_sha','payload_sha','configuration_sha','owner_actor','operator_actor','launch_reviewer_actor','configuration_reviewer_actor','proposed_metadata_reviewer_actor','proposed_broker_actor','reservation_id','reservation_generation','hold_commitment_sha','credential_ref_commitment_sha','credential_generation','held_amount_minor','reserved_microusd','hold_commitment_version','reference_commitment_version','owner_review_until','launch_review_until','lease_until','hold_until','requested_review_until','profile_scope','profile_plan_sha','profile_journal_sha','profile_cluster_identifier','native_request_sha','native_approval_sha','native_approval_purpose','native_approval_until','scratch_identity_commitment_sha','review_profile','broker_binding_present','actual_broker_epoch','launch_observed','budget_state','fixture_only']) THEN RETURN NULL;END IF;
 FOREACH field IN ARRAY ARRAY['manifest_sha','launch_sha','plan_sha','source_sha','request_sha','payload_sha','configuration_sha','hold_commitment_sha','credential_ref_commitment_sha','profile_plan_sha','profile_journal_sha','native_request_sha','native_approval_sha','scratch_identity_commitment_sha'] LOOP
  IF jsonb_typeof(v->field) IS DISTINCT FROM 'string' OR (v->>field~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN NULL;END IF;
 END LOOP;
 FOREACH field IN ARRAY ARRAY['tenant_id','subject','worker_actor','owner_actor','operator_actor','launch_reviewer_actor','configuration_reviewer_actor','proposed_metadata_reviewer_actor','proposed_broker_actor','reservation_id'] LOOP
  IF jsonb_typeof(v->field) IS DISTINCT FROM 'string' OR (v->>field~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN NULL;END IF;
 END LOOP;
 FOREACH field IN ARRAY (ARRAY['owner_review_until','launch_review_until','lease_until','hold_until','requested_review_until','native_approval_until']||ARRAY['generation','reservation_generation','credential_generation']) LOOP
  IF jsonb_typeof(v->field) IS DISTINCT FROM 'number' OR (v->>field~'^[1-9][0-9]{0,11}$') IS DISTINCT FROM true THEN RETURN NULL;END IF;
 END LOOP;
 IF EXISTS(SELECT FROM unnest(ARRAY['request_key','job_id','attempt_id','profile_cluster_identifier']) z WHERE jsonb_typeof(v->z) IS DISTINCT FROM 'string')
 OR (v->>'request_key'~'^[a-f0-9]{48}$' AND v->>'job_id'~'^[a-f0-9]{48}$' AND v->>'attempt_id'~'^[a-f0-9]{32}$'
     AND v->>'profile_cluster_identifier'~'^[0-9]{19,20}$') IS DISTINCT FROM true
 OR v->>'job_id' IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(v->>'request_key','A01')
 OR v->>'native_request_sha' IS DISTINCT FROM encode(sha256(convert_to(v->>'request_key','UTF8')),'hex')
 OR (v->>'stage',v->>'attempt_state',v->>'budget_state',v->>'review_profile',v->>'profile_scope',v->>'profile_plan_sha',v->>'native_approval_purpose')
 IS DISTINCT FROM ('A01','PRESEND','HELD','current115-a01-owner-only-review','SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1','e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58','SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1')
 OR jsonb_typeof(v->'held_amount_minor') IS DISTINCT FROM 'number' OR jsonb_typeof(v->'reserved_microusd') IS DISTINCT FROM 'number'
 OR (v->>'held_amount_minor'~'^[1-9][0-9]{0,8}$' AND v->>'reserved_microusd'~'^[1-9][0-9]{0,12}$') IS DISTINCT FROM true
 OR (v->>'held_amount_minor')::bigint>100000000 OR (v->>'reserved_microusd')::bigint IS DISTINCT FROM (v->>'held_amount_minor')::bigint*10000
 OR (v->>'hold_commitment_version',v->>'reference_commitment_version') IS DISTINCT FROM ('smarton-a01-metadata-hold-v2','smarton-a01-metadata-ref-v2')
 OR v->'generation' IS DISTINCT FROM '1'::jsonb OR v->'reservation_generation' IS DISTINCT FROM '1'::jsonb
 OR v->'broker_binding_present' IS DISTINCT FROM 'false'::jsonb OR v->'actual_broker_epoch' IS DISTINCT FROM 'null'::jsonb
 OR v->'fixture_only' IS DISTINCT FROM 'true'::jsonb OR v->'launch_observed' IS DISTINCT FROM 'true'::jsonb
 OR (v->>'requested_review_until')::bigint>least((v->>'owner_review_until')::bigint,(v->>'launch_review_until')::bigint,(v->>'lease_until')::bigint,(v->>'hold_until')::bigint,(v->>'native_approval_until')::bigint) THEN RETURN NULL;END IF;
 actors:=ARRAY[v->>'subject',v->>'worker_actor',v->>'owner_actor',v->>'operator_actor',v->>'launch_reviewer_actor',v->>'configuration_reviewer_actor',v->>'proposed_metadata_reviewer_actor',v->>'proposed_broker_actor'];
 IF (SELECT count(DISTINCT a) FROM unnest(actors) a)<>8 THEN RETURN NULL;END IF;
 RETURN v;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;
END;$f$;

-- Verified owner partial consent is necessary, never sufficient. Revocation
-- and expiry are re-evaluated when operator opens, reviewer approves, runtime enrolls.
CREATE FUNCTION current115_metadata_admission_v1.owner_current(v jsonb,intent_sha text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_owner_v1.owner_decision d
 WHERE (d.tenant_id,d.subject,d.request_key,d.job_id,d.owner_actor,d.operator_actor,d.worker_actor,d.proposed_reviewer_actor,d.proposed_broker_actor,d.intent_sha,d.manifest_sha,d.prospective_native_approval_sha,d.prospective_scratch_sha)
  =(v->>'tenant_id',v->>'subject',v->>'request_key',v->>'job_id',v->>'owner_actor',v->>'operator_actor',v->>'worker_actor',
  v->>'proposed_metadata_reviewer_actor',v->>'proposed_broker_actor',$2,v->>'manifest_sha',v->>'native_approval_sha',v->>'scratch_identity_commitment_sha')
 AND d.expires_at>=to_timestamp((v->>'requested_review_until')::bigint) AND d.expires_at>clock_timestamp()
 AND NOT d.execution_authorized AND d.status='OWNER_DECISION_ONLY')
 AND NOT EXISTS(SELECT FROM current115_metadata_owner_v1.revoked r WHERE (r.tenant_id,r.subject,r.request_key)=(v->>'tenant_id',v->>'subject',v->>'request_key'))
 AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked r WHERE (r.tenant_id,r.subject,r.request_key)=(v->>'tenant_id',v->>'subject',v->>'request_key'))
$f$;

CREATE FUNCTION current115_metadata_admission_v1.open_review(s text,k text,raw_intent text,intent_sha text,nonce_sha text,policy_sha text,expires timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v jsonb;p snapshot_v1.customer_strategy_principal%ROWTYPE;prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_starter' OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM true
 OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true
 OR (nonce_sha~'^[a-f0-9]{64}$' AND policy_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true OR expires IS NULL OR NOT isfinite(expires) THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  v:=current115_metadata_admission_v1.parse_intent(raw_intent,intent_sha);
  IF v IS NULL OR expires<=clock_timestamp() OR expires>to_timestamp((v->>'requested_review_until')::bigint) THEN RAISE EXCEPTION 'metadata scope unavailable';END IF;
  SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('START');
  IF NOT FOUND OR (p.tenant_id,p.actor,s,k) IS DISTINCT FROM (v->>'tenant_id',v->>'operator_actor',v->>'subject',v->>'request_key') THEN RAISE EXCEPTION 'metadata scope unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(p.tenant_id,s,k);
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||p.tenant_id,0))
     OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||p.tenant_id||':'||k,0))
     OR current115_metadata_admission_v1.owner_current(v,intent_sha) IS DISTINCT FROM true THEN RAISE EXCEPTION 'metadata scope unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_challenge(tenant_id,subject,request_key,job_id,intent_sha,intent,nonce_sha,identity_policy_sha,expires_at)
  VALUES(p.tenant_id,s,k,v->>'job_id',intent_sha,v,nonce_sha,policy_sha,expires) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata identity challenge unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Dedicated FUTURE identity-review service. This proposal creates no role or
-- grant. Its separately reviewed protected policy verifies actual signature,
-- MFA, nonce and immutable reviewer mapping before the durable RPC. No other
-- login, caller-supplied digest or role switch is an identity proof.
CREATE FUNCTION current115_metadata_admission_v1.reviewer_service() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 WITH allowed(sig) AS (VALUES
 ('current115_metadata_admission_v1.read_review_challenge(text)'),
 ('current115_metadata_admission_v1.approve_verified_review(text,text,text,text,text,text,bigint,text,timestamptz)'),
 ('current115_metadata_ui_v1.open_state(text,text,text,text,text,bigint)'),
 ('current115_metadata_ui_v1.lookup_state(text)'),
 ('current115_metadata_ui_v1.consume_action(text,text,text,text,text,bigint)'),
 ('current115_metadata_ui_v1.load_action(text,text,text)'))
 SELECT session_user='customer_strategy_metadata_review_service'
 AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
  AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
  AND NOT EXISTS(SELECT FROM pg_auth_members a WHERE a.member=r.oid OR a.roleid=r.oid))
 AND (SELECT count(*) FROM allowed WHERE to_regprocedure(sig) IS NOT NULL AND has_function_privilege(session_user,to_regprocedure(sig),'EXECUTE'))=6
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE (n.nspname IN ('snapshot_v1','profile_v1','current115_metadata_owner_v1','current115_metadata_admission_v1','current115_metadata_ui_v1') OR n.nspname LIKE 'gm_%')
  AND has_function_privilege(session_user,p.oid,'EXECUTE')
  AND NOT EXISTS(SELECT FROM allowed WHERE to_regprocedure(sig)=p.oid))
 AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE (n.nspname IN ('snapshot_v1','profile_v1','current115_metadata_owner_v1','current115_metadata_admission_v1','current115_metadata_ui_v1') OR n.nspname LIKE 'gm_%')
  AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
$f$;
CREATE FUNCTION current115_metadata_admission_v1.read_review_challenge(nonce_sha text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c current115_metadata_admission_v1.review_challenge%ROWTYPE;prior jsonb;v jsonb;result jsonb;
BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM true OR current115_metadata_admission_v1.reviewer_service() IS DISTINCT FROM true
 OR (nonce_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  PERFORM set_config('smarton.metadata_admit_nonce',nonce_sha,true);
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE x.nonce_sha=read_review_challenge.nonce_sha;
  IF NOT FOUND OR c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'metadata challenge unavailable';END IF;
  v:=c.intent;PERFORM current115_metadata_admission_v1.scope_set(c.tenant_id,c.subject,c.request_key);
  IF current115_metadata_admission_v1.owner_current(v,c.intent_sha) IS DISTINCT FROM true
  OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)) THEN RAISE EXCEPTION 'metadata challenge unavailable';END IF;
  result:=jsonb_build_object('tenant',c.tenant_id,'customer_subject',c.subject,'reviewer_actor',v->>'proposed_metadata_reviewer_actor',
    'owner_actor',v->>'owner_actor','operator_actor',v->>'operator_actor','worker_actor',v->>'worker_actor','launch_reviewer_actor',v->>'launch_reviewer_actor',
    'broker_actor',v->>'proposed_broker_actor','intent_sha',c.intent_sha,'nonce_sha',c.nonce_sha,'identity_policy_sha',c.identity_policy_sha,'intent',c.intent,'expires_at',floor(extract(epoch FROM c.expires_at))::bigint);
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN result;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$f$;
CREATE FUNCTION current115_metadata_admission_v1.approve_verified_review(nonce_sha text,intent_sha text,verified_tenant text,verified_actor text,policy_sha text,action_sha text,action_until bigint,identity_sha text,expires timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c current115_metadata_admission_v1.review_challenge%ROWTYPE;prior jsonb;v jsonb;
BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM true OR current115_metadata_admission_v1.reviewer_service() IS DISTINCT FROM true
 OR (nonce_sha~'^[a-f0-9]{64}$' AND intent_sha~'^[a-f0-9]{64}$' AND policy_sha~'^[a-f0-9]{64}$' AND action_sha~'^[a-f0-9]{64}$' AND identity_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true
 OR action_until IS NULL OR action_until<=extract(epoch FROM clock_timestamp())
 OR expires IS NULL OR NOT isfinite(expires) THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  PERFORM set_config('smarton.metadata_admit_nonce',nonce_sha,true);
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE x.nonce_sha=approve_verified_review.nonce_sha;
  IF NOT FOUND OR c.expires_at<=clock_timestamp() OR expires<=clock_timestamp() OR expires>c.expires_at OR expires>to_timestamp(action_until) OR to_timestamp(action_until)>c.expires_at THEN RAISE EXCEPTION 'metadata challenge unavailable';END IF;
  v:=c.intent;PERFORM current115_metadata_admission_v1.scope_set(c.tenant_id,c.subject,c.request_key);
  IF (c.intent_sha,c.tenant_id,v->>'proposed_metadata_reviewer_actor',c.identity_policy_sha) IS DISTINCT FROM (intent_sha,verified_tenant,verified_actor,policy_sha)
  OR action_sha IS DISTINCT FROM encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||verified_tenant||'|'||verified_actor||'|'||intent_sha||'|'||nonce_sha||'|'||policy_sha||'|'||action_until::text,'UTF8')),'hex')
  OR identity_sha IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||verified_tenant||'|'||verified_actor||'|'||intent_sha||'|'||nonce_sha||'|'||policy_sha||'|'||action_sha,'UTF8')),'hex')
  OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||c.tenant_id,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||c.tenant_id||':'||c.request_key,0))
  OR current115_metadata_admission_v1.owner_current(v,intent_sha) IS DISTINCT FROM true
  OR current115_metadata_ui_v1.action_current(c.tenant_id,c.subject,c.request_key,nonce_sha,intent_sha,verified_actor,policy_sha,action_sha,action_until) IS DISTINCT FROM true
  THEN RAISE EXCEPTION 'metadata identity decision unavailable';END IF;
  -- Unique nonce + request atomically consumes the independent identity
  -- challenge. The trusted signer service commits only on verified success.
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
  VALUES(c.tenant_id,c.subject,c.request_key,intent_sha,nonce_sha,verified_actor,policy_sha,action_sha,action_until,identity_sha,expires) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata identity decision already exists';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Shared actual current-runtime context for the review intent and enrollment.
-- Original private guard/session semantics remain exact; no legacy epoch/key.
CREATE FUNCTION current115_metadata_admission_v1.actual_runtime_context(t text,s text,k text,j text,w text,g bigint,req text)
 RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_launch_approval%ROWTYPE;
 observed snapshot_v1.manifest_launch_observed%ROWTYPE;attempt snapshot_v1.role_attempt%ROWTYPE;
 grantrow snapshot_v1.role_attempt_grant%ROWTYPE;h snapshot_v1.a01_hold_approval%ROWTYPE;
 r snapshot_v1.reservation%ROWTYPE;ob snapshot_v1.outbox%ROWTYPE;
 p jsonb;hold_sha text;ref_sha text;config_reviewer text;marker record;journal_sha text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR g IS DISTINCT FROM 1::bigint OR (req~'^[a-f0-9]{64}$') IS DISTINCT FROM true
 OR j IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(k,'A01')
 OR snapshot_v1.manifest_transport_identity(t,s,j) IS DISTINCT FROM 'A01_PREPARED'
 OR snapshot_v1.manifest_a01_runtime_current(t,s,j,w,g,req) IS DISTINCT FROM true THEN RETURN NULL;END IF;
 p:=snapshot_v1.manifest_launch_plan(t,s,j,'A01');
 IF p IS NULL OR (p->>'request_key',p->>'request_sha',p->>'worker_actor',p->>'provider',p->>'model')
 IS DISTINCT FROM (k,req,w,'openai','gpt-approved-test') OR (p->>'generation')::bigint IS DISTINCT FROM g THEN RETURN NULL;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR (m.owner_actor,m.operator_actor) IS DISTINCT FROM (p->>'owner_actor',p->>'operator_actor') THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.stage)=(t,s,j,k,'A01');
 IF NOT FOUND OR l.expires_at<=clock_timestamp() OR (l.plan_sha,l.source_sha,l.request_sha,l.payload_sha,l.configuration_sha,l.credential_ref,l.credential_generation,l.provider,l.model)
 IS DISTINCT FROM (p->>'plan_sha',p->>'source_sha',req,p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,'openai','gpt-approved-test')
 OR l.reviewer_actor IN(s,m.owner_actor,m.operator_actor,w)
 OR EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN NULL;END IF;
 SELECT * INTO attempt FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.lease_generation,x.state,x.request_sha256)=(t,s,j,w,g,'PRESEND',req);
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO observed FROM snapshot_v1.manifest_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.attempt_id,x.request_sha,x.payload_sha)=(t,s,j,attempt.attempt_id,req,p->>'payload_sha');
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO grantrow FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.lease_generation)=(t,s,j,w,g);
 IF NOT FOUND OR grantrow.reservation_generation<>1 OR grantrow.reservation_id IS DISTINCT FROM attempt.reservation_id
 OR grantrow.lease_until IS DISTINCT FROM (p->>'lease_until')::bigint THEN RETURN NULL;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a01_hold_approval a JOIN snapshot_v1.a01_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE (a.tenant_id,a.subject,a.job_id,a.generation,a.worker_actor,a.reservation_id)=(t,s,j,g,w,attempt.reservation_id);
 IF NOT FOUND OR (h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (grantrow.scope_grant_id,grantrow.scope_generation,grantrow.role_job_sha256,grantrow.authority_sha256,grantrow.reserved_microusd,grantrow.model,p->>'configuration_sha',p->>'credential_ref',grantrow.grant_expires_at,grantrow.reservation_expires_at,grantrow.lease_until) THEN RETURN NULL;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,attempt.reservation_id);
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,h.period_start,h.amount) THEN RETURN NULL;END IF;
 SELECT * INTO ob FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key,x.state)=(t,attempt.reservation_id,'HELD');
 IF NOT FOUND THEN RETURN NULL;END IF;
 config_reviewer:=nullif(current_setting('smarton.openai_a01_reviewer',true),'');
 IF config_reviewer IS NULL THEN RETURN NULL;END IF;
 -- These are NEW metadata-review commitments over exact current nonsecret
 -- canonical context, not a claimed legacy broker context column/digest.
 -- No invented value: plan/source/request and actual held row are included.
 hold_sha:=encode(sha256(convert_to(jsonb_build_array('smarton-a01-metadata-hold-v2',t,s,j,g,p->>'plan_sha',p->>'source_sha',req,
   h.reservation_id,h.amount,h.period_start::text,h.authority_sha,h.job_sha,h.config_sha,h.grant_expiry,h.reservation_expiry,h.lease_until,
   r.kind,r.amount,r.currency,r.period_start::text,ob.state,grantrow.reservation_generation,grantrow.reserved_microusd)::text,'UTF8')),'hex');
 ref_sha:=encode(sha256(convert_to(jsonb_build_array('smarton-a01-metadata-ref-v2',p->>'provider',p->>'credential_ref',(p->>'credential_generation')::bigint,
   p->>'configuration_sha',p->>'plan_sha',p->>'source_sha',req)::text,'UTF8')),'hex');
 SELECT x.scope,x.system_identifier,x.plan_sha256 INTO marker FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker x
 WHERE x.scope='SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1'
 AND x.plan_sha256='e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58'
 AND x.system_identifier=(SELECT system_identifier::text FROM pg_control_system());
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\n' ORDER BY ordinal,event),'UTF8')),'hex')
 INTO journal_sha FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal HAVING count(*)=230;
 IF NOT FOUND OR journal_sha IS NULL THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.broker_job',j,true);
 IF EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT FROM snapshot_v1.production_usage_receipt x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('tenant_id',t,'subject',s,'request_key',k,'job_id',j,'stage','A01','worker_actor',w,'generation',g,
  'attempt_id',attempt.attempt_id,'attempt_state',attempt.state,'manifest_sha',encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),
  'launch_sha',encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),'plan_sha',p->>'plan_sha','source_sha',p->>'source_sha',
  'request_sha',req,'payload_sha',p->>'payload_sha','configuration_sha',p->>'configuration_sha','owner_actor',m.owner_actor,'operator_actor',m.operator_actor,
  'launch_reviewer_actor',l.reviewer_actor,'configuration_reviewer_actor',config_reviewer,
  'reservation_id',attempt.reservation_id,'reservation_generation',grantrow.reservation_generation,
  'hold_commitment_sha',hold_sha,'credential_ref_commitment_sha',ref_sha,'credential_generation',(p->>'credential_generation')::bigint,
  'owner_review_until',floor(extract(epoch FROM m.expires_at))::bigint,'launch_review_until',floor(extract(epoch FROM l.expires_at))::bigint,
  'lease_until',grantrow.lease_until,'hold_until',h.reservation_expiry,'profile_scope',marker.scope,'profile_plan_sha',marker.plan_sha256,
  'profile_journal_sha',journal_sha,'profile_cluster_identifier',marker.system_identifier,'native_request_sha',encode(sha256(convert_to(k,'UTF8')),'hex'),
  'broker_binding_present',false,'actual_broker_epoch',NULL::bigint,'launch_observed',true,'budget_state',ob.state,'fixture_only',true,
  'held_amount_minor',h.amount,'reserved_microusd',grantrow.reserved_microusd,'hold_commitment_version','smarton-a01-metadata-hold-v2',
  'reference_commitment_version','smarton-a01-metadata-ref-v2');
END;$f$;

CREATE FUNCTION current115_metadata_admission_v1.collect_current_context(t text,s text,k text,j text,w text,g bigint,req text)
 RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;ctx jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  ctx:=current115_metadata_admission_v1.actual_runtime_context(t,s,k,j,w,g,req);
  IF ctx IS NULL THEN RAISE EXCEPTION 'metadata current context unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN ctx;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$f$;

-- Original runtime session is necessary. Recompute the SAME context at
-- enrollment; the earlier collector did not authorize or reserve an epoch.
CREATE FUNCTION current115_metadata_admission_v1.enroll(t text,s text,k text,j text,w text,g bigint,req text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c current115_metadata_admission_v1.review_challenge%ROWTYPE;d current115_metadata_admission_v1.review_decision%ROWTYPE;
 v jsonb;ctx jsonb;prior jsonb;allocated bigint;
BEGIN
 IF session_user<>'role_attempt_runtime' OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  ctx:=current115_metadata_admission_v1.actual_runtime_context(t,s,k,j,w,g,req);
  IF ctx IS NULL OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'metadata current authority unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
  IF NOT FOUND OR c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'metadata review unavailable';END IF;
  SELECT * INTO d FROM current115_metadata_admission_v1.review_decision x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha)=(t,s,k,c.intent_sha,c.nonce_sha);
  IF NOT FOUND OR d.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'metadata review unavailable';END IF;
  v:=c.intent;
  IF current115_metadata_admission_v1.owner_current(v,c.intent_sha) IS DISTINCT FROM true
  OR EXISTS(SELECT FROM jsonb_each(ctx) x WHERE v->x.key IS DISTINCT FROM x.value)
  OR (v->>'proposed_metadata_reviewer_actor',c.identity_policy_sha) IS DISTINCT FROM (d.reviewer_actor::text,d.identity_policy_sha)
  OR v->>'proposed_metadata_reviewer_actor'=ctx->>'configuration_reviewer_actor'
  OR v->>'proposed_broker_actor'=ctx->>'configuration_reviewer_actor'
  OR EXISTS(SELECT FROM current115_metadata_admission_v1.enrollment e WHERE (e.tenant_id,e.subject,e.request_key)=(t,s,k)) THEN RAISE EXCEPTION 'metadata scope unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.enrollment(tenant_id,subject,request_key,job_id,generation,worker_actor,reviewer_actor,broker_actor,intent_sha,manifest_sha,launch_sha,action_sha,identity_sha,expires_at)
  VALUES(t,s,k,j,g,w,d.reviewer_actor,v->>'proposed_broker_actor',c.intent_sha,v->>'manifest_sha',v->>'launch_sha',d.action_sha,d.identity_sha,least(d.expires_at,c.expires_at,to_timestamp((v->>'requested_review_until')::bigint)))
  RETURNING epoch INTO allocated;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN allocated;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$f$;

-- Independent actual POLICY owner may revoke this new review scope even when
-- admission is disabled. No old manifest/launch/broker row is modified here.
CREATE FUNCTION current115_metadata_admission_v1.revoke_metadata(s text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR (s~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND k~'^[a-f0-9]{48}$') IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RAISE EXCEPTION 'metadata revoke unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(p.tenant_id,s,k);
  PERFORM set_config('smarton.metadata_owner_tenant',p.tenant_id,true);PERFORM set_config('smarton.metadata_owner_subject',s,true);PERFORM set_config('smarton.metadata_owner_request',k,true);
  PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||p.tenant_id,0));
  PERFORM pg_advisory_xact_lock(hashtextextended('smarton_metadata:'||p.tenant_id||':'||k,0));
  IF NOT EXISTS(SELECT FROM current115_metadata_owner_v1.owner_decision d WHERE (d.tenant_id,d.subject,d.request_key,d.owner_actor)=(p.tenant_id,s,k,p.actor))
  OR NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c WHERE (c.tenant_id,c.subject,c.request_key)=(p.tenant_id,s,k))
  THEN RAISE EXCEPTION 'metadata revoke unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.revoked(tenant_id,subject,request_key,revoked_by) VALUES(p.tenant_id,s,k,p.actor) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata already revoked';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_metadata_admission_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_metadata_admission_v1 FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA current115_metadata_admission_v1 FROM PUBLIC;
-- No historical role grants or new login. Independent policy service/actual
-- operator/owner approvals, root profile decision and activation remain HOLD.
DO $post$ BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_metadata_admission_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault(CASE WHEN c.relkind='S' THEN 's'::"char" ELSE 'r'::"char" END,c.relowner))) a WHERE c.relnamespace='current115_metadata_admission_v1'::regnamespace AND c.relkind IN ('r','S') AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'metadata application proposal not dormant';END IF;
END $post$;
COMMIT;
