-- New durable synthetic-review UI action store, default-off via admission.
-- No actual identity/service role grant, provider, epoch or legacy state.
BEGIN;
DO $install$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_metadata_ui_v1') IS NOT NULL
 OR to_regnamespace('current115_metadata_admission_v1') IS NULL
 OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge)
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision)
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.enrollment)
 OR EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding) OR EXISTS(SELECT FROM snapshot_v1.production_dispatch)
 THEN RAISE EXCEPTION 'metadata UI review prerequisites unavailable';END IF;
END $install$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_metadata_ui_v1;
REVOKE ALL ON SCHEMA current115_metadata_ui_v1 FROM PUBLIC;
CREATE TABLE current115_metadata_ui_v1.pending_state(
 state_sha text PRIMARY KEY CHECK(state_sha~'^[a-f0-9]{64}$'),csrf_sha text NOT NULL CHECK(csrf_sha~'^[a-f0-9]{64}$'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL,
 intent_sha text NOT NULL CHECK(intent_sha~'^[a-f0-9]{64}$'),nonce_sha text NOT NULL UNIQUE CHECK(nonce_sha~'^[a-f0-9]{64}$'),
 policy_sha text NOT NULL CHECK(policy_sha~'^[a-f0-9]{64}$'),expires_at bigint NOT NULL CHECK(expires_at>0),
 opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(to_timestamp(expires_at)>opened_at)
);
CREATE TABLE current115_metadata_ui_v1.action_receipt(
 state_sha text PRIMARY KEY REFERENCES current115_metadata_ui_v1.pending_state(state_sha),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL,intent_sha text NOT NULL CHECK(intent_sha~'^[a-f0-9]{64}$'),
 nonce_sha text NOT NULL UNIQUE CHECK(nonce_sha~'^[a-f0-9]{64}$'),policy_sha text NOT NULL CHECK(policy_sha~'^[a-f0-9]{64}$'),
 choice text NOT NULL CHECK(choice IN ('APPROVE_METADATA_ONLY','DENY_METADATA_ONLY')),
 action_sha text UNIQUE,action_until bigint NOT NULL CHECK(action_until>0),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((choice='APPROVE_METADATA_ONLY' AND action_sha IS NOT NULL AND action_sha~'^[a-f0-9]{64}$') OR (choice='DENY_METADATA_ONLY' AND action_sha IS NULL)),
 CHECK(to_timestamp(action_until)>recorded_at)
);
DO $policies$
DECLARE rel text;scope constant text:='tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['pending_state','action_receipt'] LOOP
  EXECUTE format('ALTER TABLE current115_metadata_ui_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_metadata_ui_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_metadata_ui_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY exact_read ON current115_metadata_ui_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_metadata_review_service'' AND %s)',rel,scope);
  EXECUTE format('CREATE POLICY exact_insert ON current115_metadata_ui_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_metadata_review_service'' AND %s)',rel,scope);
 END LOOP;
 CREATE POLICY exact_state_lookup ON current115_metadata_ui_v1.pending_state FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_metadata_review_service' AND state_sha=nullif(current_setting('smarton.metadata_ui_state',true),''));
END $policies$;
CREATE FUNCTION current115_metadata_ui_v1.immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'metadata UI action record immutable';END;$f$;
CREATE TRIGGER pending_immutable BEFORE UPDATE OR DELETE ON current115_metadata_ui_v1.pending_state FOR EACH ROW EXECUTE FUNCTION current115_metadata_ui_v1.immutable();
CREATE TRIGGER action_immutable BEFORE UPDATE OR DELETE ON current115_metadata_ui_v1.action_receipt FOR EACH ROW EXECUTE FUNCTION current115_metadata_ui_v1.immutable();

-- Service must already have verified the independent reviewer UI session.
-- The new dedicated service login/role and UI route are not installed/granted.
CREATE FUNCTION current115_metadata_ui_v1.open_state(nonce_sha text,intent_sha text,verified_actor text,state_sha text,csrf_sha text,expires bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c jsonb;v jsonb;prior jsonb;
BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM true OR current115_metadata_admission_v1.reviewer_service() IS DISTINCT FROM true
 OR (nonce_sha~'^[a-f0-9]{64}$' AND intent_sha~'^[a-f0-9]{64}$' AND state_sha~'^[a-f0-9]{64}$' AND csrf_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true
 OR expires IS NULL OR expires<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  c:=current115_metadata_admission_v1.read_review_challenge(nonce_sha);
  IF c IS NULL OR (c->>'intent_sha',c->>'reviewer_actor') IS DISTINCT FROM (intent_sha,verified_actor)
   OR expires>(c->>'expires_at')::bigint THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  v:=c->'intent';
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||(v->>'tenant_id'),0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||(v->>'tenant_id')||':'||(v->>'request_key'),0)) THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(v->>'tenant_id',v->>'subject',v->>'request_key');
  IF current115_metadata_admission_v1.owner_current(v,intent_sha) IS DISTINCT FROM true
  OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(v->>'tenant_id',v->>'subject',v->>'request_key'))
  THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  INSERT INTO current115_metadata_ui_v1.pending_state(state_sha,csrf_sha,tenant_id,subject,request_key,reviewer_actor,intent_sha,nonce_sha,policy_sha,expires_at)
  VALUES(state_sha,csrf_sha,v->>'tenant_id',v->>'subject',v->>'request_key',verified_actor,intent_sha,nonce_sha,c->>'identity_policy_sha',expires) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata UI state already used';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

CREATE FUNCTION current115_metadata_ui_v1.lookup_state(expected_state_sha text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p current115_metadata_ui_v1.pending_state%ROWTYPE;c jsonb;prior jsonb;result jsonb;
BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM true OR current115_metadata_admission_v1.reviewer_service() IS DISTINCT FROM true
 OR (expected_state_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  PERFORM set_config('smarton.metadata_ui_state',expected_state_sha,true);
  SELECT * INTO p FROM current115_metadata_ui_v1.pending_state x WHERE x.state_sha=expected_state_sha;
  IF NOT FOUND OR p.expires_at<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'metadata UI state unavailable';END IF;
  c:=current115_metadata_admission_v1.read_review_challenge(p.nonce_sha);
  IF c IS NULL OR (c->>'tenant',c->>'customer_subject',c->>'reviewer_actor',c->>'intent_sha',c->>'identity_policy_sha',c->'intent'->>'request_key')
    IS DISTINCT FROM (p.tenant_id::text,p.subject::text,p.reviewer_actor::text,p.intent_sha,p.policy_sha,p.request_key::text) THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(p.tenant_id,p.subject,p.request_key);
  IF EXISTS(SELECT FROM current115_metadata_ui_v1.action_receipt x WHERE x.nonce_sha=p.nonce_sha) THEN RAISE EXCEPTION 'metadata UI state already consumed';END IF;
  result:=jsonb_build_object('state_sha',p.state_sha,'csrf_sha',p.csrf_sha,'expires_at',p.expires_at,'challenge',c-'intent');
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN result;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$f$;

-- The dedicated actual UI service checked trusted authenticated reviewer and
-- one-shot form CSRF; SQL independently checks durable state/nonce/scope.
-- Authentication/login alone never calls this operation.
CREATE FUNCTION current115_metadata_ui_v1.consume_action(expected_state_sha text,expected_csrf_sha text,verified_actor text,choice text,action_sha text,action_until bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p current115_metadata_ui_v1.pending_state%ROWTYPE;c jsonb;v jsonb;prior jsonb;
BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM true OR current115_metadata_admission_v1.reviewer_service() IS DISTINCT FROM true
 OR (expected_state_sha~'^[a-f0-9]{64}$' AND expected_csrf_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true
 OR choice IS NULL OR choice NOT IN('APPROVE_METADATA_ONLY','DENY_METADATA_ONLY') OR action_until IS NULL THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  PERFORM set_config('smarton.metadata_ui_state',expected_state_sha,true);
  SELECT * INTO p FROM current115_metadata_ui_v1.pending_state x WHERE x.state_sha=expected_state_sha;
  IF NOT FOUND OR p.expires_at<=extract(epoch FROM clock_timestamp()) OR (p.csrf_sha,p.reviewer_actor,p.expires_at) IS DISTINCT FROM (expected_csrf_sha,verified_actor,action_until)
  THEN RAISE EXCEPTION 'metadata UI state unavailable';END IF;
  c:=current115_metadata_admission_v1.read_review_challenge(p.nonce_sha);
  IF c IS NULL OR (c->>'tenant',c->>'customer_subject',c->>'reviewer_actor',c->>'intent_sha',c->>'identity_policy_sha',c->'intent'->>'request_key')
    IS DISTINCT FROM (p.tenant_id::text,p.subject::text,p.reviewer_actor::text,p.intent_sha,p.policy_sha,p.request_key::text)
  OR p.expires_at>(c->>'expires_at')::bigint THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  IF (choice='DENY_METADATA_ONLY' AND action_sha IS NOT NULL) OR
    (choice='APPROVE_METADATA_ONLY' AND action_sha IS DISTINCT FROM encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||p.tenant_id||'|'||verified_actor||'|'||p.intent_sha||'|'||p.nonce_sha||'|'||p.policy_sha||'|'||action_until::text,'UTF8')),'hex'))
  THEN RAISE EXCEPTION 'metadata UI action unavailable';END IF;
  v:=c->'intent';
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||p.tenant_id,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||p.tenant_id||':'||p.request_key,0)) THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(p.tenant_id,p.subject,p.request_key);
  IF current115_metadata_admission_v1.owner_current(v,p.intent_sha) IS DISTINCT FROM true
  OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(p.tenant_id,p.subject,p.request_key))
  THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  INSERT INTO current115_metadata_ui_v1.action_receipt(state_sha,tenant_id,subject,request_key,reviewer_actor,intent_sha,nonce_sha,policy_sha,choice,action_sha,action_until)
  VALUES(p.state_sha,p.tenant_id,p.subject,p.request_key,p.reviewer_actor,p.intent_sha,p.nonce_sha,p.policy_sha,choice,action_sha,action_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata UI state already consumed';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

CREATE FUNCTION current115_metadata_ui_v1.load_action(nonce_sha text,intent_sha text,verified_actor text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c jsonb;v jsonb;a current115_metadata_ui_v1.action_receipt%ROWTYPE;prior jsonb;result jsonb;
BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM true OR current115_metadata_admission_v1.reviewer_service() IS DISTINCT FROM true
 OR (nonce_sha~'^[a-f0-9]{64}$' AND intent_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  c:=current115_metadata_admission_v1.read_review_challenge(nonce_sha);
  IF c IS NULL OR (c->>'intent_sha',c->>'reviewer_actor') IS DISTINCT FROM (intent_sha,verified_actor) THEN RAISE EXCEPTION 'metadata UI scope unavailable';END IF;
  v:=c->'intent';PERFORM current115_metadata_admission_v1.scope_set(v->>'tenant_id',v->>'subject',v->>'request_key');
  SELECT * INTO a FROM current115_metadata_ui_v1.action_receipt x WHERE (x.nonce_sha,x.intent_sha,x.reviewer_actor,x.policy_sha,x.choice)
   =(load_action.nonce_sha,load_action.intent_sha,verified_actor,c->>'identity_policy_sha','APPROVE_METADATA_ONLY');
  IF NOT FOUND OR a.action_until<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'metadata UI action unavailable';END IF;
  result:=jsonb_build_object('tenant',a.tenant_id,'actor',a.reviewer_actor,'intent_sha',a.intent_sha,'nonce_sha',a.nonce_sha,'policy_sha',a.policy_sha,
   'choice',a.choice,'expires_at',a.action_until,'action_sha',a.action_sha);
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN result;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$f$;

-- Called within the actual service's approved review transaction, after
-- complete independent identity + explicit action, original scope locked.
-- A syntactically valid supplied digest without this durable receipt denies.
CREATE FUNCTION current115_metadata_ui_v1.action_current(t text,s text,k text,nonce_sha text,intent_sha text,reviewer text,policy_sha text,action_sha text,action_until bigint)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_metadata_review_service' AND EXISTS(
 SELECT FROM current115_metadata_ui_v1.action_receipt a
 WHERE (a.tenant_id,a.subject,a.request_key,a.nonce_sha,a.intent_sha,a.reviewer_actor,a.policy_sha,a.action_sha,a.action_until,a.choice)
   =($1,$2,$3,$4,$5,$6,$7,$8,$9,'APPROVE_METADATA_ONLY') AND a.action_until>extract(epoch FROM clock_timestamp()))
$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_metadata_ui_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_metadata_ui_v1 FROM PUBLIC;
DO $post$ BEGIN
 IF current115_metadata_admission_v1.enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_metadata_ui_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_metadata_ui_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'metadata UI proposal not dormant';END IF;
END $post$;
COMMIT;
