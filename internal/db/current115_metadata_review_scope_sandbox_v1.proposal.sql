-- SEPARATE disposable reviewer-decision-only overlay review proposal.
-- No scope row, role grant, credential, provider, old body/RLS/ACL changes.
-- Existing normal metadata proposal remains default-off outside this overlay.
BEGIN;
DO $install$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_metadata_review_scope_v1') IS NOT NULL
 OR to_regnamespace('current115_metadata_ui_v1') IS NULL
 OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM false OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM current115_metadata_owner_v1.owner_decision) OR EXISTS(SELECT FROM current115_metadata_owner_v1.revoked)
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge) OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision)
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.enrollment) OR EXISTS(SELECT FROM current115_metadata_ui_v1.pending_state)
 OR EXISTS(SELECT FROM current115_metadata_ui_v1.action_receipt) OR EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding)
 OR EXISTS(SELECT FROM snapshot_v1.production_dispatch) OR EXISTS(SELECT FROM snapshot_v1.production_usage_receipt)
 OR (SELECT count(*) FROM (VALUES
 ('current115_metadata_owner_v1.enabled()',$old0$ SELECT false $old0$,false,'i'),
 ('current115_metadata_admission_v1.enabled()',$old1$ SELECT false $old1$,false,'i'),
 ('current115_metadata_admission_v1.collect_current_context(text,text,text,text,text,bigint,text)',$old2$
DECLARE prior jsonb;ctx jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  ctx:=current115_metadata_admission_v1.actual_runtime_context(t,s,k,j,w,g,req);
  IF ctx IS NULL THEN RAISE EXCEPTION 'metadata current context unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN ctx;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$old2$,true,'v'),
 ('current115_metadata_admission_v1.enroll(text,text,text,text,text,bigint,text)',$old3$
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
END;$old3$,true,'v')
 ) v(sig,body,definer,vol) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE p.prosrc=v.body AND p.prosecdef=v.definer AND p.provolatile::text=v.vol
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1
 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>4
 THEN RAISE EXCEPTION 'metadata review-only overlay prerequisites unavailable';END IF;
END $install$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_metadata_review_scope_v1;
REVOKE ALL ON SCHEMA current115_metadata_review_scope_v1 FROM PUBLIC;
CREATE TABLE current115_metadata_review_scope_v1.approved_scope(
 slot boolean PRIMARY KEY DEFAULT true CHECK(slot),
 approval_sha text NOT NULL UNIQUE CHECK(approval_sha~'^[a-f0-9]{64}$'),
 intent_sha text NOT NULL UNIQUE CHECK(intent_sha~'^[a-f0-9]{64}$'),intent jsonb NOT NULL,
 identity_policy_sha text NOT NULL CHECK(identity_policy_sha~'^[a-f0-9]{64}$'),nonce_sha text NOT NULL UNIQUE CHECK(nonce_sha~'^[a-f0-9]{64}$'),
 root_operator_actor snapshot_v1.label NOT NULL,operator_approval_until bigint NOT NULL CHECK(operator_approval_until>0),
 scratch_sha text NOT NULL CHECK(scratch_sha~'^[a-f0-9]{64}$'),
 reviewer_decision_only boolean NOT NULL DEFAULT true CHECK(reviewer_decision_only),
 enrollment_authorized boolean NOT NULL DEFAULT false CHECK(NOT enrollment_authorized),
 transport_authorized boolean NOT NULL DEFAULT false CHECK(NOT transport_authorized),
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),CHECK(to_timestamp(operator_approval_until)>registered_at)
);
CREATE TABLE current115_metadata_review_scope_v1.revoked(
 slot boolean PRIMARY KEY REFERENCES current115_metadata_review_scope_v1.approved_scope(slot),
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
DO $p$
DECLARE rel text;BEGIN
 FOREACH rel IN ARRAY ARRAY['approved_scope','revoked'] LOOP
  EXECUTE format('ALTER TABLE current115_metadata_review_scope_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_metadata_review_scope_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_metadata_review_scope_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scope_read ON current115_metadata_review_scope_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''customer_strategy_limit_admin'',''customer_strategy_starter'',''role_attempt_runtime'',''customer_strategy_metadata_review_service''))',rel);
  EXECUTE format('CREATE POLICY root_register ON current115_metadata_review_scope_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND inet_client_addr() IS NULL)',rel);
 END LOOP;
END $p$;
CREATE FUNCTION current115_metadata_review_scope_v1.immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'metadata reviewer-only operator scope immutable';END;$f$;
CREATE TRIGGER scope_immutable BEFORE UPDATE OR DELETE ON current115_metadata_review_scope_v1.approved_scope FOR EACH ROW EXECUTE FUNCTION current115_metadata_review_scope_v1.immutable();
CREATE TRIGGER revoke_immutable BEFORE UPDATE OR DELETE ON current115_metadata_review_scope_v1.revoked FOR EACH ROW EXECUTE FUNCTION current115_metadata_review_scope_v1.immutable();

CREATE FUNCTION current115_metadata_review_scope_v1.profile_matches(v jsonb) RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT current_database()='smarton'
 AND (SELECT count(*)=1 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker m WHERE (m.scope,m.system_identifier,m.plan_sha256)=(v->>'profile_scope',v->>'profile_cluster_identifier',v->>'profile_plan_sha'))
 AND (SELECT system_identifier::text=v->>'profile_cluster_identifier' FROM pg_control_system())
 AND (SELECT count(*)=230 AND encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\n' ORDER BY ordinal,event),'UTF8')),'hex')=v->>'profile_journal_sha' FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal)
$f$;
-- Trusted root peer registration of EXTERNAL independent approval only.
-- Host protected-FD adapter must verify exact private target/containment and
-- current locked native witness before invocation; DB identity alone is NOT
-- operator approval. No ordinary service or caller-supplied GUC is authority.
-- This operation registers ONLY independent operator scope, never canonical
-- launch/hold/owner/reviewer/epoch history. No grants accompany this proposal.
CREATE FUNCTION current115_metadata_review_scope_v1.register_approved_scope(raw_scope text,approval_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE root json;d jsonb;v jsonb;until_epoch bigint;
BEGIN
 IF session_user<>'snapshot_owner' OR current_user<>'snapshot_owner' OR inet_client_addr() IS NOT NULL
 OR current_database()<>'smarton' OR raw_scope IS NULL OR octet_length(raw_scope) NOT BETWEEN 1 AND 16384
 OR (approval_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true
 OR encode(sha256(convert_to(raw_scope,'UTF8')),'hex') IS DISTINCT FROM approval_sha THEN RETURN false;END IF;
 BEGIN
  root:=raw_scope::json;
  IF json_typeof(root) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM json_each(root))<>12 OR (SELECT count(DISTINCT key) FROM json_each(root))<>12 THEN RETURN false;END IF;
  d:=root::jsonb;
  IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(d))<>12
  OR NOT(d ?& ARRAY['purpose','intent_text','intent_sha','identity_policy_sha','nonce_sha','root_operator_actor','operator_approval_until','scratch','scratch_sha','reviewer_decision_only','enrollment_authorized','transport_authorized'])
  OR d->>'purpose' IS DISTINCT FROM 'SMARTON_CURRENT115_METADATA_REVIEW_SCOPE_ONLY_V1'
  OR d->'reviewer_decision_only' IS DISTINCT FROM 'true'::jsonb OR d->'enrollment_authorized' IS DISTINCT FROM 'false'::jsonb OR d->'transport_authorized' IS DISTINCT FROM 'false'::jsonb
  OR jsonb_typeof(d->'intent_text') IS DISTINCT FROM 'string' OR jsonb_typeof(d->'scratch') IS DISTINCT FROM 'object'
  OR (d->>'identity_policy_sha'~'^[a-f0-9]{64}$' AND d->>'nonce_sha'~'^[a-f0-9]{64}$' AND d->>'scratch_sha'~'^[a-f0-9]{64}$'
    AND d->>'root_operator_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND d->>'operator_approval_until'~'^[1-9][0-9]{0,11}$') IS DISTINCT FROM true
  THEN RETURN false;END IF;
  v:=current115_metadata_admission_v1.parse_intent(d->>'intent_text',d->>'intent_sha');
  until_epoch:=(d->>'operator_approval_until')::bigint;
  IF v IS NULL OR current115_metadata_review_scope_v1.profile_matches(v) IS DISTINCT FROM true
  OR v->>'scratch_identity_commitment_sha' IS DISTINCT FROM d->>'scratch_sha'
  OR d->'scratch'->>'approval_mount_sha' IS DISTINCT FROM v->>'native_approval_sha'
  OR d->>'root_operator_actor' IN(v->>'subject',v->>'owner_actor',v->>'operator_actor',v->>'worker_actor',v->>'launch_reviewer_actor',v->>'configuration_reviewer_actor',v->>'proposed_metadata_reviewer_actor',v->>'proposed_broker_actor')
  OR until_epoch<=extract(epoch FROM clock_timestamp()) OR (v->>'requested_review_until')::bigint>until_epoch
  OR until_epoch>least((v->>'owner_review_until')::bigint,(v->>'launch_review_until')::bigint,(v->>'lease_until')::bigint,(v->>'hold_until')::bigint,(v->>'native_approval_until')::bigint)
  THEN RETURN false;END IF;
  INSERT INTO current115_metadata_review_scope_v1.approved_scope(approval_sha,intent_sha,intent,identity_policy_sha,nonce_sha,root_operator_actor,operator_approval_until,scratch_sha)
  VALUES(approval_sha,d->>'intent_sha',v,d->>'identity_policy_sha',d->>'nonce_sha',d->>'root_operator_actor',until_epoch,d->>'scratch_sha') ON CONFLICT DO NOTHING;
  RETURN FOUND;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
CREATE FUNCTION current115_metadata_review_scope_v1.revoke_approved_scope(expected_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v jsonb;
BEGIN
 IF session_user<>'snapshot_owner' OR current_user<>'snapshot_owner' OR inet_client_addr() IS NOT NULL THEN RETURN false;END IF;
 SELECT b.intent INTO v FROM current115_metadata_review_scope_v1.approved_scope b WHERE b.approval_sha=expected_sha;
 IF NOT FOUND THEN RETURN false;END IF;
 -- Same lock order as canonical owner and metadata operations. Existing
 -- review writes check active scope under these locks before insertion.
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||(v->>'tenant_id'),0));
 PERFORM pg_advisory_xact_lock(hashtextextended('smarton_metadata:'||(v->>'tenant_id')||':'||(v->>'request_key'),0));
 INSERT INTO current115_metadata_review_scope_v1.revoked(slot) VALUES(true) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
CREATE FUNCTION current115_metadata_review_scope_v1.static_scope(t text,s text,k text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_review_scope_v1.approved_scope b WHERE (b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key')=($1,$2,$3))
$f$;
CREATE FUNCTION current115_metadata_review_scope_v1.active_scope() RETURNS jsonb LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT jsonb_build_object('intent',b.intent,'intent_sha',b.intent_sha,'policy_sha',b.identity_policy_sha,'nonce_sha',b.nonce_sha,'expires_at',b.operator_approval_until)
 FROM current115_metadata_review_scope_v1.approved_scope b WHERE b.reviewer_decision_only AND NOT b.enrollment_authorized AND NOT b.transport_authorized
 AND b.operator_approval_until>extract(epoch FROM clock_timestamp())
 AND NOT EXISTS(SELECT FROM current115_metadata_review_scope_v1.revoked)
 AND current115_metadata_review_scope_v1.profile_matches(b.intent) IS TRUE
$f$;
CREATE FUNCTION current115_metadata_review_scope_v1.session_enabled() RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user IN ('customer_strategy_limit_admin','customer_strategy_starter','role_attempt_runtime','customer_strategy_metadata_review_service')
 AND current115_metadata_review_scope_v1.active_scope() IS NOT NULL
$f$;

-- Replace ONLY the previously reviewed NEW schema off gates for this
-- separate root-approved scratch overlay. No global enable or old grants.
CREATE OR REPLACE FUNCTION current115_metadata_owner_v1.enabled() RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$ SELECT current115_metadata_review_scope_v1.session_enabled() $f$;
CREATE OR REPLACE FUNCTION current115_metadata_admission_v1.enabled() RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$ SELECT current115_metadata_review_scope_v1.session_enabled() $f$;
-- Enrollment remains independently hard-disabled even if review scope active.
CREATE OR REPLACE FUNCTION current115_metadata_admission_v1.enroll(t text,s text,k text,j text,w text,g bigint,req text)
 RETURNS bigint LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$ SELECT NULL::bigint $f$;

CREATE OR REPLACE FUNCTION current115_metadata_admission_v1.collect_current_context(t text,s text,k text,j text,w text,g bigint,req text)
 RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;ctx jsonb;scope jsonb;v jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM true THEN RETURN NULL;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  scope:=current115_metadata_review_scope_v1.active_scope();v:=scope->'intent';
  IF scope IS NULL OR (v->>'tenant_id',v->>'subject',v->>'request_key',v->>'job_id',v->>'worker_actor',(v->>'generation')::bigint,v->>'request_sha')
    IS DISTINCT FROM (t,s,k,j,w,g,req) THEN RAISE EXCEPTION 'metadata root-approved context unavailable';END IF;
  ctx:=current115_metadata_admission_v1.actual_runtime_context(t,s,k,j,w,g,req);
  IF ctx IS NULL OR current115_metadata_review_scope_v1.active_scope() IS DISTINCT FROM scope
  OR EXISTS(SELECT FROM jsonb_each(ctx) x WHERE v->x.key IS DISTINCT FROM x.value) THEN RAISE EXCEPTION 'metadata root-approved context unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN ctx;
 EXCEPTION WHEN OTHERS THEN RETURN NULL;END;
END;$f$;

-- Restrict every NEW application state row to the immutable root-approved
-- request. The exact original actor/session/intent checks still execute.
CREATE POLICY sandbox_owner_scope ON current115_metadata_owner_v1.owner_decision AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key))
 WITH CHECK(current115_metadata_review_scope_v1.active_scope() IS NOT NULL AND EXISTS(SELECT FROM current115_metadata_review_scope_v1.approved_scope b
  WHERE (owner_decision.tenant_id,owner_decision.subject,owner_decision.request_key,owner_decision.job_id,owner_decision.owner_actor,owner_decision.operator_actor,owner_decision.worker_actor,owner_decision.proposed_reviewer_actor,owner_decision.proposed_broker_actor,owner_decision.intent_sha,owner_decision.manifest_sha,owner_decision.prospective_native_approval_sha,owner_decision.prospective_scratch_sha)
  =(b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent->>'job_id',b.intent->>'owner_actor',b.intent->>'operator_actor',b.intent->>'worker_actor',b.intent->>'proposed_metadata_reviewer_actor',b.intent->>'proposed_broker_actor',b.intent_sha,b.intent->>'manifest_sha',b.intent->>'native_approval_sha',b.scratch_sha)
  AND owner_decision.expires_at<=to_timestamp(b.operator_approval_until)));
CREATE POLICY sandbox_owner_revoke_scope ON current115_metadata_owner_v1.revoked AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key)) WITH CHECK(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key));
CREATE POLICY sandbox_challenge_scope ON current115_metadata_admission_v1.review_challenge AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key))
 WITH CHECK(current115_metadata_review_scope_v1.active_scope() IS NOT NULL AND EXISTS(SELECT FROM current115_metadata_review_scope_v1.approved_scope b
 WHERE (review_challenge.tenant_id,review_challenge.subject,review_challenge.request_key,review_challenge.job_id,review_challenge.intent_sha,review_challenge.intent,review_challenge.nonce_sha,review_challenge.identity_policy_sha)
  =(b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent->>'job_id',b.intent_sha,b.intent,b.nonce_sha,b.identity_policy_sha)
 AND review_challenge.expires_at<=to_timestamp(b.operator_approval_until)));
CREATE POLICY sandbox_decision_scope ON current115_metadata_admission_v1.review_decision AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key))
 WITH CHECK(current115_metadata_review_scope_v1.active_scope() IS NOT NULL AND EXISTS(SELECT FROM current115_metadata_review_scope_v1.approved_scope b
 WHERE (review_decision.tenant_id,review_decision.subject,review_decision.request_key,review_decision.intent_sha,review_decision.nonce_sha,review_decision.reviewer_actor,review_decision.identity_policy_sha)
  =(b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent_sha,b.nonce_sha,b.intent->>'proposed_metadata_reviewer_actor',b.identity_policy_sha)
 AND review_decision.expires_at<=to_timestamp(b.operator_approval_until)));
CREATE POLICY sandbox_admission_revoke_scope ON current115_metadata_admission_v1.revoked AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key)) WITH CHECK(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key));
CREATE POLICY sandbox_never_enrollment ON current115_metadata_admission_v1.enrollment AS RESTRICTIVE FOR ALL TO snapshot_owner USING(false) WITH CHECK(false);
CREATE POLICY sandbox_ui_state_scope ON current115_metadata_ui_v1.pending_state AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key))
 WITH CHECK(current115_metadata_review_scope_v1.active_scope() IS NOT NULL AND EXISTS(SELECT FROM current115_metadata_review_scope_v1.approved_scope b
 WHERE (pending_state.tenant_id,pending_state.subject,pending_state.request_key,pending_state.intent_sha,pending_state.nonce_sha,pending_state.reviewer_actor,pending_state.policy_sha)
  =(b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent_sha,b.nonce_sha,b.intent->>'proposed_metadata_reviewer_actor',b.identity_policy_sha)
 AND pending_state.expires_at<=b.operator_approval_until));
CREATE POLICY sandbox_ui_action_scope ON current115_metadata_ui_v1.action_receipt AS RESTRICTIVE FOR ALL TO snapshot_owner
 USING(current115_metadata_review_scope_v1.static_scope(tenant_id,subject,request_key))
 WITH CHECK(current115_metadata_review_scope_v1.active_scope() IS NOT NULL AND EXISTS(SELECT FROM current115_metadata_review_scope_v1.approved_scope b
 WHERE (action_receipt.tenant_id,action_receipt.subject,action_receipt.request_key,action_receipt.intent_sha,action_receipt.nonce_sha,action_receipt.reviewer_actor,action_receipt.policy_sha)
  =(b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent_sha,b.nonce_sha,b.intent->>'proposed_metadata_reviewer_actor',b.identity_policy_sha)
 AND action_receipt.action_until<=b.operator_approval_until));
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_metadata_review_scope_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_metadata_review_scope_v1 FROM PUBLIC;
DO $post$ BEGIN
 IF current115_metadata_owner_v1.enabled() IS DISTINCT FROM false OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_metadata_review_scope_v1'::regnamespace AND a.grantee<>p.proowner)
 THEN RAISE EXCEPTION 'metadata reviewer-only overlay not dormant';END IF;
END $post$;
COMMIT;
