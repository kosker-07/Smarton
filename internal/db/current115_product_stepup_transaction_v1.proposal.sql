-- Normal-product reviewer callback transaction, SOURCE REVIEW ONLY.
-- New default-off state model; no grant/login/role activation, no actual
-- identity, receipt, product consent, enrollment, epoch, key, provider or
-- transport. Existing customer login and disposable reviewer SQL untouched.
-- Product identity policy, canonical product owner consent and original
-- runtime current authority are not available. Both fixed gates are FALSE.
-- A future separately reviewed composition may use ONLY a genuine protected
-- product identity/state source and exact current canonical scope. No GUC
-- or caller flag can replace the hard gates.
BEGIN;
DO $pre$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_product_stepup_v1') IS NOT NULL
 OR to_regnamespace('current115_metadata_ui_v1') IS NULL
 OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM false
 OR current115_metadata_admission_v1.enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge)
 OR EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision)
 OR EXISTS(SELECT FROM current115_metadata_ui_v1.action_receipt)
 OR EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding)
 OR EXISTS(SELECT FROM snapshot_v1.production_dispatch)
 OR EXISTS(SELECT FROM snapshot_v1.production_usage_receipt) THEN
  RAISE EXCEPTION 'product stepup dormant prerequisites unavailable';
 END IF;
END;$pre$;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_product_stepup_v1;
REVOKE ALL ON SCHEMA current115_product_stepup_v1 FROM PUBLIC;
CREATE FUNCTION current115_product_stepup_v1.enabled() RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;
-- Exact FUTURE independently reviewed product proof, not legacy fixture
-- owner_current. Must recheck approved product issuer/actor policy, signed
-- owner intent, original runtime current, lease/hold/version/manifest/revoke,
-- request map and canonical challenge/action. Presently no such proof.
CREATE FUNCTION current115_product_stepup_v1.product_scope_current(t text,s text,k text,intent text,policy text,actor text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;

CREATE TABLE current115_product_stepup_v1.state(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL,
 intent_sha text NOT NULL UNIQUE CHECK(intent_sha~'^[a-f0-9]{64}$'),
 policy_sha text NOT NULL CHECK(policy_sha~'^[a-f0-9]{64}$'),
 review_nonce_sha text NOT NULL UNIQUE CHECK(review_nonce_sha~'^[a-f0-9]{64}$'),
 action_sha text NOT NULL UNIQUE CHECK(action_sha~'^[a-f0-9]{64}$'),
 oidc_state_sha text PRIMARY KEY CHECK(oidc_state_sha~'^[a-f0-9]{64}$'),
 oidc_nonce_sha text NOT NULL UNIQUE CHECK(oidc_nonce_sha~'^[a-f0-9]{64}$'),
 pkce_sha text NOT NULL CHECK(pkce_sha~'^[a-f0-9]{64}$'),
 browser_binding_sha text NOT NULL CHECK(browser_binding_sha~'^[a-f0-9]{64}$'),
 purpose text NOT NULL DEFAULT 'DECISION_STEP_UP' CHECK(purpose='DECISION_STEP_UP'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(oidc_nonce_sha<>review_nonce_sha AND oidc_state_sha<>oidc_nonce_sha AND expires_at>issued_at),
 UNIQUE(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,request_key,oidc_state_sha),
 UNIQUE(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha)
);
CREATE TABLE current115_product_stepup_v1.claimed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 oidc_state_sha text PRIMARY KEY,
 claim_sha text NOT NULL UNIQUE CHECK(claim_sha~'^[a-f0-9]{64}
CREATE TABLE current115_product_stepup_v1.consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 oidc_state_sha text PRIMARY KEY,
 oidc_nonce_sha text NOT NULL UNIQUE CHECK(oidc_nonce_sha~'^[a-f0-9]{64}
DO $policies$
DECLARE rel text; scope constant text:=
 'session_user=''customer_strategy_metadata_review_service'' AND tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['state','claimed','consumed'] LOOP
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_product_stepup_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_read ON current115_product_stepup_v1.%I FOR SELECT TO snapshot_owner USING(%s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_insert ON current115_product_stepup_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',rel,scope);
 END LOOP;
END;$policies$;
CREATE FUNCTION current115_product_stepup_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'product stepup immutable';END;$f$;
CREATE TRIGGER state_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.state FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER claimed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.claimed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER consumed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.consumed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();

-- The fixed product action source must be separately reviewed first.
-- Existing durable UI action is read by exact intent/nonce/policy/actor and
-- product profile, never a posted digest treated as consent.
CREATE FUNCTION current115_product_stepup_v1.action_current(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,until_at timestamptz)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c
  JOIN current115_metadata_ui_v1.action_receipt a ON
   (a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha)=(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
  JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.state_sha,st.nonce_sha,st.intent_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
    =(a.tenant_id,a.subject,a.request_key,a.state_sha,a.nonce_sha,a.intent_sha,a.policy_sha,a.reviewer_actor,a.action_until)
  WHERE (c.tenant_id,c.subject,c.request_key,c.intent_sha,c.identity_policy_sha,a.reviewer_actor,c.nonce_sha,a.action_sha)=($1,$2,$3,$4,$5,$6,$7,$8)
  AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
  AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
  AND a.choice='APPROVE_METADATA_ONLY'
  AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
  AND clock_timestamp()<$9 AND $9<=least(c.expires_at,to_timestamp(a.action_until),to_timestamp((c.intent->>'requested_review_until')::bigint))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(c.tenant_id,c.subject,c.request_key))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)))
$f$;

-- Form action has already been independently persisted. New distinct OIDC
-- state/nonce and PKCE/browser digests are generated by the protected server,
-- never provided as request authority. No raw token/code/PKCE persisted.
CREATE FUNCTION current115_product_stepup_v1.open_stepup(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,
 state_digest text,nonce_digest text,pkce_digest text,browser_digest text,until_at timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  IF current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,review_nonce,action,until_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.state(tenant_id,subject,request_key,reviewer_actor,intent_sha,policy_sha,review_nonce_sha,action_sha,oidc_state_sha,oidc_nonce_sha,pkce_sha,browser_binding_sha,expires_at)
  VALUES(t,s,k,actor,intent,policy,review_nonce,action,state_digest,nonce_digest,pkce_digest,browser_digest,until_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Commit only the one-shot state claim BEFORE a permitted authorization-code
-- exchange. Unknown/failed exchange is terminal for this state, no retries.
CREATE FUNCTION current115_product_stepup_v1.claim_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 pkce_digest text,browser_digest text,claim_digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO st FROM current115_product_stepup_v1.state x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,x.pkce_sha,x.browser_binding_sha)
   =(t,s,k,intent,policy,actor,state_digest,nonce_digest,pkce_digest,browser_digest) FOR SHARE;
  IF NOT FOUND OR st.expires_at<=clock_timestamp() OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,st.expires_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha,claim_sha)
   VALUES(t,s,k,state_digest,claim_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Design: the existing OIDC verifier invokes this fixed RPC only after
-- independently verified signature, issuer/audience, actor, fresh MFA,
-- and exact protected callback state/code/PKCE. Caller must hold ONE DB
-- transaction and commit only after verifier returns the same exact identity.
-- One-shot nonce consumption and durable review_decision INSERT are atomic;
-- any failure/duplicate causes subtransaction rollback. No actual activation.
CREATE FUNCTION current115_product_stepup_v1.finish_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 claim_digest text,identity_digest text,verified_until timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE; c current115_metadata_admission_v1.review_challenge%ROWTYPE;
 ar current115_metadata_ui_v1.action_receipt%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT x.* INTO st FROM current115_product_stepup_v1.state x JOIN current115_product_stepup_v1.claimed cl USING(oidc_state_sha)
   WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,
         cl.tenant_id,cl.subject,cl.request_key,cl.claim_sha)=(t,s,k,intent,policy,actor,state_digest,nonce_digest,t,s,k,claim_digest) FOR SHARE OF x,cl;
  IF NOT FOUND OR verified_until IS NULL OR NOT isfinite(verified_until) OR verified_until<=clock_timestamp()
   OR verified_until>st.expires_at OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true
   OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,verified_until) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.identity_policy_sha)=(t,s,k,intent,st.review_nonce_sha,policy) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO ar FROM current115_metadata_ui_v1.action_receipt x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.policy_sha,x.reviewer_actor,x.action_sha,x.choice)
   =(t,s,k,intent,st.review_nonce_sha,policy,actor,st.action_sha,'APPROVE_METADATA_ONLY') FOR SHARE;
  IF NOT FOUND OR identity_digest IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||t||'|'||actor||'|'||intent||'|'||st.review_nonce_sha||'|'||policy||'|'||st.action_sha,'UTF8')),'hex') THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.consumed(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha,identity_sha)
   VALUES(t,s,k,state_digest,nonce_digest,identity_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
   VALUES(t,s,k,intent,st.review_nonce_sha,actor,policy,st.action_sha,ar.action_until,identity_digest,verified_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_product_stepup_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'product stepup not dormant';END IF;
END;$post$;
COMMIT;
),
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,subject,request_key,oidc_state_sha),
 FOREIGN KEY(tenant_id,subject,request_key,oidc_state_sha) REFERENCES current115_product_stepup_v1.state(tenant_id,subject,request_key,oidc_state_sha)
);
CREATE TABLE current115_product_stepup_v1.consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 oidc_state_sha text PRIMARY KEY REFERENCES current115_product_stepup_v1.claimed(oidc_state_sha),
 oidc_nonce_sha text NOT NULL UNIQUE CHECK(oidc_nonce_sha~'^[a-f0-9]{64}$'),
 identity_sha text NOT NULL UNIQUE CHECK(identity_sha~'^[a-f0-9]{64}$'),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
DO $policies$
DECLARE rel text; scope constant text:=
 'session_user=''customer_strategy_metadata_review_service'' AND tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['state','claimed','consumed'] LOOP
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_product_stepup_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_read ON current115_product_stepup_v1.%I FOR SELECT TO snapshot_owner USING(%s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_insert ON current115_product_stepup_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',rel,scope);
 END LOOP;
END;$policies$;
CREATE FUNCTION current115_product_stepup_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'product stepup immutable';END;$f$;
CREATE TRIGGER state_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.state FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER claimed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.claimed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER consumed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.consumed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();

-- The fixed product action source must be separately reviewed first.
-- Existing durable UI action is read by exact intent/nonce/policy/actor and
-- product profile, never a posted digest treated as consent.
CREATE FUNCTION current115_product_stepup_v1.action_current(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,until_at timestamptz)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c
  JOIN current115_metadata_ui_v1.action_receipt a ON
   (a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha)=(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
  JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.state_sha,st.nonce_sha,st.intent_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
    =(a.tenant_id,a.subject,a.request_key,a.state_sha,a.nonce_sha,a.intent_sha,a.policy_sha,a.reviewer_actor,a.action_until)
  WHERE (c.tenant_id,c.subject,c.request_key,c.intent_sha,c.identity_policy_sha,a.reviewer_actor,c.nonce_sha,a.action_sha)=($1,$2,$3,$4,$5,$6,$7,$8)
  AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
  AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
  AND a.choice='APPROVE_METADATA_ONLY'
  AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
  AND clock_timestamp()<$9 AND $9<=least(c.expires_at,to_timestamp(a.action_until),to_timestamp((c.intent->>'requested_review_until')::bigint))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(c.tenant_id,c.subject,c.request_key))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)))
$f$;

-- Form action has already been independently persisted. New distinct OIDC
-- state/nonce and PKCE/browser digests are generated by the protected server,
-- never provided as request authority. No raw token/code/PKCE persisted.
CREATE FUNCTION current115_product_stepup_v1.open_stepup(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,
 state_digest text,nonce_digest text,pkce_digest text,browser_digest text,until_at timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  IF current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,review_nonce,action,until_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.state(tenant_id,subject,request_key,reviewer_actor,intent_sha,policy_sha,review_nonce_sha,action_sha,oidc_state_sha,oidc_nonce_sha,pkce_sha,browser_binding_sha,expires_at)
  VALUES(t,s,k,actor,intent,policy,review_nonce,action,state_digest,nonce_digest,pkce_digest,browser_digest,until_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Commit only the one-shot state claim BEFORE a permitted authorization-code
-- exchange. Unknown/failed exchange is terminal for this state, no retries.
CREATE FUNCTION current115_product_stepup_v1.claim_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 pkce_digest text,browser_digest text,claim_digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO st FROM current115_product_stepup_v1.state x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,x.pkce_sha,x.browser_binding_sha)
   =(t,s,k,intent,policy,actor,state_digest,nonce_digest,pkce_digest,browser_digest) FOR SHARE;
  IF NOT FOUND OR st.expires_at<=clock_timestamp() OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,st.expires_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha,claim_sha)
   VALUES(t,s,k,state_digest,claim_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Design: the existing OIDC verifier invokes this fixed RPC only after
-- independently verified signature, issuer/audience, actor, fresh MFA,
-- and exact protected callback state/code/PKCE. Caller must hold ONE DB
-- transaction and commit only after verifier returns the same exact identity.
-- One-shot nonce consumption and durable review_decision INSERT are atomic;
-- any failure/duplicate causes subtransaction rollback. No actual activation.
CREATE FUNCTION current115_product_stepup_v1.finish_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 claim_digest text,identity_digest text,verified_until timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE; c current115_metadata_admission_v1.review_challenge%ROWTYPE;
 ar current115_metadata_ui_v1.action_receipt%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT x.* INTO st FROM current115_product_stepup_v1.state x JOIN current115_product_stepup_v1.claimed cl USING(oidc_state_sha)
   WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,
         cl.tenant_id,cl.subject,cl.request_key,cl.claim_sha)=(t,s,k,intent,policy,actor,state_digest,nonce_digest,t,s,k,claim_digest) FOR SHARE OF x,cl;
  IF NOT FOUND OR verified_until IS NULL OR NOT isfinite(verified_until) OR verified_until<=clock_timestamp()
   OR verified_until>st.expires_at OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true
   OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,verified_until) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.identity_policy_sha)=(t,s,k,intent,st.review_nonce_sha,policy) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO ar FROM current115_metadata_ui_v1.action_receipt x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.policy_sha,x.reviewer_actor,x.action_sha,x.choice)
   =(t,s,k,intent,st.review_nonce_sha,policy,actor,st.action_sha,'APPROVE_METADATA_ONLY') FOR SHARE;
  IF NOT FOUND OR identity_digest IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||t||'|'||actor||'|'||intent||'|'||st.review_nonce_sha||'|'||policy||'|'||st.action_sha,'UTF8')),'hex') THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.consumed(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha,identity_sha)
   VALUES(t,s,k,state_digest,nonce_digest,identity_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
   VALUES(t,s,k,intent,st.review_nonce_sha,actor,policy,st.action_sha,ar.action_until,identity_digest,verified_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_product_stepup_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'product stepup not dormant';END IF;
END;$post$;
COMMIT;
),
 identity_sha text NOT NULL UNIQUE CHECK(identity_sha~'^[a-f0-9]{64}
DO $policies$
DECLARE rel text; scope constant text:=
 'session_user=''customer_strategy_metadata_review_service'' AND tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['state','claimed','consumed'] LOOP
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_product_stepup_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_read ON current115_product_stepup_v1.%I FOR SELECT TO snapshot_owner USING(%s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_insert ON current115_product_stepup_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',rel,scope);
 END LOOP;
END;$policies$;
CREATE FUNCTION current115_product_stepup_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'product stepup immutable';END;$f$;
CREATE TRIGGER state_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.state FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER claimed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.claimed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER consumed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.consumed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();

-- The fixed product action source must be separately reviewed first.
-- Existing durable UI action is read by exact intent/nonce/policy/actor and
-- product profile, never a posted digest treated as consent.
CREATE FUNCTION current115_product_stepup_v1.action_current(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,until_at timestamptz)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c
  JOIN current115_metadata_ui_v1.action_receipt a ON
   (a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha)=(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
  JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.state_sha,st.nonce_sha,st.intent_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
    =(a.tenant_id,a.subject,a.request_key,a.state_sha,a.nonce_sha,a.intent_sha,a.policy_sha,a.reviewer_actor,a.action_until)
  WHERE (c.tenant_id,c.subject,c.request_key,c.intent_sha,c.identity_policy_sha,a.reviewer_actor,c.nonce_sha,a.action_sha)=($1,$2,$3,$4,$5,$6,$7,$8)
  AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
  AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
  AND a.choice='APPROVE_METADATA_ONLY'
  AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
  AND clock_timestamp()<$9 AND $9<=least(c.expires_at,to_timestamp(a.action_until),to_timestamp((c.intent->>'requested_review_until')::bigint))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(c.tenant_id,c.subject,c.request_key))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)))
$f$;

-- Form action has already been independently persisted. New distinct OIDC
-- state/nonce and PKCE/browser digests are generated by the protected server,
-- never provided as request authority. No raw token/code/PKCE persisted.
CREATE FUNCTION current115_product_stepup_v1.open_stepup(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,
 state_digest text,nonce_digest text,pkce_digest text,browser_digest text,until_at timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  IF current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,review_nonce,action,until_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.state(tenant_id,subject,request_key,reviewer_actor,intent_sha,policy_sha,review_nonce_sha,action_sha,oidc_state_sha,oidc_nonce_sha,pkce_sha,browser_binding_sha,expires_at)
  VALUES(t,s,k,actor,intent,policy,review_nonce,action,state_digest,nonce_digest,pkce_digest,browser_digest,until_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Commit only the one-shot state claim BEFORE a permitted authorization-code
-- exchange. Unknown/failed exchange is terminal for this state, no retries.
CREATE FUNCTION current115_product_stepup_v1.claim_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 pkce_digest text,browser_digest text,claim_digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO st FROM current115_product_stepup_v1.state x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,x.pkce_sha,x.browser_binding_sha)
   =(t,s,k,intent,policy,actor,state_digest,nonce_digest,pkce_digest,browser_digest) FOR SHARE;
  IF NOT FOUND OR st.expires_at<=clock_timestamp() OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,st.expires_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha,claim_sha)
   VALUES(t,s,k,state_digest,claim_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Design: the existing OIDC verifier invokes this fixed RPC only after
-- independently verified signature, issuer/audience, actor, fresh MFA,
-- and exact protected callback state/code/PKCE. Caller must hold ONE DB
-- transaction and commit only after verifier returns the same exact identity.
-- One-shot nonce consumption and durable review_decision INSERT are atomic;
-- any failure/duplicate causes subtransaction rollback. No actual activation.
CREATE FUNCTION current115_product_stepup_v1.finish_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 claim_digest text,identity_digest text,verified_until timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE; c current115_metadata_admission_v1.review_challenge%ROWTYPE;
 ar current115_metadata_ui_v1.action_receipt%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT x.* INTO st FROM current115_product_stepup_v1.state x JOIN current115_product_stepup_v1.claimed cl USING(oidc_state_sha)
   WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,
         cl.tenant_id,cl.subject,cl.request_key,cl.claim_sha)=(t,s,k,intent,policy,actor,state_digest,nonce_digest,t,s,k,claim_digest) FOR SHARE OF x,cl;
  IF NOT FOUND OR verified_until IS NULL OR NOT isfinite(verified_until) OR verified_until<=clock_timestamp()
   OR verified_until>st.expires_at OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true
   OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,verified_until) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.identity_policy_sha)=(t,s,k,intent,st.review_nonce_sha,policy) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO ar FROM current115_metadata_ui_v1.action_receipt x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.policy_sha,x.reviewer_actor,x.action_sha,x.choice)
   =(t,s,k,intent,st.review_nonce_sha,policy,actor,st.action_sha,'APPROVE_METADATA_ONLY') FOR SHARE;
  IF NOT FOUND OR identity_digest IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||t||'|'||actor||'|'||intent||'|'||st.review_nonce_sha||'|'||policy||'|'||st.action_sha,'UTF8')),'hex') THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.consumed(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha,identity_sha)
   VALUES(t,s,k,state_digest,nonce_digest,identity_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
   VALUES(t,s,k,intent,st.review_nonce_sha,actor,policy,st.action_sha,ar.action_until,identity_digest,verified_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_product_stepup_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'product stepup not dormant';END IF;
END;$post$;
COMMIT;
),
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,subject,request_key,oidc_state_sha),
 FOREIGN KEY(tenant_id,subject,request_key,oidc_state_sha) REFERENCES current115_product_stepup_v1.state(tenant_id,subject,request_key,oidc_state_sha)
);
CREATE TABLE current115_product_stepup_v1.consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 oidc_state_sha text PRIMARY KEY REFERENCES current115_product_stepup_v1.claimed(oidc_state_sha),
 oidc_nonce_sha text NOT NULL UNIQUE CHECK(oidc_nonce_sha~'^[a-f0-9]{64}$'),
 identity_sha text NOT NULL UNIQUE CHECK(identity_sha~'^[a-f0-9]{64}$'),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
DO $policies$
DECLARE rel text; scope constant text:=
 'session_user=''customer_strategy_metadata_review_service'' AND tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['state','claimed','consumed'] LOOP
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_product_stepup_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_read ON current115_product_stepup_v1.%I FOR SELECT TO snapshot_owner USING(%s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_insert ON current115_product_stepup_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',rel,scope);
 END LOOP;
END;$policies$;
CREATE FUNCTION current115_product_stepup_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'product stepup immutable';END;$f$;
CREATE TRIGGER state_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.state FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER claimed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.claimed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER consumed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.consumed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();

-- The fixed product action source must be separately reviewed first.
-- Existing durable UI action is read by exact intent/nonce/policy/actor and
-- product profile, never a posted digest treated as consent.
CREATE FUNCTION current115_product_stepup_v1.action_current(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,until_at timestamptz)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c
  JOIN current115_metadata_ui_v1.action_receipt a ON
   (a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha)=(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
  JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.state_sha,st.nonce_sha,st.intent_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
    =(a.tenant_id,a.subject,a.request_key,a.state_sha,a.nonce_sha,a.intent_sha,a.policy_sha,a.reviewer_actor,a.action_until)
  WHERE (c.tenant_id,c.subject,c.request_key,c.intent_sha,c.identity_policy_sha,a.reviewer_actor,c.nonce_sha,a.action_sha)=($1,$2,$3,$4,$5,$6,$7,$8)
  AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
  AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
  AND a.choice='APPROVE_METADATA_ONLY'
  AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
  AND clock_timestamp()<$9 AND $9<=least(c.expires_at,to_timestamp(a.action_until),to_timestamp((c.intent->>'requested_review_until')::bigint))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(c.tenant_id,c.subject,c.request_key))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)))
$f$;

-- Form action has already been independently persisted. New distinct OIDC
-- state/nonce and PKCE/browser digests are generated by the protected server,
-- never provided as request authority. No raw token/code/PKCE persisted.
CREATE FUNCTION current115_product_stepup_v1.open_stepup(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,
 state_digest text,nonce_digest text,pkce_digest text,browser_digest text,until_at timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  IF current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,review_nonce,action,until_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.state(tenant_id,subject,request_key,reviewer_actor,intent_sha,policy_sha,review_nonce_sha,action_sha,oidc_state_sha,oidc_nonce_sha,pkce_sha,browser_binding_sha,expires_at)
  VALUES(t,s,k,actor,intent,policy,review_nonce,action,state_digest,nonce_digest,pkce_digest,browser_digest,until_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Commit only the one-shot state claim BEFORE a permitted authorization-code
-- exchange. Unknown/failed exchange is terminal for this state, no retries.
CREATE FUNCTION current115_product_stepup_v1.claim_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 pkce_digest text,browser_digest text,claim_digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO st FROM current115_product_stepup_v1.state x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,x.pkce_sha,x.browser_binding_sha)
   =(t,s,k,intent,policy,actor,state_digest,nonce_digest,pkce_digest,browser_digest) FOR SHARE;
  IF NOT FOUND OR st.expires_at<=clock_timestamp() OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,st.expires_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha,claim_sha)
   VALUES(t,s,k,state_digest,claim_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Design: the existing OIDC verifier invokes this fixed RPC only after
-- independently verified signature, issuer/audience, actor, fresh MFA,
-- and exact protected callback state/code/PKCE. Caller must hold ONE DB
-- transaction and commit only after verifier returns the same exact identity.
-- One-shot nonce consumption and durable review_decision INSERT are atomic;
-- any failure/duplicate causes subtransaction rollback. No actual activation.
CREATE FUNCTION current115_product_stepup_v1.finish_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 claim_digest text,identity_digest text,verified_until timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE; c current115_metadata_admission_v1.review_challenge%ROWTYPE;
 ar current115_metadata_ui_v1.action_receipt%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT x.* INTO st FROM current115_product_stepup_v1.state x JOIN current115_product_stepup_v1.claimed cl USING(oidc_state_sha)
   WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,
         cl.tenant_id,cl.subject,cl.request_key,cl.claim_sha)=(t,s,k,intent,policy,actor,state_digest,nonce_digest,t,s,k,claim_digest) FOR SHARE OF x,cl;
  IF NOT FOUND OR verified_until IS NULL OR NOT isfinite(verified_until) OR verified_until<=clock_timestamp()
   OR verified_until>st.expires_at OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true
   OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,verified_until) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.identity_policy_sha)=(t,s,k,intent,st.review_nonce_sha,policy) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO ar FROM current115_metadata_ui_v1.action_receipt x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.policy_sha,x.reviewer_actor,x.action_sha,x.choice)
   =(t,s,k,intent,st.review_nonce_sha,policy,actor,st.action_sha,'APPROVE_METADATA_ONLY') FOR SHARE;
  IF NOT FOUND OR identity_digest IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||t||'|'||actor||'|'||intent||'|'||st.review_nonce_sha||'|'||policy||'|'||st.action_sha,'UTF8')),'hex') THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.consumed(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha,identity_sha)
   VALUES(t,s,k,state_digest,nonce_digest,identity_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
   VALUES(t,s,k,intent,st.review_nonce_sha,actor,policy,st.action_sha,ar.action_until,identity_digest,verified_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_product_stepup_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'product stepup not dormant';END IF;
END;$post$;
COMMIT;
),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(tenant_id,subject,request_key,oidc_state_sha) REFERENCES current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha),
 FOREIGN KEY(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha) REFERENCES current115_product_stepup_v1.state(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha)
);
DO $policies$
DECLARE rel text; scope constant text:=
 'session_user=''customer_strategy_metadata_review_service'' AND tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['state','claimed','consumed'] LOOP
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_product_stepup_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_read ON current115_product_stepup_v1.%I FOR SELECT TO snapshot_owner USING(%s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_insert ON current115_product_stepup_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',rel,scope);
 END LOOP;
END;$policies$;
CREATE FUNCTION current115_product_stepup_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'product stepup immutable';END;$f$;
CREATE TRIGGER state_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.state FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER claimed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.claimed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER consumed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.consumed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();

-- The fixed product action source must be separately reviewed first.
-- Existing durable UI action is read by exact intent/nonce/policy/actor and
-- product profile, never a posted digest treated as consent.
CREATE FUNCTION current115_product_stepup_v1.action_current(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,until_at timestamptz)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c
  JOIN current115_metadata_ui_v1.action_receipt a ON
   (a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha)=(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
  JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.state_sha,st.nonce_sha,st.intent_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
    =(a.tenant_id,a.subject,a.request_key,a.state_sha,a.nonce_sha,a.intent_sha,a.policy_sha,a.reviewer_actor,a.action_until)
  WHERE (c.tenant_id,c.subject,c.request_key,c.intent_sha,c.identity_policy_sha,a.reviewer_actor,c.nonce_sha,a.action_sha)=($1,$2,$3,$4,$5,$6,$7,$8)
  AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
  AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
  AND a.choice='APPROVE_METADATA_ONLY'
  AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
  AND clock_timestamp()<$9 AND $9<=least(c.expires_at,to_timestamp(a.action_until),to_timestamp((c.intent->>'requested_review_until')::bigint))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(c.tenant_id,c.subject,c.request_key))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)))
$f$;

-- Form action has already been independently persisted. New distinct OIDC
-- state/nonce and PKCE/browser digests are generated by the protected server,
-- never provided as request authority. No raw token/code/PKCE persisted.
CREATE FUNCTION current115_product_stepup_v1.open_stepup(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,
 state_digest text,nonce_digest text,pkce_digest text,browser_digest text,until_at timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  IF current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,review_nonce,action,until_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.state(tenant_id,subject,request_key,reviewer_actor,intent_sha,policy_sha,review_nonce_sha,action_sha,oidc_state_sha,oidc_nonce_sha,pkce_sha,browser_binding_sha,expires_at)
  VALUES(t,s,k,actor,intent,policy,review_nonce,action,state_digest,nonce_digest,pkce_digest,browser_digest,until_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Commit only the one-shot state claim BEFORE a permitted authorization-code
-- exchange. Unknown/failed exchange is terminal for this state, no retries.
CREATE FUNCTION current115_product_stepup_v1.claim_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 pkce_digest text,browser_digest text,claim_digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO st FROM current115_product_stepup_v1.state x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,x.pkce_sha,x.browser_binding_sha)
   =(t,s,k,intent,policy,actor,state_digest,nonce_digest,pkce_digest,browser_digest) FOR SHARE;
  IF NOT FOUND OR st.expires_at<=clock_timestamp() OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,st.expires_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha,claim_sha)
   VALUES(t,s,k,state_digest,claim_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Design: the existing OIDC verifier invokes this fixed RPC only after
-- independently verified signature, issuer/audience, actor, fresh MFA,
-- and exact protected callback state/code/PKCE. Caller must hold ONE DB
-- transaction and commit only after verifier returns the same exact identity.
-- One-shot nonce consumption and durable review_decision INSERT are atomic;
-- any failure/duplicate causes subtransaction rollback. No actual activation.
CREATE FUNCTION current115_product_stepup_v1.finish_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 claim_digest text,identity_digest text,verified_until timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE; c current115_metadata_admission_v1.review_challenge%ROWTYPE;
 ar current115_metadata_ui_v1.action_receipt%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT x.* INTO st FROM current115_product_stepup_v1.state x JOIN current115_product_stepup_v1.claimed cl USING(oidc_state_sha)
   WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,
         cl.tenant_id,cl.subject,cl.request_key,cl.claim_sha)=(t,s,k,intent,policy,actor,state_digest,nonce_digest,t,s,k,claim_digest) FOR SHARE OF x,cl;
  IF NOT FOUND OR verified_until IS NULL OR NOT isfinite(verified_until) OR verified_until<=clock_timestamp()
   OR verified_until>st.expires_at OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true
   OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,verified_until) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.identity_policy_sha)=(t,s,k,intent,st.review_nonce_sha,policy) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO ar FROM current115_metadata_ui_v1.action_receipt x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.policy_sha,x.reviewer_actor,x.action_sha,x.choice)
   =(t,s,k,intent,st.review_nonce_sha,policy,actor,st.action_sha,'APPROVE_METADATA_ONLY') FOR SHARE;
  IF NOT FOUND OR identity_digest IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||t||'|'||actor||'|'||intent||'|'||st.review_nonce_sha||'|'||policy||'|'||st.action_sha,'UTF8')),'hex') THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.consumed(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha,identity_sha)
   VALUES(t,s,k,state_digest,nonce_digest,identity_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
   VALUES(t,s,k,intent,st.review_nonce_sha,actor,policy,st.action_sha,ar.action_until,identity_digest,verified_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_product_stepup_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'product stepup not dormant';END IF;
END;$post$;
COMMIT;
),
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,subject,request_key,oidc_state_sha),
 FOREIGN KEY(tenant_id,subject,request_key,oidc_state_sha) REFERENCES current115_product_stepup_v1.state(tenant_id,subject,request_key,oidc_state_sha)
);
CREATE TABLE current115_product_stepup_v1.consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 oidc_state_sha text PRIMARY KEY REFERENCES current115_product_stepup_v1.claimed(oidc_state_sha),
 oidc_nonce_sha text NOT NULL UNIQUE CHECK(oidc_nonce_sha~'^[a-f0-9]{64}$'),
 identity_sha text NOT NULL UNIQUE CHECK(identity_sha~'^[a-f0-9]{64}$'),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
DO $policies$
DECLARE rel text; scope constant text:=
 'session_user=''customer_strategy_metadata_review_service'' AND tenant_id=nullif(current_setting(''smarton.metadata_admit_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_admit_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_admit_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['state','claimed','consumed'] LOOP
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_product_stepup_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_product_stepup_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_read ON current115_product_stepup_v1.%I FOR SELECT TO snapshot_owner USING(%s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_insert ON current115_product_stepup_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',rel,scope);
 END LOOP;
END;$policies$;
CREATE FUNCTION current115_product_stepup_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'product stepup immutable';END;$f$;
CREATE TRIGGER state_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.state FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER claimed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.claimed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();
CREATE TRIGGER consumed_immutable BEFORE UPDATE OR DELETE ON current115_product_stepup_v1.consumed FOR EACH ROW EXECUTE FUNCTION current115_product_stepup_v1.immutable();

-- The fixed product action source must be separately reviewed first.
-- Existing durable UI action is read by exact intent/nonce/policy/actor and
-- product profile, never a posted digest treated as consent.
CREATE FUNCTION current115_product_stepup_v1.action_current(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,until_at timestamptz)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM current115_metadata_admission_v1.review_challenge c
  JOIN current115_metadata_ui_v1.action_receipt a ON
   (a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha)=(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
  JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.state_sha,st.nonce_sha,st.intent_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
    =(a.tenant_id,a.subject,a.request_key,a.state_sha,a.nonce_sha,a.intent_sha,a.policy_sha,a.reviewer_actor,a.action_until)
  WHERE (c.tenant_id,c.subject,c.request_key,c.intent_sha,c.identity_policy_sha,a.reviewer_actor,c.nonce_sha,a.action_sha)=($1,$2,$3,$4,$5,$6,$7,$8)
  AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
  AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
  AND a.choice='APPROVE_METADATA_ONLY'
  AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
  AND clock_timestamp()<$9 AND $9<=least(c.expires_at,to_timestamp(a.action_until),to_timestamp((c.intent->>'requested_review_until')::bigint))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(c.tenant_id,c.subject,c.request_key))
  AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision d WHERE (d.tenant_id,d.subject,d.request_key)=(c.tenant_id,c.subject,c.request_key)))
$f$;

-- Form action has already been independently persisted. New distinct OIDC
-- state/nonce and PKCE/browser digests are generated by the protected server,
-- never provided as request authority. No raw token/code/PKCE persisted.
CREATE FUNCTION current115_product_stepup_v1.open_stepup(t text,s text,k text,intent text,policy text,actor text,review_nonce text,action text,
 state_digest text,nonce_digest text,pkce_digest text,browser_digest text,until_at timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  IF current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,review_nonce,action,until_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.state(tenant_id,subject,request_key,reviewer_actor,intent_sha,policy_sha,review_nonce_sha,action_sha,oidc_state_sha,oidc_nonce_sha,pkce_sha,browser_binding_sha,expires_at)
  VALUES(t,s,k,actor,intent,policy,review_nonce,action,state_digest,nonce_digest,pkce_digest,browser_digest,until_at) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Commit only the one-shot state claim BEFORE a permitted authorization-code
-- exchange. Unknown/failed exchange is terminal for this state, no retries.
CREATE FUNCTION current115_product_stepup_v1.claim_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 pkce_digest text,browser_digest text,claim_digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  IF current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO st FROM current115_product_stepup_v1.state x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,x.pkce_sha,x.browser_binding_sha)
   =(t,s,k,intent,policy,actor,state_digest,nonce_digest,pkce_digest,browser_digest) FOR SHARE;
  IF NOT FOUND OR st.expires_at<=clock_timestamp() OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,st.expires_at) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.claimed(tenant_id,subject,request_key,oidc_state_sha,claim_sha)
   VALUES(t,s,k,state_digest,claim_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;

-- Design: the existing OIDC verifier invokes this fixed RPC only after
-- independently verified signature, issuer/audience, actor, fresh MFA,
-- and exact protected callback state/code/PKCE. Caller must hold ONE DB
-- transaction and commit only after verifier returns the same exact identity.
-- One-shot nonce consumption and durable review_decision INSERT are atomic;
-- any failure/duplicate causes subtransaction rollback. No actual activation.
CREATE FUNCTION current115_product_stepup_v1.finish_stepup(t text,s text,k text,intent text,policy text,actor text,state_digest text,nonce_digest text,
 claim_digest text,identity_digest text,verified_until timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE prior jsonb; st current115_product_stepup_v1.state%ROWTYPE; c current115_metadata_admission_v1.review_challenge%ROWTYPE;
 ar current115_metadata_ui_v1.action_receipt%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_metadata_review_service' OR current115_product_stepup_v1.enabled() IS DISTINCT FROM true
 OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true THEN RETURN false;END IF;
 prior:=current115_metadata_admission_v1.capture_scope();
 BEGIN
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
  OR NOT pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:'||t||':'||k,0)) THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.scope_set(t,s,k);
  SELECT x.* INTO st FROM current115_product_stepup_v1.state x JOIN current115_product_stepup_v1.claimed cl USING(oidc_state_sha)
   WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.policy_sha,x.reviewer_actor,x.oidc_state_sha,x.oidc_nonce_sha,
         cl.tenant_id,cl.subject,cl.request_key,cl.claim_sha)=(t,s,k,intent,policy,actor,state_digest,nonce_digest,t,s,k,claim_digest) FOR SHARE OF x,cl;
  IF NOT FOUND OR verified_until IS NULL OR NOT isfinite(verified_until) OR verified_until<=clock_timestamp()
   OR verified_until>st.expires_at OR current115_product_stepup_v1.product_scope_current(t,s,k,intent,policy,actor) IS DISTINCT FROM true
   OR current115_product_stepup_v1.action_current(t,s,k,intent,policy,actor,st.review_nonce_sha,st.action_sha,verified_until) IS DISTINCT FROM true THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO c FROM current115_metadata_admission_v1.review_challenge x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.identity_policy_sha)=(t,s,k,intent,st.review_nonce_sha,policy) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  SELECT * INTO ar FROM current115_metadata_ui_v1.action_receipt x WHERE (x.tenant_id,x.subject,x.request_key,x.intent_sha,x.nonce_sha,x.policy_sha,x.reviewer_actor,x.action_sha,x.choice)
   =(t,s,k,intent,st.review_nonce_sha,policy,actor,st.action_sha,'APPROVE_METADATA_ONLY') FOR SHARE;
  IF NOT FOUND OR identity_digest IS DISTINCT FROM encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||t||'|'||actor||'|'||intent||'|'||st.review_nonce_sha||'|'||policy||'|'||st.action_sha,'UTF8')),'hex') THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_product_stepup_v1.consumed(tenant_id,subject,request_key,oidc_state_sha,oidc_nonce_sha,identity_sha)
   VALUES(t,s,k,state_digest,nonce_digest,identity_digest) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
   VALUES(t,s,k,intent,st.review_nonce_sha,actor,policy,st.action_sha,ar.action_until,identity_digest,verified_until) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'product stepup unavailable';END IF;
  PERFORM current115_metadata_admission_v1.restore_scope(prior);RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_product_stepup_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='current115_product_stepup_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.relnamespace='current115_product_stepup_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 THEN RAISE EXCEPTION 'product stepup not dormant';END IF;
END;$post$;
COMMIT;
