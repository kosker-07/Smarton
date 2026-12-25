-- Review-only explicit delegated consent verification; no provider or canonical service grant.
BEGIN;
DO $p$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='ga4_core_consent_operator' AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'independent consent operator role required'; END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.ga4_core_consent_enrollment (
 scope_sha256 bytea NOT NULL REFERENCES snapshot_v1.ga4_core_preflight_scope(scope_sha256),
 review_generation bigint NOT NULL CHECK(review_generation BETWEEN 1 AND 9007199254740991),
 peer_sha256 bytea NOT NULL CHECK(octet_length(peer_sha256)=32),
 policy_sha256 bytea NOT NULL CHECK(octet_length(policy_sha256)=32),
 tenant_id snapshot_v1.label NOT NULL,
 subject snapshot_v1.label NOT NULL,
 action_sha256 bytea PRIMARY KEY CHECK(octet_length(action_sha256)=32),
 UNIQUE(scope_sha256,review_generation),
 CHECK(action_sha256=sha256(convert_to('ga4-core-readonly-consent-v1:'||encode(scope_sha256,'hex')||':'||review_generation::text||':'||encode(peer_sha256,'hex')||':'||encode(policy_sha256,'hex')||':'||encode(convert_to(tenant_id,'UTF8'),'hex')||':'||encode(convert_to(subject,'UTF8'),'hex'),'UTF8')))
);
CREATE TABLE snapshot_v1.ga4_core_consent_challenge (
 action_sha256 bytea PRIMARY KEY REFERENCES snapshot_v1.ga4_core_consent_enrollment(action_sha256),
 state_sha256 bytea UNIQUE NOT NULL CHECK(octet_length(state_sha256)=32),
 nonce_sha256 bytea UNIQUE NOT NULL CHECK(octet_length(nonce_sha256)=32),
 pkce_sha256 bytea UNIQUE NOT NULL CHECK(octet_length(pkce_sha256)=32),
 expires_at timestamptz NOT NULL,
 phase text NOT NULL CHECK(phase IN ('ISSUED','CLAIMED','VERIFIED')),
 token_sha256 bytea CHECK(token_sha256 IS NULL OR octet_length(token_sha256)=32),
 CHECK((phase='VERIFIED')=(token_sha256 IS NOT NULL))
);
ALTER TABLE snapshot_v1.ga4_core_consent_enrollment ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_consent_enrollment FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_consent_challenge ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_consent_challenge FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.ga4_core_consent_enrollment,snapshot_v1.ga4_core_consent_challenge FROM PUBLIC;
CREATE POLICY consent_enroll_owner ON snapshot_v1.ga4_core_consent_enrollment FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND snapshot_v1.recovery_is_open());
CREATE POLICY consent_enroll_scope ON snapshot_v1.ga4_core_consent_enrollment FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','ga4_core_consent_operator'));
CREATE POLICY consent_challenge_read ON snapshot_v1.ga4_core_consent_challenge FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner' OR (session_user='ga4_core_consent_operator' AND encode(action_sha256,'hex')=nullif(current_setting('smarton.ga4_consent_action',true),'')));
CREATE POLICY consent_challenge_insert ON snapshot_v1.ga4_core_consent_challenge FOR INSERT TO snapshot_owner WITH CHECK(session_user='ga4_core_consent_operator' AND encode(action_sha256,'hex')=nullif(current_setting('smarton.ga4_consent_action',true),'') AND snapshot_v1.recovery_is_open());
CREATE POLICY consent_challenge_update ON snapshot_v1.ga4_core_consent_challenge FOR UPDATE TO snapshot_owner USING(session_user='ga4_core_consent_operator' AND encode(action_sha256,'hex')=nullif(current_setting('smarton.ga4_consent_action',true),'')) WITH CHECK(session_user='ga4_core_consent_operator' AND encode(action_sha256,'hex')=nullif(current_setting('smarton.ga4_consent_action',true),'') AND snapshot_v1.recovery_is_open());
CREATE POLICY core_consent_scope_read ON snapshot_v1.ga4_core_preflight_scope FOR SELECT TO snapshot_owner USING(session_user='ga4_core_consent_operator');
CREATE POLICY core_consent_review_read ON snapshot_v1.ga4_core_preflight_review FOR SELECT TO snapshot_owner USING(session_user='ga4_core_consent_operator' AND encode(scope_sha256,'hex')=nullif(current_setting('smarton.ga4_core_scope',true),''));
DO $p$
DECLARE target text; predicate text;
BEGIN
 FOREACH target IN ARRAY ARRAY['membership','connector_grant','ga4_live_binding','ga4_live_credential'] LOOP
  predicate:='session_user=''ga4_core_consent_operator'' AND tenant_id=nullif(current_setting(''smarton.ga4_core_tenant'',true),'''') AND ';
  IF target='membership' THEN predicate:=predicate||'subject IN (nullif(current_setting(''smarton.ga4_core_subject'',true),''''),nullif(current_setting(''smarton.ga4_core_reviewer'',true),''''))';
  ELSE
   predicate:=predicate||'subject=nullif(current_setting(''smarton.ga4_core_subject'',true),'''') AND account=nullif(current_setting(''smarton.ga4_core_account'',true),'''')';
   IF target='connector_grant' THEN predicate:=predicate||' AND source=''ga4_firebase'''; END IF;
  END IF;
  EXECUTE format('CREATE POLICY ga4_core_consent_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING (%s)',target,predicate);
  IF target<>'ga4_live_credential' THEN EXECUTE format('CREATE POLICY ga4_core_consent_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING (%s) WITH CHECK(false)',target,predicate); END IF;
 END LOOP;
END $p$;
CREATE FUNCTION snapshot_v1.ga4_core_consent_peer() RETURNS bytea
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to(jsonb_build_array(ga4_core_ssl_meta.ssl_client_dn(),ga4_core_ssl_meta.ssl_client_serial()::text,ga4_core_ssl_meta.ssl_issuer_dn())::text,'UTF8'))
 WHERE session_user='ga4_core_consent_operator'
 AND EXISTS(SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='sslinfo' AND e.extversion='1.2' AND n.nspname='ga4_core_ssl_meta')
 AND ga4_core_ssl_meta.ssl_is_used() AND ga4_core_ssl_meta.ssl_client_cert_present()
 AND ga4_core_ssl_meta.ssl_version() IN ('TLSv1.2','TLSv1.3')
 AND ga4_core_ssl_meta.ssl_client_dn_field('CN')=session_user
 AND ga4_core_ssl_meta.ssl_client_dn() IS NOT NULL AND ga4_core_ssl_meta.ssl_issuer_dn() IS NOT NULL AND ga4_core_ssl_meta.ssl_client_serial()>0
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_consent_peer() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_consent_acl() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='ga4_core_consent_operator'
 AND EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND has_schema_privilege(session_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(session_user,'snapshot_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
 AND has_function_privilege(session_user,p.oid,'EXECUTE')
 AND p.oid NOT IN (to_regprocedure('snapshot_v1.ga4_core_consent_peer()'),to_regprocedure('snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea)')))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
 AND c.relkind IN ('r','p','v','m','f')
 AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_consent_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_consent_bound(action bytea) RETURNS timestamptz
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE e snapshot_v1.ga4_core_consent_enrollment%ROWTYPE; x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; r snapshot_v1.ga4_core_preflight_review%ROWTYPE; k text;
BEGIN
 IF octet_length(action) IS DISTINCT FROM 32 OR NOT snapshot_v1.ga4_core_consent_acl() OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL; END IF;
 FOREACH k IN ARRAY ARRAY['smarton.ga4_consent_action','smarton.ga4_core_scope','smarton.ga4_core_tenant','smarton.ga4_core_subject','smarton.ga4_core_reviewer','smarton.ga4_core_account','smarton.tenant','smarton.connector_subject','smarton.session_digest'] LOOP
  IF nullif(current_setting(k,true),'') IS NOT NULL THEN RETURN NULL; END IF;
 END LOOP;
 SELECT * INTO e FROM snapshot_v1.ga4_core_consent_enrollment z WHERE z.action_sha256=action;
 IF NOT FOUND OR snapshot_v1.ga4_core_consent_peer() IS DISTINCT FROM e.peer_sha256 THEN RETURN NULL; END IF;
 SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_scope z WHERE z.scope_sha256=e.scope_sha256;
 IF NOT FOUND OR e.peer_sha256 IN (x.service_peer_sha256,x.reviewer_peer_sha256) OR (e.tenant_id,e.subject) IS DISTINCT FROM (x.tenant_id,x.subject) THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.ga4_consent_action',encode(action,'hex'),true);
 PERFORM set_config('smarton.ga4_core_scope',encode(x.scope_sha256,'hex'),true);
 PERFORM set_config('smarton.ga4_core_tenant',x.tenant_id,true);
 PERFORM set_config('smarton.ga4_core_subject',x.subject,true);
 PERFORM set_config('smarton.ga4_core_reviewer',x.reviewer_actor,true);
 PERFORM set_config('smarton.ga4_core_account',x.account,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('ga4-core-preflight:'||encode(x.scope_sha256,'hex'),0));
 IF NOT snapshot_v1.ga4_core_preflight_current(x) THEN RETURN NULL; END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_core_preflight_review v WHERE v.scope_sha256=x.scope_sha256 ORDER BY review_generation DESC LIMIT 1;
 IF NOT FOUND OR NOT r.active OR r.review_generation<>e.review_generation OR r.expires_at<=clock_timestamp()
 OR r.consent_evidence_sha256 IS DISTINCT FROM action THEN RETURN NULL; END IF;
 RETURN r.expires_at;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_consent_bound(bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_consent_transition(action bytea,op text,st bytea,no bytea,pk bytea,token_digest bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE until_at timestamptz; changed bigint;
BEGIN
 IF op NOT IN ('issue','claim','verify') OR op IS NULL OR octet_length(st) IS DISTINCT FROM 32 OR octet_length(no) IS DISTINCT FROM 32 OR octet_length(pk) IS DISTINCT FROM 32
 OR (op='verify' AND octet_length(token_digest) IS DISTINCT FROM 32) OR (op<>'verify' AND token_digest IS NOT NULL) THEN RETURN false; END IF;
 until_at:=snapshot_v1.ga4_core_consent_bound(action);
 IF until_at IS NULL OR until_at<=clock_timestamp() THEN RETURN false; END IF;
 IF op='issue' THEN
  INSERT INTO snapshot_v1.ga4_core_consent_challenge(action_sha256,state_sha256,nonce_sha256,pkce_sha256,expires_at,phase)
   VALUES(action,st,no,pk,least(until_at,clock_timestamp()+interval '5 minutes'),'ISSUED') ON CONFLICT DO NOTHING;
 ELSE
  UPDATE snapshot_v1.ga4_core_consent_challenge SET phase=CASE WHEN op='claim' THEN 'CLAIMED' ELSE 'VERIFIED' END,token_sha256=token_digest
  WHERE action_sha256=action AND state_sha256=st AND nonce_sha256=no AND pkce_sha256=pk
   AND expires_at>clock_timestamp() AND phase=CASE WHEN op='claim' THEN 'ISSUED' ELSE 'CLAIMED' END;
 END IF;
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed=1;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO ga4_core_consent_operator;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_consent_peer(),snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea) TO ga4_core_consent_operator;
COMMIT;
