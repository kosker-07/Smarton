-- REVIEW ONLY: current signed consent -> separate source, audit, append roles.
-- No external service or role provisioning; preserve canonical SQL bodies.
BEGIN;
DO $p$ BEGIN
 IF (SELECT count(*) FROM pg_roles r WHERE rolname IN ('ga4_core_execution_source','ga4_core_execution_audit','ga4_observation_writer') AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>3
 OR to_regclass('snapshot_v1.ga4_core_consent_challenge') IS NULL OR to_regprocedure('snapshot_v1.ga4_append_proven(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint,bytea,bytea,bigint)') IS NULL THEN RAISE EXCEPTION 'execution prerequisites'; END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.ga4_core_execution_peers(
 action_sha256 bytea PRIMARY KEY REFERENCES snapshot_v1.ga4_core_consent_enrollment(action_sha256),
 source_peer bytea NOT NULL CHECK(octet_length(source_peer)=32),audit_peer bytea NOT NULL CHECK(octet_length(audit_peer)=32),append_peer bytea NOT NULL CHECK(octet_length(append_peer)=32),
 CHECK(source_peer<>audit_peer AND source_peer<>append_peer AND audit_peer<>append_peer));
CREATE TABLE snapshot_v1.ga4_core_execution_run(
 action_sha256 bytea PRIMARY KEY REFERENCES snapshot_v1.ga4_core_execution_peers(action_sha256),
 phase text NOT NULL CHECK(phase IN ('BEGUN','OAUTH','SETUP','REPORT','SEALED','AUDITED','APPENDED')),
 payload_sha256 bytea CHECK(payload_sha256 IS NULL OR octet_length(payload_sha256)=32),receipt_sha256 bytea CHECK(receipt_sha256 IS NULL OR octet_length(receipt_sha256)=32),
 CHECK((phase IN ('SEALED','AUDITED','APPENDED'))=(payload_sha256 IS NOT NULL)),CHECK((phase='APPENDED')=(receipt_sha256 IS NOT NULL)));
CREATE TABLE snapshot_v1.ga4_core_execution_audit(
 action_sha256 bytea PRIMARY KEY REFERENCES snapshot_v1.ga4_core_execution_run(action_sha256),
 request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),response_sha256 bytea NOT NULL CHECK(octet_length(response_sha256)=32),
 report_day date NOT NULL,observed bigint NOT NULL,session_count bigint NOT NULL CHECK(session_count BETWEEN 0 AND 9007199254740991),
 setup_request_sha256 bytea NOT NULL CHECK(octet_length(setup_request_sha256)=32),setup_response_sha256 bytea NOT NULL CHECK(octet_length(setup_response_sha256)=32),setup_at bigint NOT NULL);
ALTER TABLE snapshot_v1.ga4_core_execution_peers ENABLE ROW LEVEL SECURITY;ALTER TABLE snapshot_v1.ga4_core_execution_peers FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_execution_run ENABLE ROW LEVEL SECURITY;ALTER TABLE snapshot_v1.ga4_core_execution_run FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_execution_audit ENABLE ROW LEVEL SECURITY;ALTER TABLE snapshot_v1.ga4_core_execution_audit FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.ga4_core_execution_peers,snapshot_v1.ga4_core_execution_run,snapshot_v1.ga4_core_execution_audit FROM PUBLIC;
CREATE POLICY core_exec_enroll ON snapshot_v1.ga4_core_execution_peers FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND snapshot_v1.recovery_is_open());
DO $p$ DECLARE tab text; scoped text:='session_user IN (''ga4_core_execution_source'',''ga4_core_execution_audit'',''ga4_observation_writer'') AND encode(action_sha256,''hex'')=nullif(current_setting(''smarton.ga4_consent_action'',true),'''')'; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_core_execution_peers','ga4_core_execution_run','ga4_core_execution_audit','ga4_core_consent_enrollment','ga4_core_consent_challenge'] LOOP
  EXECUTE format('CREATE POLICY core_exec_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING (session_user=''snapshot_owner'' OR (%s))',tab,scoped);
 END LOOP;
 EXECUTE format('CREATE POLICY core_exec_source_insert ON snapshot_v1.ga4_core_execution_run FOR INSERT TO snapshot_owner WITH CHECK (session_user=''ga4_core_execution_source'' AND (%s) AND phase=''BEGUN'')',scoped);
 EXECUTE format('CREATE POLICY core_exec_run_update ON snapshot_v1.ga4_core_execution_run FOR UPDATE TO snapshot_owner USING (%s) WITH CHECK (%s)',scoped,scoped);
 EXECUTE format('CREATE POLICY core_exec_audit_insert ON snapshot_v1.ga4_core_execution_audit FOR INSERT TO snapshot_owner WITH CHECK (session_user=''ga4_core_execution_audit'' AND (%s))',scoped);
END $p$;
CREATE POLICY core_exec_scope_read ON snapshot_v1.ga4_core_preflight_scope FOR SELECT TO snapshot_owner USING(session_user IN ('ga4_core_execution_source','ga4_core_execution_audit','ga4_observation_writer'));
CREATE POLICY core_exec_review_read ON snapshot_v1.ga4_core_preflight_review FOR SELECT TO snapshot_owner USING(session_user IN ('ga4_core_execution_source','ga4_core_execution_audit','ga4_observation_writer') AND encode(scope_sha256,'hex')=nullif(current_setting('smarton.ga4_core_scope',true),''));
DO $p$ DECLARE target text; predicate text; BEGIN
 FOREACH target IN ARRAY ARRAY['membership','connector_grant','ga4_live_binding','ga4_live_credential'] LOOP
  predicate:='session_user IN (''ga4_core_execution_source'',''ga4_core_execution_audit'',''ga4_observation_writer'') AND tenant_id=nullif(current_setting(''smarton.ga4_core_tenant'',true),'''') AND ';
  IF target='membership' THEN predicate:=predicate||'subject IN (nullif(current_setting(''smarton.ga4_core_subject'',true),''''),nullif(current_setting(''smarton.ga4_core_reviewer'',true),''''))';
  ELSE predicate:=predicate||'subject=nullif(current_setting(''smarton.ga4_core_subject'',true),'''') AND account=nullif(current_setting(''smarton.ga4_core_account'',true),'''')'; IF target='connector_grant' THEN predicate:=predicate||' AND source=''ga4_firebase'''; END IF; END IF;
  EXECUTE format('CREATE POLICY core_exec_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING (%s)',target,predicate);
  IF target<>'ga4_live_credential' THEN EXECUTE format('CREATE POLICY core_exec_scope_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING (%s) WITH CHECK(false)',target,predicate);END IF;
 END LOOP;
END $p$;
CREATE FUNCTION snapshot_v1.ga4_core_execution_peer() RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to(jsonb_build_array(ga4_core_ssl_meta.ssl_client_dn(),ga4_core_ssl_meta.ssl_client_serial()::text,ga4_core_ssl_meta.ssl_issuer_dn())::text,'UTF8'))
 WHERE session_user IN ('ga4_core_execution_source','ga4_core_execution_audit','ga4_observation_writer') AND ga4_core_ssl_meta.ssl_is_used() AND ga4_core_ssl_meta.ssl_client_cert_present()
 AND ga4_core_ssl_meta.ssl_version() IN ('TLSv1.2','TLSv1.3') AND ga4_core_ssl_meta.ssl_client_dn_field('CN')=session_user AND ga4_core_ssl_meta.ssl_client_serial()>0;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_execution_peer() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_execution_bound(action bytea,st bytea,token bytea) RETURNS TABLE(scope_row snapshot_v1.ga4_core_preflight_scope,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE e snapshot_v1.ga4_core_consent_enrollment%ROWTYPE; c snapshot_v1.ga4_core_consent_challenge%ROWTYPE; x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; p snapshot_v1.ga4_core_execution_peers%ROWTYPE; r snapshot_v1.ga4_core_preflight_review%ROWTYPE; k text; actual bytea;
BEGIN
 IF octet_length(action) IS DISTINCT FROM 32 OR octet_length(st) IS DISTINCT FROM 32 OR octet_length(token) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN;END IF;
 FOREACH k IN ARRAY ARRAY['smarton.ga4_consent_action','smarton.ga4_core_scope','smarton.ga4_core_tenant','smarton.ga4_core_subject','smarton.ga4_core_reviewer','smarton.ga4_core_account','smarton.tenant','smarton.connector_subject','smarton.session_digest'] LOOP IF nullif(current_setting(k,true),'') IS NOT NULL THEN RETURN;END IF; END LOOP;
 actual:=snapshot_v1.ga4_core_execution_peer();IF actual IS NULL THEN RETURN;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=rr.oid OR m.roleid=rr.oid))
 OR EXISTS(SELECT 1 FROM pg_class cl JOIN pg_namespace n ON n.oid=cl.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND cl.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,cl.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,cl.oid,'DELETE,TRUNCATE,TRIGGER')))
 OR EXISTS(SELECT 1 FROM pg_proc pr JOIN pg_namespace n ON n.oid=pr.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(session_user,pr.oid,'EXECUTE') AND pr.oid NOT IN (to_regprocedure('snapshot_v1.ga4_core_execution_peer()'),CASE session_user WHEN 'ga4_core_execution_source' THEN to_regprocedure('snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea)') WHEN 'ga4_core_execution_audit' THEN to_regprocedure('snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint)') ELSE to_regprocedure('snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea)') END)) THEN RETURN;END IF;
 PERFORM set_config('smarton.ga4_consent_action',encode(action,'hex'),true);
 SELECT * INTO p FROM snapshot_v1.ga4_core_execution_peers y WHERE y.action_sha256=action;
 IF NOT FOUND OR actual IS DISTINCT FROM (CASE session_user WHEN 'ga4_core_execution_source' THEN p.source_peer WHEN 'ga4_core_execution_audit' THEN p.audit_peer WHEN 'ga4_observation_writer' THEN p.append_peer END) THEN RETURN;END IF;
 SELECT * INTO e FROM snapshot_v1.ga4_core_consent_enrollment y WHERE y.action_sha256=action;
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_scope y WHERE y.scope_sha256=e.scope_sha256;
 IF NOT FOUND OR (e.tenant_id,e.subject) IS DISTINCT FROM (x.tenant_id,x.subject) OR p.source_peer IN (e.peer_sha256,x.service_peer_sha256,x.reviewer_peer_sha256) OR p.audit_peer IN (e.peer_sha256,x.service_peer_sha256,x.reviewer_peer_sha256) OR p.append_peer IN (e.peer_sha256,x.service_peer_sha256,x.reviewer_peer_sha256) THEN RETURN;END IF;
 PERFORM set_config('smarton.ga4_core_scope',encode(x.scope_sha256,'hex'),true);PERFORM set_config('smarton.ga4_core_tenant',x.tenant_id,true);PERFORM set_config('smarton.ga4_core_subject',x.subject,true);PERFORM set_config('smarton.ga4_core_reviewer',x.reviewer_actor,true);PERFORM set_config('smarton.ga4_core_account',x.account,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('ga4-core-preflight:'||encode(x.scope_sha256,'hex'),0));
 IF NOT snapshot_v1.ga4_core_preflight_current(x) THEN RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_core_preflight_review y WHERE y.scope_sha256=x.scope_sha256 ORDER BY review_generation DESC LIMIT 1;
 IF NOT FOUND OR NOT r.active OR r.review_generation<>e.review_generation OR r.consent_evidence_sha256 IS DISTINCT FROM action OR r.expires_at<=clock_timestamp() THEN RETURN;END IF;
 SELECT * INTO c FROM snapshot_v1.ga4_core_consent_challenge y WHERE y.action_sha256=action;
 IF NOT FOUND OR c.phase<>'VERIFIED' OR c.state_sha256<>st OR c.token_sha256 IS DISTINCT FROM token OR c.expires_at<=clock_timestamp() THEN RETURN;END IF;
 RETURN QUERY SELECT x,floor(extract(epoch FROM least(r.expires_at,c.expires_at)))::bigint;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_execution_bound(bytea,bytea,bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_execution_source(action bytea,st bytea,token bytea,who text,bhash bytea,cg bigint,op text,payload bytea) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE until_at bigint; changed bigint; expected text; next_phase text;
BEGIN
 IF session_user<>'ga4_core_execution_source' OR who IS NULL OR octet_length(bhash) IS DISTINCT FROM 32 OR cg IS NULL OR op NOT IN ('begin','current','oauth','setup','report','seal') OR (op='seal' AND octet_length(payload) IS DISTINCT FROM 32) OR (op<>'seal' AND payload IS NOT NULL) THEN RETURN NULL;END IF;
 SELECT z.valid_until INTO until_at FROM snapshot_v1.ga4_core_execution_bound(action,st,token) z WHERE (z.scope_row).subject=who AND (z.scope_row).binding_sha256=bhash AND (z.scope_row).credential_generation=cg;IF NOT FOUND OR until_at<=extract(epoch FROM clock_timestamp())+15 THEN RETURN NULL;END IF;
 IF op='begin' THEN INSERT INTO snapshot_v1.ga4_core_execution_run VALUES(action,'BEGUN',NULL,NULL) ON CONFLICT DO NOTHING;GET DIAGNOSTICS changed=ROW_COUNT;
 ELSIF op='current' THEN SELECT count(*) INTO changed FROM snapshot_v1.ga4_core_execution_run y WHERE y.action_sha256=action AND y.phase IN ('BEGUN','OAUTH','SETUP','REPORT');
 ELSE expected:=CASE op WHEN 'oauth' THEN 'BEGUN' WHEN 'setup' THEN 'OAUTH' WHEN 'report' THEN 'SETUP' WHEN 'seal' THEN 'REPORT' END;next_phase:=CASE op WHEN 'oauth' THEN 'OAUTH' WHEN 'setup' THEN 'SETUP' WHEN 'report' THEN 'REPORT' WHEN 'seal' THEN 'SEALED' END;
  UPDATE snapshot_v1.ga4_core_execution_run SET phase=next_phase,payload_sha256=payload WHERE action_sha256=action AND phase=expected;GET DIAGNOSTICS changed=ROW_COUNT;
 END IF;
 RETURN CASE WHEN changed=1 THEN until_at ELSE NULL END;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_execution_payload(req bytea,resp bytea,d date,observed bigint,n bigint,setup_req bytea,setup_resp bytea,setup_at bigint) RETURNS bytea
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to(jsonb_build_array(encode(req,'hex'),encode(resp,'hex'),to_char(d,'YYYY-MM-DD'),observed,n,encode(setup_req,'hex'),encode(setup_resp,'hex'),setup_at)::text,'UTF8'));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_execution_payload(bytea,bytea,date,bigint,bigint,bytea,bytea,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_execution_audit(action bytea,st bytea,token bytea,req bytea,resp bytea,d date,observed bigint,n bigint,setup_req bytea,setup_resp bytea,setup_at bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE until_at bigint; r snapshot_v1.ga4_core_execution_run%ROWTYPE;
BEGIN
 IF session_user<>'ga4_core_execution_audit' OR octet_length(req) IS DISTINCT FROM 32 OR octet_length(resp) IS DISTINCT FROM 32 OR octet_length(setup_req) IS DISTINCT FROM 32 OR octet_length(setup_resp) IS DISTINCT FROM 32 OR n IS NULL OR n NOT BETWEEN 0 AND 9007199254740991 OR d IS NULL OR observed IS NULL OR setup_at IS NULL OR setup_at>observed OR setup_at<observed-120 THEN RETURN false;END IF;
 SELECT valid_until INTO until_at FROM snapshot_v1.ga4_core_execution_bound(action,st,token);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_core_execution_run y WHERE y.action_sha256=action FOR UPDATE;
 IF NOT FOUND OR r.phase<>'SEALED' OR r.payload_sha256 IS DISTINCT FROM snapshot_v1.ga4_core_execution_payload(req,resp,d,observed,n,setup_req,setup_resp,setup_at) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.ga4_core_execution_audit VALUES(action,req,resp,d,observed,n,setup_req,setup_resp,setup_at);
 UPDATE snapshot_v1.ga4_core_execution_run SET phase='AUDITED' WHERE action_sha256=action AND phase='SEALED';RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_execution_append(action bytea,st bytea,token bytea) RETURNS bytea
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; bound record; until_at bigint;r snapshot_v1.ga4_core_execution_run%ROWTYPE;a snapshot_v1.ga4_core_execution_audit%ROWTYPE;receipt bytea;
BEGIN
 IF session_user<>'ga4_observation_writer' THEN RETURN NULL;END IF;
 SELECT * INTO bound FROM snapshot_v1.ga4_core_execution_bound(action,st,token);
 IF NOT FOUND THEN RETURN NULL;END IF; x:=bound.scope_row;until_at:=bound.valid_until;
 SELECT * INTO r FROM snapshot_v1.ga4_core_execution_run y WHERE y.action_sha256=action FOR UPDATE;
 IF NOT FOUND OR r.phase<>'AUDITED' THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.ga4_core_execution_audit y WHERE y.action_sha256=action;
 IF NOT FOUND OR r.payload_sha256 IS DISTINCT FROM snapshot_v1.ga4_core_execution_payload(a.request_sha256,a.response_sha256,a.report_day,a.observed,a.session_count,a.setup_request_sha256,a.setup_response_sha256,a.setup_at) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.tenant',x.tenant_id,true);PERFORM set_config('smarton.connector_subject',x.subject,true);
 receipt:=snapshot_v1.ga4_append_proven(x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256,x.property_id,x.stream_id,x.platform,a.request_sha256,a.response_sha256,a.report_day,a.observed,a.session_count,x.credential_sha256,x.credential_generation,a.setup_request_sha256,a.setup_response_sha256,a.setup_at);
 IF receipt IS NULL THEN RETURN NULL;END IF;
 IF until_at<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'execution consent expired';END IF;
 UPDATE snapshot_v1.ga4_core_execution_run SET phase='APPENDED',receipt_sha256=receipt WHERE action_sha256=action AND phase='AUDITED';IF NOT FOUND THEN RAISE EXCEPTION 'execution receipt unavailable';END IF;
 RETURN receipt;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO ga4_core_execution_source,ga4_core_execution_audit;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_execution_peer() TO ga4_core_execution_source,ga4_core_execution_audit,ga4_observation_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea) TO ga4_core_execution_source;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint) TO ga4_core_execution_audit;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea) TO ga4_observation_writer;
-- Restricted dedicated profile only: remove direct writer paths. The old
-- receiver cannot run in this profile or bypass reviewed consent+audit.
REVOKE EXECUTE ON FUNCTION snapshot_v1.ga4_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text),snapshot_v1.ga4_credential_allowed(text,text,text,bigint,bigint,bytea,bytea,bigint),snapshot_v1.ga4_append_proven(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint,bytea,bytea,bigint) FROM ga4_observation_writer;
COMMIT;
