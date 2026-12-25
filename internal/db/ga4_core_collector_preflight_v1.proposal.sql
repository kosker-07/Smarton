-- Independent core-GA4 operator metadata preflight, NOT a send/credential permit.
-- Requires dedicated externally provisioned mTLS logins. No existing role gains
-- privileges. This proposal is not a canonical migration or production approval.
BEGIN;
DO $p$
DECLARE r name;
BEGIN
 FOREACH r IN ARRAY ARRAY['ga4_core_preflight_reader'::name,'ga4_core_consent_reviewer'::name] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_roles x WHERE x.rolname=r AND x.rolcanlogin AND NOT(x.rolsuper OR x.rolbypassrls OR x.rolcreaterole OR x.rolcreatedb OR x.rolinherit OR x.rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=x.oid OR m.roleid=x.oid)) THEN RAISE EXCEPTION 'core preflight role prerequisite'; END IF;
 END LOOP;
END $p$;
-- PostgreSQL pg_stat_ssl hides peer fields inside a differently privileged
-- SECURITY DEFINER. Use PostgreSQL 16's supplied sslinfo for this backend's
-- actual verified client certificate. Private schema and no PUBLIC EXECUTE.
CREATE SCHEMA ga4_core_ssl_meta AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA ga4_core_ssl_meta FROM PUBLIC;
CREATE EXTENSION sslinfo WITH SCHEMA ga4_core_ssl_meta VERSION '1.2';
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ga4_core_ssl_meta FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ga4_core_ssl_meta.ssl_is_used(),ga4_core_ssl_meta.ssl_version(),
 ga4_core_ssl_meta.ssl_client_cert_present(),ga4_core_ssl_meta.ssl_client_dn_field(text),
 ga4_core_ssl_meta.ssl_client_dn(),ga4_core_ssl_meta.ssl_client_serial(),ga4_core_ssl_meta.ssl_issuer_dn() TO snapshot_owner;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.ga4_core_preflight_scope (
 singleton boolean PRIMARY KEY CHECK(singleton),
 scope_sha256 bytea UNIQUE NOT NULL CHECK(octet_length(scope_sha256)=32),
 service_peer_sha256 bytea NOT NULL CHECK(octet_length(service_peer_sha256)=32),
 reviewer_peer_sha256 bytea NOT NULL CHECK(octet_length(reviewer_peer_sha256)=32 AND reviewer_peer_sha256<>service_peer_sha256),
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL CHECK(reviewer_actor<>subject),
 account text NOT NULL CHECK(account~'^[A-Za-z0-9_-]{1,96}$'),
 grant_generation bigint NOT NULL CHECK(grant_generation BETWEEN 1 AND 9007199254740991),
 binding_generation bigint NOT NULL CHECK(binding_generation BETWEEN 1 AND 9007199254740991),
 binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 credential_generation bigint NOT NULL CHECK(credential_generation BETWEEN 1 AND 9007199254740991),
 credential_sha256 bytea NOT NULL CHECK(credential_sha256=sha256(convert_to('ga4-mvp-viewer','UTF8'))),
 property_id text NOT NULL CHECK(property_id~'^[1-9][0-9]{0,18}$'),
 stream_id text NOT NULL CHECK(stream_id~'^[1-9][0-9]{0,18}$'),
 platform text NOT NULL CHECK(platform IN ('Android','iOS')),
 time_zone text NOT NULL CHECK(time_zone~'^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$' AND length(time_zone)<=80),
 CHECK(scope_sha256=sha256(convert_to(jsonb_build_array('ga4-core-preflight-v1',tenant_id,subject,reviewer_actor,account,grant_generation,binding_generation,encode(binding_sha256,'hex'),credential_generation,encode(credential_sha256,'hex'),property_id,stream_id,platform,time_zone,encode(service_peer_sha256,'hex'),encode(reviewer_peer_sha256,'hex'))::text,'UTF8')))
);
CREATE TABLE snapshot_v1.ga4_core_preflight_review (
 scope_sha256 bytea NOT NULL REFERENCES snapshot_v1.ga4_core_preflight_scope(scope_sha256),
 review_generation bigint NOT NULL CHECK(review_generation BETWEEN 1 AND 9007199254740991),
 active boolean NOT NULL, consent_evidence_sha256 bytea CHECK(consent_evidence_sha256 IS NULL OR octet_length(consent_evidence_sha256)=32),
 reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 PRIMARY KEY(scope_sha256,review_generation),
 CHECK((active AND consent_evidence_sha256 IS NOT NULL AND expires_at>reviewed_at AND expires_at<=reviewed_at+interval '10 minutes')
 OR (NOT active AND consent_evidence_sha256 IS NULL AND expires_at=reviewed_at))
);
ALTER TABLE snapshot_v1.ga4_core_preflight_scope ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_preflight_scope FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_preflight_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_core_preflight_review FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.ga4_core_preflight_scope,snapshot_v1.ga4_core_preflight_review FROM PUBLIC;
CREATE POLICY core_scope_read ON snapshot_v1.ga4_core_preflight_scope FOR SELECT TO snapshot_owner
 USING(session_user IN ('snapshot_owner','ga4_core_preflight_reader','ga4_core_consent_reviewer'));
CREATE POLICY core_scope_insert ON snapshot_v1.ga4_core_preflight_scope FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND snapshot_v1.recovery_is_open());
CREATE POLICY core_review_read ON snapshot_v1.ga4_core_preflight_review FOR SELECT TO snapshot_owner
 USING(session_user IN ('snapshot_owner','ga4_core_preflight_reader','ga4_core_consent_reviewer') AND
 (session_user='snapshot_owner' OR encode(scope_sha256,'hex')=nullif(current_setting('smarton.ga4_core_scope',true),'')));
CREATE POLICY core_review_insert ON snapshot_v1.ga4_core_preflight_review FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='ga4_core_consent_reviewer' AND encode(scope_sha256,'hex')=nullif(current_setting('smarton.ga4_core_scope',true),''));

-- Exact fixed scope inside the private definer only; the new roles receive no
-- direct table/column privileges and no existing GA4 helper/append privilege.
DO $p$
DECLARE target text; predicate text;
BEGIN
 FOREACH target IN ARRAY ARRAY['membership','connector_grant','ga4_live_binding','ga4_live_credential'] LOOP
  predicate:='session_user IN (''ga4_core_preflight_reader'',''ga4_core_consent_reviewer'') AND tenant_id=nullif(current_setting(''smarton.ga4_core_tenant'',true),'''') AND ';
  IF target='membership' THEN
   predicate:=predicate||'subject IN (nullif(current_setting(''smarton.ga4_core_subject'',true),''''),nullif(current_setting(''smarton.ga4_core_reviewer'',true),''''))';
  ELSE
   predicate:=predicate||'subject=nullif(current_setting(''smarton.ga4_core_subject'',true),'''') AND account=nullif(current_setting(''smarton.ga4_core_account'',true),'''')';
   IF target='connector_grant' THEN predicate:=predicate||' AND source=''ga4_firebase'''; END IF;
  END IF;
  EXECUTE format('CREATE POLICY ga4_core_preflight_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING (%s)',target,predicate);
  IF target<>'ga4_live_credential' THEN
   EXECUTE format('CREATE POLICY ga4_core_preflight_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING (%s) WITH CHECK(false)',target,predicate);
  END IF;
 END LOOP;
END $p$;
CREATE FUNCTION snapshot_v1.ga4_core_peer_sha256() RETURNS bytea
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to(jsonb_build_array(ga4_core_ssl_meta.ssl_client_dn(),ga4_core_ssl_meta.ssl_client_serial()::text,ga4_core_ssl_meta.ssl_issuer_dn())::text,'UTF8'))
 WHERE session_user IN ('ga4_core_preflight_reader','ga4_core_consent_reviewer')
 AND EXISTS(SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='sslinfo' AND e.extversion='1.2' AND n.nspname='ga4_core_ssl_meta')
 AND ga4_core_ssl_meta.ssl_is_used() AND ga4_core_ssl_meta.ssl_client_cert_present()
 AND ga4_core_ssl_meta.ssl_version() IN ('TLSv1.2','TLSv1.3')
 AND ga4_core_ssl_meta.ssl_client_dn_field('CN')=session_user
 AND ga4_core_ssl_meta.ssl_client_dn() IS NOT NULL AND ga4_core_ssl_meta.ssl_issuer_dn() IS NOT NULL AND ga4_core_ssl_meta.ssl_client_serial()>0
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_peer_sha256() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_preflight_acl() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user IN ('ga4_core_preflight_reader','ga4_core_consent_reviewer')
 AND EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND has_schema_privilege(session_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(session_user,'snapshot_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'
  AND has_function_privilege(session_user,p.oid,'EXECUTE')
  AND p.oid<>to_regprocedure('snapshot_v1.ga4_core_peer_sha256()')
  AND NOT (session_user='ga4_core_preflight_reader' AND p.oid=to_regprocedure('snapshot_v1.ga4_core_preflight_status(bytea,bigint)'))
  AND NOT (session_user='ga4_core_consent_reviewer' AND p.oid IN (to_regprocedure('snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz)'),to_regprocedure('snapshot_v1.ga4_core_revoke_review(bytea,bigint)'))))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'
  AND c.relkind IN ('r','p','v','m','f')
  AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_preflight_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_preflight_bound(expected bytea)
 RETURNS SETOF snapshot_v1.ga4_core_preflight_scope LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; k text; peer bytea;
BEGIN
 IF octet_length(expected) IS DISTINCT FROM 32 OR NOT snapshot_v1.ga4_core_preflight_acl() THEN RETURN; END IF;
 FOREACH k IN ARRAY ARRAY['smarton.ga4_core_scope','smarton.ga4_core_tenant','smarton.ga4_core_subject','smarton.ga4_core_reviewer','smarton.ga4_core_account','smarton.tenant','smarton.connector_subject','smarton.session_digest'] LOOP
  IF nullif(current_setting(k,true),'') IS NOT NULL THEN RETURN; END IF;
 END LOOP;
 peer:=snapshot_v1.ga4_core_peer_sha256();
 SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_scope s WHERE s.singleton AND s.scope_sha256=expected;
 IF NOT FOUND OR peer IS DISTINCT FROM (CASE WHEN session_user='ga4_core_preflight_reader' THEN x.service_peer_sha256 ELSE x.reviewer_peer_sha256 END) THEN RETURN; END IF;
 PERFORM set_config('smarton.ga4_core_scope',encode(x.scope_sha256,'hex'),true);
 PERFORM set_config('smarton.ga4_core_tenant',x.tenant_id,true);
 PERFORM set_config('smarton.ga4_core_subject',x.subject,true);
 PERFORM set_config('smarton.ga4_core_reviewer',x.reviewer_actor,true);
 PERFORM set_config('smarton.ga4_core_account',x.account,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('ga4-core-preflight:'||encode(x.scope_sha256,'hex'),0));
 RETURN NEXT x;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_preflight_bound(bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_preflight_current(x snapshot_v1.ga4_core_preflight_scope) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE g snapshot_v1.connector_grant%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE; c snapshot_v1.ga4_live_credential%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM snapshot_v1.ga4_scope_lock(x.tenant_id,x.subject,x.account);
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(x.tenant_id,x.subject,'viewer',true) FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(x.tenant_id,x.reviewer_actor,'ga4_core_consent_reviewer',true) FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO g FROM snapshot_v1.connector_grant r WHERE (r.tenant_id,r.subject,r.source,r.account)=(x.tenant_id,x.subject,'ga4_firebase',x.account) ORDER BY generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR g.generation<>x.grant_generation OR NOT g.active OR g.scope<>'property:read:sessions' OR g.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding r WHERE (r.tenant_id,r.subject,r.account,r.grant_generation)=(x.tenant_id,x.subject,x.account,x.grant_generation) ORDER BY binding_generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<=clock_timestamp() OR (b.binding_generation,b.binding_sha256,b.property_id,b.stream_id,b.platform,b.time_zone) IS DISTINCT FROM (x.binding_generation,x.binding_sha256,x.property_id,x.stream_id,x.platform,x.time_zone) THEN RETURN false; END IF;
 SELECT * INTO c FROM snapshot_v1.ga4_live_credential r WHERE (r.tenant_id,r.subject,r.account,r.grant_generation,r.binding_generation)=(x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation) ORDER BY credential_generation DESC LIMIT 1;
 RETURN FOUND AND c.active AND c.expires_at>clock_timestamp() AND (c.credential_generation,c.credential_sha256,c.property_id,c.stream_id) IS NOT DISTINCT FROM (x.credential_generation,x.credential_sha256,x.property_id,x.stream_id);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_preflight_current(snapshot_v1.ga4_core_preflight_scope) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_record_review(expected bytea,g bigint,evidence bytea,expiry timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; now_at timestamptz;
BEGIN
 IF session_user<>'ga4_core_consent_reviewer' OR octet_length(evidence) IS DISTINCT FROM 32 OR g IS NULL OR expiry IS NULL THEN RETURN false; END IF;
 SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_bound(expected);
 IF NOT FOUND OR NOT snapshot_v1.ga4_core_preflight_current(x) THEN RETURN false; END IF;
 now_at:=clock_timestamp();
 IF g<>1+coalesce((SELECT max(r.review_generation) FROM snapshot_v1.ga4_core_preflight_review r WHERE r.scope_sha256=x.scope_sha256),0)
 OR expiry<=now_at OR expiry>now_at+interval '10 minutes' THEN RETURN false; END IF;
 -- Evidence is an independently reviewed opaque commitment, NOT verified MFA,
 -- authenticated delegation, provider credentials, or a runtime grant.
 INSERT INTO snapshot_v1.ga4_core_preflight_review VALUES(x.scope_sha256,g,true,evidence,now_at,expiry);
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_revoke_review(expected bytea,g bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; r snapshot_v1.ga4_core_preflight_review%ROWTYPE; now_at timestamptz;
BEGIN
 IF session_user<>'ga4_core_consent_reviewer' OR g IS NULL THEN RETURN false; END IF;
 SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_bound(expected);
 IF NOT FOUND OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_core_preflight_review v WHERE v.scope_sha256=x.scope_sha256 ORDER BY review_generation DESC LIMIT 1;
 IF NOT FOUND OR NOT r.active OR g<>r.review_generation+1 THEN RETURN false; END IF;
 now_at:=clock_timestamp();
 INSERT INTO snapshot_v1.ga4_core_preflight_review VALUES(x.scope_sha256,g,false,NULL,now_at,now_at);
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_revoke_review(bytea,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_core_preflight_status(expected bytea,g bigint)
 RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.ga4_core_preflight_scope%ROWTYPE; r snapshot_v1.ga4_core_preflight_review%ROWTYPE;
BEGIN
 IF session_user<>'ga4_core_preflight_reader' OR g IS NULL THEN RETURN 'HOLD'; END IF;
 SELECT * INTO x FROM snapshot_v1.ga4_core_preflight_bound(expected);
 IF NOT FOUND OR NOT snapshot_v1.ga4_core_preflight_current(x) THEN RETURN 'HOLD'; END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_core_preflight_review v WHERE v.scope_sha256=x.scope_sha256 ORDER BY review_generation DESC LIMIT 1;
 IF NOT FOUND OR NOT r.active OR r.review_generation<>g OR r.expires_at<=clock_timestamp() THEN RETURN 'HOLD'; END IF;
 RETURN 'METADATA_MATCHED_EXECUTION_HOLD';
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_core_preflight_status(bytea,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO ga4_core_preflight_reader,ga4_core_consent_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_peer_sha256() TO ga4_core_preflight_reader,ga4_core_consent_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_preflight_status(bytea,bigint) TO ga4_core_preflight_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz),snapshot_v1.ga4_core_revoke_review(bytea,bigint) TO ga4_core_consent_reviewer;
COMMIT;
