-- Provisional 020: role provisioned only by dedicated migration authority.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY ga4_customer_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND encode(token_digest,'hex')=current_setting('smarton.ga4_customer_digest',true));
CREATE POLICY ga4_customer_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND encode(token_digest,'hex')=current_setting('smarton.ga4_customer_digest',true)) WITH CHECK(false);
CREATE POLICY ga4_customer_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.ga4_customer_subject',true),''));
CREATE POLICY ga4_customer_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.ga4_customer_subject',true),'')) WITH CHECK(false);
CREATE POLICY ga4_customer_grant_read ON snapshot_v1.connector_grant FOR SELECT TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.ga4_customer_subject',true),'') AND source='ga4_firebase');
CREATE POLICY ga4_customer_grant_lock ON snapshot_v1.connector_grant FOR UPDATE TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.ga4_customer_subject',true),'') AND source='ga4_firebase') WITH CHECK(false);
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_live_binding','ga4_live_observation','ga4_live_ok'] LOOP
  EXECUTE format($q$CREATE POLICY ga4_customer_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
  USING(session_user='ga4_customer_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND subject=nullif(current_setting('smarton.ga4_customer_subject',true),''))$q$,tab);
 END LOOP;
END $p$;
CREATE POLICY ga4_customer_binding_lock ON snapshot_v1.ga4_live_binding FOR UPDATE TO snapshot_owner
 USING(session_user='ga4_customer_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.ga4_customer_subject',true),'')) WITH CHECK(false);

CREATE FUNCTION snapshot_v1.read_customer_ga4(d bytea)
 RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE ss snapshot_v1.customer_session%ROWTYPE; mm snapshot_v1.membership%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 o snapshot_v1.ga4_live_observation%ROWTYPE; candidate text; accounts integer;
 BEGIN
 IF session_user<>'ga4_customer_reader' OR d IS NULL OR octet_length(d)<>32 THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 -- Every scope is derived here; preexisting caller GUCs confer no authority.
 PERFORM set_config('smarton.ga4_customer_digest',encode(d,'hex'),true);
 PERFORM set_config('smarton.ga4_customer_subject','',true);
 PERFORM set_config('smarton.tenant','',true);
 IF NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 SELECT s.* INTO ss FROM snapshot_v1.customer_session s WHERE s.token_digest=d;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);
 PERFORM set_config('smarton.ga4_customer_subject',ss.subject,true);
 SELECT s.* INTO ss FROM snapshot_v1.customer_session s WHERE s.token_digest=d FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 SELECT m.* INTO mm FROM snapshot_v1.membership m WHERE m.tenant_id=ss.tenant_id AND m.subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT mm.active OR mm.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 -- No account selector: ambiguity is not an aggregate or arbitrary choice.
 -- Even historical multi-account scopes are deliberately unavailable pending
 -- a separately approved account-selection contract.
 SELECT count(*),min(a.account) INTO accounts,candidate FROM
 (SELECT DISTINCT cg.account FROM snapshot_v1.connector_grant cg
  WHERE cg.tenant_id=ss.tenant_id AND cg.subject=ss.subject AND cg.source='ga4_firebase' LIMIT 2) a;
 IF accounts<>1 THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 PERFORM snapshot_v1.ga4_scope_lock(ss.tenant_id,ss.subject,candidate);
 SELECT cg.* INTO g FROM snapshot_v1.connector_grant cg WHERE cg.tenant_id=ss.tenant_id AND cg.subject=ss.subject
 AND cg.source='ga4_firebase' AND cg.account=candidate ORDER BY cg.generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'property:read:sessions' OR g.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 SELECT gb.* INTO b FROM snapshot_v1.ga4_live_binding gb WHERE gb.tenant_id=ss.tenant_id AND gb.subject=ss.subject AND gb.account=candidate
 AND gb.grant_generation=g.generation ORDER BY gb.binding_generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 SELECT ob.* INTO o FROM snapshot_v1.ga4_live_observation ob JOIN snapshot_v1.ga4_live_ok ok
 ON (ok.tenant_id,ok.subject,ok.receipt_sha256)=(ob.tenant_id,ob.subject,ob.receipt_sha256)
 WHERE ob.tenant_id=ss.tenant_id AND ob.subject=ss.subject AND ob.account=candidate
 AND ob.grant_generation=g.generation AND ob.binding_generation=b.binding_generation AND ob.binding_sha256=b.binding_sha256
 AND ok.decision='OK' ORDER BY ob.as_of DESC,ob.receipt_sha256 DESC LIMIT 1;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=b.time_zone) THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 IF o.day IS DISTINCT FROM ((to_timestamp(o.as_of) AT TIME ZONE b.time_zone)::date-1)
 OR o.as_of>extract(epoch FROM clock_timestamp()) OR o.as_of<extract(epoch FROM clock_timestamp())-172800
 OR g.expires_at<=extract(epoch FROM clock_timestamp()) OR b.expires_at<=clock_timestamp() OR ss.expires_at<=clock_timestamp()
 OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_observation ob JOIN snapshot_v1.ga4_live_ok ok
 ON (ok.tenant_id,ok.subject,ok.receipt_sha256)=(ob.tenant_id,ob.subject,ob.receipt_sha256)
 WHERE ob.tenant_id=ss.tenant_id AND ob.subject=ss.subject AND ob.account=candidate
 AND ob.grant_generation=g.generation AND ob.binding_generation=b.binding_generation AND ob.binding_sha256=b.binding_sha256
 AND ok.decision='OK' AND ob.as_of=o.as_of AND (ob.day,ob.total) IS DISTINCT FROM (o.day,o.total))
 OR EXISTS(SELECT 1 FROM snapshot_v1.connector_grant cg WHERE cg.tenant_id=ss.tenant_id AND cg.subject=ss.subject
 AND cg.source='ga4_firebase' AND cg.account<>candidate)
 THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('source','ga4_firebase','metric','sessions','day',to_char(o.day,'YYYY-MM-DD'),'asOf',o.as_of,'sessions',o.total);
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.read_customer_ga4(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO ga4_customer_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_ga4(bytea) TO ga4_customer_reader;
RESET ROLE;
COMMIT;
