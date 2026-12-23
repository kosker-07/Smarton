-- 063 exact 061 source status; no raw customer fields, no write or provider access.
BEGIN; SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','connector_grant','play_country_approval','play_country_revocation','play_country_receipt'] LOOP
 EXECUTE format($q$CREATE POLICY play_status_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user='play_country_status_reader' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_status_subject',true)%s)$q$,tab,CASE WHEN tab='connector_grant' THEN ' AND source=''google_play_console''' ELSE '' END);
 IF tab IN ('membership','connector_grant') THEN
 EXECUTE format($q$CREATE POLICY play_status_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user='play_country_status_reader' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_status_subject',true)%s) WITH CHECK(false)$q$,tab,CASE WHEN tab='connector_grant' THEN ' AND source=''google_play_console''' ELSE '' END);
 END IF;END LOOP;
END $pol$;
CREATE POLICY play_status_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner USING(session_user='play_country_status_reader' AND encode(token_digest,'hex')=current_setting('smarton.play_status_digest',true));
CREATE POLICY play_status_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner USING(session_user='play_country_status_reader' AND encode(token_digest,'hex')=current_setting('smarton.play_status_digest',true)) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.read_play_country_status(d bytea)
 RETURNS TABLE(status integer,body jsonb) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE;a snapshot_v1.play_country_approval%ROWTYPE;r snapshot_v1.play_country_receipt%ROWTYPE;c text;accounts integer;
 BEGIN
 IF session_user<>'play_country_status_reader' OR d IS NULL OR octet_length(d)<>32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.play_status_digest',encode(d,'hex'),true);PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.play_status_subject','',true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.play_status_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT count(*),min(x.account) INTO accounts,c FROM (SELECT DISTINCT q.account FROM snapshot_v1.connector_grant q WHERE q.tenant_id=ss.tenant_id AND q.subject=ss.subject AND q.source='google_play_console' LIMIT 2)x;
 IF accounts<>1 THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('play_country:'||ss.tenant_id||':'||ss.subject||':'||c,0));
 SELECT * INTO g FROM snapshot_v1.connector_grant WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND account=c AND source='google_play_console' ORDER BY generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'app:read:storeListingAcquisitions' OR g.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO a FROM snapshot_v1.play_country_approval WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND account=c ORDER BY generation DESC LIMIT 1;
 IF NOT FOUND OR a.grant_generation<>g.generation OR a.expires_at<=extract(epoch FROM clock_timestamp()) OR a.day NOT BETWEEN ((clock_timestamp() AT TIME ZONE 'UTC')::date-35) AND ((clock_timestamp() AT TIME ZONE 'UTC')::date-2)
 OR EXISTS(SELECT 1 FROM snapshot_v1.play_country_revocation q WHERE (q.tenant_id,q.subject,q.account,q.generation)=(a.tenant_id,a.subject,a.account,a.generation)) THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.play_country_receipt WHERE (tenant_id,subject,account,generation,approval_sha,day,country)=(a.tenant_id,a.subject,a.account,a.generation,a.approval_sha,a.day,a.country) ORDER BY observed_at DESC LIMIT 1;
 IF NOT FOUND OR r.observed_at NOT BETWEEN extract(epoch FROM clock_timestamp())-172800 AND extract(epoch FROM clock_timestamp())
 OR a.expires_at<=extract(epoch FROM clock_timestamp()) OR g.expires_at<=extract(epoch FROM clock_timestamp()) OR ss.expires_at<=clock_timestamp()
 OR EXISTS(SELECT 1 FROM snapshot_v1.connector_grant q WHERE q.tenant_id=ss.tenant_id AND q.subject=ss.subject AND q.source='google_play_console' AND q.account<>c)
 THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('state','OBSERVED','asOf',r.observed_at);
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.read_play_country_status(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO play_country_status_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_play_country_status(bytea) TO play_country_status_reader;
COMMIT;
