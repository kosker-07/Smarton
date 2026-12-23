-- Additive review-only Apple Ads verified observation, after canonical 018+.
-- Provision dedicated login roles independently; never startup/migration auto-adopt.
BEGIN; SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.apple_live_binding (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 account text NOT NULL CHECK(account ~ '^[A-Za-z0-9_-]{1,96}$'),
 grant_generation bigint NOT NULL CHECK(grant_generation BETWEEN 1 AND 9007199254740991),
 binding_generation bigint NOT NULL CHECK(binding_generation BETWEEN 1 AND 9007199254740991),
 org_id text NOT NULL CHECK(org_id ~ '^[1-9][0-9]{0,18}$' AND org_id::numeric<9223372036854775808),
 provider_account text NOT NULL CHECK(provider_account ~ '^[1-9][0-9]{0,18}$' AND provider_account::numeric<9223372036854775808),
 app_id text NOT NULL CHECK(app_id ~ '^[1-9][0-9]{0,18}$' AND app_id::numeric<9223372036854775808),
 campaign_id text NOT NULL CHECK(campaign_id ~ '^[1-9][0-9]{0,18}$' AND campaign_id::numeric<9223372036854775808),
 currency text NOT NULL CHECK(currency IN ('EUR','USD','GBP','AED','TRY')),
 credential_ref text NOT NULL CHECK(credential_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 active boolean NOT NULL DEFAULT true, expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,account,grant_generation,binding_generation),
 UNIQUE(tenant_id,subject,account,grant_generation,binding_sha256),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.apple_live_receipt (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,account text NOT NULL,
 grant_generation bigint NOT NULL,binding_generation bigint NOT NULL,
 binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 acl_sha256 bytea NOT NULL CHECK(octet_length(acl_sha256)=32),
 report_sha256 bytea NOT NULL CHECK(octet_length(report_sha256)=32),
 day date NOT NULL,as_of bigint NOT NULL CHECK(as_of BETWEEN 1 AND 253402300799),
 taps bigint NOT NULL CHECK(taps BETWEEN 0 AND 9007199254740991),
 receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
 quality text NOT NULL CHECK(quality='observed_not_final'),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),
 UNIQUE(tenant_id,subject,account,grant_generation,binding_generation,request_sha256,acl_sha256,report_sha256,as_of),
 FOREIGN KEY(tenant_id,subject,account,grant_generation,binding_generation) REFERENCES snapshot_v1.apple_live_binding(tenant_id,subject,account,grant_generation,binding_generation)
);
CREATE TABLE snapshot_v1.apple_live_ok(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 receipt_sha256 bytea NOT NULL,decision text NOT NULL CHECK(decision='OK'),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),
 FOREIGN KEY(tenant_id,subject,receipt_sha256) REFERENCES snapshot_v1.apple_live_receipt(tenant_id,subject,receipt_sha256)
);
ALTER TABLE snapshot_v1.apple_live_receipt ADD CONSTRAINT apple_committed_ok FOREIGN KEY(tenant_id,subject,receipt_sha256)
 REFERENCES snapshot_v1.apple_live_ok(tenant_id,subject,receipt_sha256) DEFERRABLE INITIALLY DEFERRED;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['apple_live_binding','apple_live_receipt','apple_live_ok'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format($q$CREATE POLICY apple_owner_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(
 session_user IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader')
 AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.apple_subject',true),''))$q$,tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['apple_live_receipt','apple_live_ok'] LOOP
 EXECUTE format($q$CREATE POLICY apple_receipt_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='apple_observation_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.apple_subject',true),''))$q$,tab);
 END LOOP;
END $p$;
CREATE POLICY apple_binding_insert ON snapshot_v1.apple_live_binding FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='apple_binding_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true) AND active);
CREATE POLICY apple_binding_revoke ON snapshot_v1.apple_live_binding FOR UPDATE TO snapshot_owner USING(
 session_user='apple_binding_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true) AND active)
 WITH CHECK(session_user='apple_binding_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true) AND NOT active);
CREATE POLICY apple_binding_lock ON snapshot_v1.apple_live_binding FOR UPDATE TO snapshot_owner USING(
 session_user IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true)) WITH CHECK(false);
CREATE POLICY apple_grant_read ON snapshot_v1.connector_grant FOR SELECT TO snapshot_owner USING(
 session_user IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader') AND source='apple_ads' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true));
CREATE POLICY apple_grant_lock ON snapshot_v1.connector_grant FOR UPDATE TO snapshot_owner USING(
 session_user IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader') AND source='apple_ads' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true)) WITH CHECK(false);
CREATE POLICY apple_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true));
CREATE POLICY apple_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.apple_subject',true)) WITH CHECK(false);
CREATE POLICY apple_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner USING(
 session_user='apple_customer_reader' AND encode(token_digest,'hex')=current_setting('smarton.apple_session_digest',true));
CREATE POLICY apple_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner USING(
 session_user='apple_customer_reader' AND encode(token_digest,'hex')=current_setting('smarton.apple_session_digest',true)) WITH CHECK(false);
REVOKE ALL ON snapshot_v1.apple_live_binding,snapshot_v1.apple_live_receipt,snapshot_v1.apple_live_ok FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO apple_binding_approver,apple_observation_writer,apple_customer_reader;

-- Serialize the complete subject scope, including new account/grant insert phantoms.
CREATE FUNCTION snapshot_v1.apple_scope_lock(t text,s text) RETURNS void LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $f$ SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array('smarton-apple-v1',t,s)::text,0)) $f$;
CREATE FUNCTION snapshot_v1.apple_grant_insert_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN IF NEW.source='apple_ads' THEN PERFORM snapshot_v1.apple_scope_lock(NEW.tenant_id,NEW.subject); END IF; RETURN NEW; END;$f$;
CREATE TRIGGER apple_grant_scope_serialized BEFORE INSERT ON snapshot_v1.connector_grant FOR EACH ROW EXECUTE FUNCTION snapshot_v1.apple_grant_insert_lock();
REVOKE ALL ON FUNCTION snapshot_v1.apple_scope_lock(text,text),snapshot_v1.apple_grant_insert_lock() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.apple_current_grant(t text,s text,a text,g bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE gr snapshot_v1.connector_grant%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
BEGIN
 IF session_user NOT IN ('apple_binding_approver','apple_observation_writer','apple_customer_reader') OR t IS DISTINCT FROM current_setting('smarton.tenant',true) OR s IS DISTINCT FROM current_setting('smarton.apple_subject',true) OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM snapshot_v1.apple_scope_lock(t,s);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false;END IF;
 SELECT * INTO gr FROM snapshot_v1.connector_grant WHERE tenant_id=t AND subject=s AND source='apple_ads' AND account=a ORDER BY generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR gr.generation IS DISTINCT FROM g OR NOT gr.active OR gr.scope<>'campaign_group:read:taps' OR gr.expires_at<=extract(epoch FROM clock_timestamp()) OR EXISTS(SELECT 1 FROM snapshot_v1.connector_grant x WHERE x.tenant_id=t AND x.subject=s AND x.source='apple_ads' AND x.account<>a) THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.apple_current_grant(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.apple_current(t text,s text,a text,g bigint,bg bigint,bhash bytea) RETURNS SETOF snapshot_v1.apple_live_binding LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.apple_live_binding%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.apple_current_grant(t,s,a,g) THEN RETURN;END IF;
 SELECT * INTO b FROM snapshot_v1.apple_live_binding WHERE tenant_id=t AND subject=s AND account=a AND grant_generation=g ORDER BY binding_generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR b.binding_generation IS DISTINCT FROM bg OR b.binding_sha256 IS DISTINCT FROM bhash OR NOT b.active OR b.expires_at<=clock_timestamp() THEN RETURN;END IF;
 RETURN NEXT b;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.apple_current(text,text,text,bigint,bigint,bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.apple_approve_binding(t text,s text,a text,g bigint,bg bigint,bhash bytea,org text,pa text,app text,camp text,cur text,cred text,expires bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'apple_binding_approver' OR t IS NULL OR s IS NULL OR a IS NULL OR expires IS NULL OR expires<=extract(epoch FROM clock_timestamp()) OR expires>253402300799 OR octet_length(bhash) IS DISTINCT FROM 32 OR bg IS NULL OR bg NOT BETWEEN 1 AND 9007199254740991 THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.apple_subject',s,true);
 IF NOT snapshot_v1.apple_current_grant(t,s,a,g) OR bg<>coalesce((SELECT max(x.binding_generation)+1 FROM snapshot_v1.apple_live_binding x WHERE x.tenant_id=t AND x.subject=s AND x.account=a AND x.grant_generation=g),1) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.apple_live_binding(tenant_id,subject,account,grant_generation,binding_generation,binding_sha256,org_id,provider_account,app_id,campaign_id,currency,credential_ref,expires_at)
 VALUES(t,s,a,g,bg,bhash,org,pa,app,camp,cur,cred,to_timestamp(expires));
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.apple_revoke_binding(t text,s text,a text,g bigint,bg bigint,bhash bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'apple_binding_approver' OR t IS NULL OR s IS NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.apple_subject',s,true);PERFORM snapshot_v1.apple_scope_lock(t,s);
 UPDATE snapshot_v1.apple_live_binding SET active=false WHERE tenant_id=t AND subject=s AND account=a AND grant_generation=g AND binding_generation=bg AND binding_sha256=bhash AND active;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.apple_source_allowed(t text,s text,a text,g bigint,bg bigint,bhash bytea,org text,pa text,app text,camp text,cur text,cred text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.apple_live_binding%ROWTYPE;
BEGIN
 IF session_user<>'apple_observation_writer' OR t IS NULL OR s IS NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.apple_subject',s,true);
 SELECT * INTO b FROM snapshot_v1.apple_current(t,s,a,g,bg,bhash);
 RETURN FOUND AND (b.org_id,b.provider_account,b.app_id,b.campaign_id,b.currency,b.credential_ref) IS NOT DISTINCT FROM (org,pa,app,camp,cur,cred);
END;$f$;
CREATE FUNCTION snapshot_v1.apple_append(t text,s text,a text,g bigint,bg bigint,bhash bytea,org text,pa text,app text,camp text,cur text,cred text,req bytea,acl bytea,resp bytea,d date,observed bigint,n bigint)
 RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE receipt bytea;canonical_req text;
BEGIN
 IF session_user<>'apple_observation_writer' OR t IS NULL OR s IS NULL OR octet_length(req) IS DISTINCT FROM 32 OR octet_length(acl) IS DISTINCT FROM 32 OR octet_length(resp) IS DISTINCT FROM 32 OR n IS NULL OR n NOT BETWEEN 0 AND 9007199254740991 OR observed IS NULL OR observed NOT BETWEEN 1 AND 253402300799 OR observed>extract(epoch FROM clock_timestamp()) OR observed<extract(epoch FROM clock_timestamp())-120 OR d IS DISTINCT FROM ((to_timestamp(observed) AT TIME ZONE 'UTC')::date-1) THEN RETURN NULL;END IF;
 IF NOT snapshot_v1.apple_source_allowed(t,s,a,g,bg,bhash,org,pa,app,camp,cur,cred) THEN RETURN NULL;END IF;
 canonical_req:=format('{"fields":["taps","localSpend"],"filters":[{"field":"campaignId","operator":"EQUALS","value":"%s"}],"pagination":{"offset":0,"pageSize":1},"timeRange":{"end":"%s","start":"%s","timeZone":"UTC"}}',camp,to_char(d,'YYYY-MM-DD'),to_char(d,'YYYY-MM-DD'));
 IF sha256(convert_to(canonical_req,'UTF8')) IS DISTINCT FROM req OR NOT snapshot_v1.apple_source_allowed(t,s,a,g,bg,bhash,org,pa,app,camp,cur,cred) THEN RETURN NULL;END IF;
 receipt:=sha256(convert_to(jsonb_build_array('apple-ads-v1-observed-not-final',t,s,a,g,bg,encode(bhash,'hex'),org,pa,app,camp,cur,cred,encode(req,'hex'),encode(acl,'hex'),encode(resp,'hex'),to_char(d,'YYYY-MM-DD'),observed,n)::text,'UTF8'));
 INSERT INTO snapshot_v1.apple_live_receipt(tenant_id,subject,account,grant_generation,binding_generation,binding_sha256,request_sha256,acl_sha256,report_sha256,day,as_of,taps,receipt_sha256,quality)
 VALUES(t,s,a,g,bg,bhash,req,acl,resp,d,observed,n,receipt,'observed_not_final') ON CONFLICT DO NOTHING;
 IF NOT FOUND AND NOT EXISTS(SELECT 1 FROM snapshot_v1.apple_live_receipt r JOIN snapshot_v1.apple_live_ok o USING(tenant_id,subject,receipt_sha256) WHERE r.tenant_id=t AND r.subject=s AND r.receipt_sha256=receipt) THEN RETURN NULL;END IF;
 INSERT INTO snapshot_v1.apple_live_ok(tenant_id,subject,receipt_sha256,decision) VALUES(t,s,receipt,'OK') ON CONFLICT DO NOTHING;
 RETURN receipt;
END;$f$;
CREATE FUNCTION snapshot_v1.read_customer_apple(d bytea) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ss snapshot_v1.customer_session%ROWTYPE; a text;g bigint;b snapshot_v1.apple_live_binding%ROWTYPE;o snapshot_v1.apple_live_receipt%ROWTYPE;
BEGIN
 IF session_user<>'apple_customer_reader' OR octet_length(d) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.apple_session_digest',encode(d,'hex'),true);PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.apple_subject','',true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.apple_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d FOR SHARE;
 IF NOT FOUND OR ss.tenant_id IS DISTINCT FROM current_setting('smarton.tenant',true) OR ss.subject IS DISTINCT FROM current_setting('smarton.apple_subject',true) OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM snapshot_v1.apple_scope_lock(ss.tenant_id,ss.subject);
 SELECT cg.account,cg.generation INTO a,g FROM snapshot_v1.connector_grant cg WHERE cg.tenant_id=ss.tenant_id AND cg.subject=ss.subject AND cg.source='apple_ads' ORDER BY cg.generation DESC LIMIT 1;
 IF NOT FOUND OR NOT snapshot_v1.apple_current_grant(ss.tenant_id,ss.subject,a,g) THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO b FROM snapshot_v1.apple_live_binding x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.account=a AND x.grant_generation=g ORDER BY x.binding_generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT r.* INTO o FROM snapshot_v1.apple_live_receipt r JOIN snapshot_v1.apple_live_ok k USING(tenant_id,subject,receipt_sha256)
 WHERE r.tenant_id=ss.tenant_id AND r.subject=ss.subject AND r.account=a AND r.grant_generation=g AND r.binding_generation=b.binding_generation AND r.binding_sha256=b.binding_sha256 AND k.decision='OK'
 ORDER BY r.as_of DESC,r.receipt_sha256 DESC LIMIT 1;
 IF NOT FOUND OR o.as_of>extract(epoch FROM clock_timestamp()) OR o.as_of<extract(epoch FROM clock_timestamp())-172800 OR o.day IS DISTINCT FROM (to_timestamp(o.as_of) AT TIME ZONE 'UTC')::date-1 OR ss.expires_at<=clock_timestamp() OR NOT EXISTS(SELECT 1 FROM snapshot_v1.apple_current(ss.tenant_id,ss.subject,a,g,b.binding_generation,b.binding_sha256))
 OR EXISTS(SELECT 1 FROM snapshot_v1.apple_live_receipt x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.account=a AND x.grant_generation=g AND x.binding_generation=b.binding_generation AND x.binding_sha256=b.binding_sha256 AND x.as_of=o.as_of AND (x.day,x.taps) IS DISTINCT FROM (o.day,o.taps))
 THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('source','apple_ads','metric','taps','quality','observed_not_final','day',to_char(o.day,'YYYY-MM-DD'),'asOf',o.as_of,'taps',o.taps);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.apple_approve_binding(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,bigint),snapshot_v1.apple_revoke_binding(text,text,text,bigint,bigint,bytea),snapshot_v1.apple_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text),snapshot_v1.apple_append(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,bytea,bytea,bytea,date,bigint,bigint),snapshot_v1.read_customer_apple(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.apple_approve_binding(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,bigint),snapshot_v1.apple_revoke_binding(text,text,text,bigint,bigint,bytea) TO apple_binding_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.apple_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text),snapshot_v1.apple_append(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,bytea,bytea,bytea,date,bigint,bigint) TO apple_observation_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_apple(bytea) TO apple_customer_reader;
RESET ROLE;COMMIT;
