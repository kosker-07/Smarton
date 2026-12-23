-- Review only. New roles provision separately; never add to canonical ledger automatically.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.play_country_approval(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,account text NOT NULL,
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 grant_generation bigint NOT NULL CHECK(grant_generation>=1),
 bucket text NOT NULL CHECK(bucket ~ '^pubsite_prod_rev_[0-9]{1,32}$'),
 package text NOT NULL CHECK(length(package)<=255 AND package ~ '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){1,15}$'),
 country text NOT NULL CHECK(country ~ '^[A-Z]{2}$'),day date NOT NULL,
 credential_ref text NOT NULL CHECK(credential_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 expires_at bigint NOT NULL,adult_sha bytea NOT NULL CHECK(octet_length(adult_sha)=32),
 app_access_sha bytea NOT NULL CHECK(octet_length(app_access_sha)=32),
 approval_sha bytea NOT NULL CHECK(octet_length(approval_sha)=32),
 PRIMARY KEY(tenant_id,subject,account,generation),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.play_country_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,account text NOT NULL,generation bigint NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,account,generation),
 FOREIGN KEY(tenant_id,subject,account,generation) REFERENCES snapshot_v1.play_country_approval(tenant_id,subject,account,generation));
CREATE TABLE snapshot_v1.play_country_receipt(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,account text NOT NULL,generation bigint NOT NULL,
 observed_at bigint NOT NULL,day date NOT NULL,country text NOT NULL CHECK(country ~ '^[A-Z]{2}$'),
 acquisitions bigint NOT NULL CHECK(acquisitions=0 OR acquisitions BETWEEN 20 AND 9007199254740991),
 visitors bigint NOT NULL CHECK(visitors=0 OR visitors BETWEEN 20 AND 9007199254740991),
 approval_sha bytea NOT NULL CHECK(octet_length(approval_sha)=32),
 request_sha bytea NOT NULL CHECK(octet_length(request_sha)=32),response_sha bytea NOT NULL CHECK(octet_length(response_sha)=32),
 payload_sha bytea NOT NULL CHECK(octet_length(payload_sha)=32),receipt_sha bytea NOT NULL CHECK(octet_length(receipt_sha)=32),
 CHECK(acquisitions<=visitors),PRIMARY KEY(tenant_id,subject,account,generation,observed_at),
 UNIQUE(tenant_id,subject,receipt_sha),
 FOREIGN KEY(tenant_id,subject,account,generation) REFERENCES snapshot_v1.play_country_approval(tenant_id,subject,account,generation));
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['play_country_approval','play_country_revocation','play_country_receipt'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY play_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('play_country_approver','play_country_writer') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_subject',true))$q$,tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','connector_grant'] LOOP
 EXECUTE format($q$CREATE POLICY play_base_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('play_country_approver','play_country_writer') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_subject',true)%s)$q$,tab,CASE WHEN tab='connector_grant' THEN ' AND source=''google_play_console''' ELSE '' END);
 EXECUTE format($q$CREATE POLICY play_base_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN ('play_country_approver','play_country_writer') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_subject',true)%s) WITH CHECK(false)$q$,tab,CASE WHEN tab='connector_grant' THEN ' AND source=''google_play_console''' ELSE '' END);
 END LOOP;
END $p$;
CREATE POLICY play_approval_insert ON snapshot_v1.play_country_approval FOR INSERT TO snapshot_owner WITH CHECK(session_user='play_country_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_subject',true));
CREATE POLICY play_revoke_insert ON snapshot_v1.play_country_revocation FOR INSERT TO snapshot_owner WITH CHECK(session_user='play_country_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_subject',true));
CREATE POLICY play_receipt_insert ON snapshot_v1.play_country_receipt FOR INSERT TO snapshot_owner WITH CHECK(session_user='play_country_writer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.play_subject',true));
CREATE FUNCTION snapshot_v1.play_country_grant_lock()
 RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN IF NEW.source='google_play_console' THEN PERFORM pg_advisory_xact_lock(hashtextextended('play_country:'||NEW.tenant_id||':'||NEW.subject||':'||NEW.account,0));END IF;RETURN NEW;END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.play_country_grant_lock() FROM PUBLIC;
CREATE TRIGGER play_country_grant_serialized BEFORE INSERT ON snapshot_v1.connector_grant FOR EACH ROW EXECUTE FUNCTION snapshot_v1.play_country_grant_lock();
CREATE FUNCTION snapshot_v1.play_country_base(t text,s text,a text)
 RETURNS SETOF snapshot_v1.connector_grant LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE g snapshot_v1.connector_grant%ROWTYPE;m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('play_country_approver','play_country_writer') OR NOT snapshot_v1.recovery_is_open() OR t IS DISTINCT FROM current_setting('smarton.tenant',true) OR s IS DISTINCT FROM current_setting('smarton.play_subject',true) OR a IS NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('play_country:'||t||':'||s||':'||a,0));
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO g FROM snapshot_v1.connector_grant WHERE tenant_id=t AND subject=s AND source='google_play_console' AND account=a ORDER BY generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'app:read:storeListingAcquisitions' OR g.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN NEXT g;END;$f$;
CREATE FUNCTION snapshot_v1.play_country_current(t text,s text,a text)
 RETURNS SETOF snapshot_v1.play_country_approval LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE g snapshot_v1.connector_grant%ROWTYPE;r snapshot_v1.play_country_approval%ROWTYPE;
 BEGIN
 SELECT * INTO g FROM snapshot_v1.play_country_base(t,s,a);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.play_country_approval WHERE tenant_id=t AND subject=s AND account=a ORDER BY generation DESC LIMIT 1;
 IF NOT FOUND OR r.grant_generation<>g.generation OR r.expires_at<=extract(epoch FROM clock_timestamp()) OR r.day NOT BETWEEN ((clock_timestamp() AT TIME ZONE 'UTC')::date-35) AND ((clock_timestamp() AT TIME ZONE 'UTC')::date-2)
 OR EXISTS(SELECT 1 FROM snapshot_v1.play_country_revocation WHERE tenant_id=t AND subject=s AND account=a AND generation=r.generation) THEN RETURN; END IF;
 RETURN NEXT r;END;$f$;
CREATE FUNCTION snapshot_v1.play_country_approve(t text,s text,a text,n bigint,g bigint,b text,p text,c text,d date,ref text,ex bigint,adult bytea,access_proof bytea,h bytea,adult_verified boolean,single_app_verified boolean)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE base snapshot_v1.connector_grant%ROWTYPE;last_generation bigint;
 BEGIN
 IF session_user<>'play_country_approver' OR adult_verified IS NOT TRUE OR single_app_verified IS NOT TRUE OR adult IS NULL OR access_proof IS NULL OR h IS NULL OR adult=decode(repeat('00',32),'hex') OR access_proof=decode(repeat('00',32),'hex') OR ex<=extract(epoch FROM clock_timestamp()) OR ex>extract(epoch FROM clock_timestamp())+30*86400 OR d NOT BETWEEN ((clock_timestamp() AT TIME ZONE 'UTC')::date-35) AND ((clock_timestamp() AT TIME ZONE 'UTC')::date-2) THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.play_subject',s,true);
 SELECT * INTO base FROM snapshot_v1.play_country_base(t,s,a);IF NOT FOUND OR base.generation IS DISTINCT FROM g THEN RETURN false;END IF;
 IF t !~ '^[A-Za-z0-9_.:@-]{1,128}$' OR s !~ '^[A-Za-z0-9_.:@-]{1,128}$' OR a !~ '^[A-Za-z0-9_.:@-]{1,128}$' OR ref !~ '^[A-Za-z0-9_-]{1,96}$' OR h IS DISTINCT FROM sha256(convert_to(replace(json_build_array(t,s,a,n,b,p,c,to_char(d,'YYYY-MM-DD'),ref,ex,encode(adult,'hex'),encode(access_proof,'hex'))::text,' ',''),'UTF8')) THEN RETURN false;END IF;
 SELECT coalesce(max(generation),0) INTO last_generation FROM snapshot_v1.play_country_approval WHERE tenant_id=t AND subject=s AND account=a;
 IF n IS DISTINCT FROM last_generation+1 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.play_country_approval VALUES(t,s,a,n,g,b,p,c,d,ref,ex,adult,access_proof,h);RETURN true;END;$f$;
CREATE FUNCTION snapshot_v1.play_country_revoke(t text,s text,a text,n bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
 IF session_user<>'play_country_approver' THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.play_subject',s,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('play_country:'||t||':'||s||':'||a,0));
 INSERT INTO snapshot_v1.play_country_revocation VALUES(t,s,a,n,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;END;$f$;
CREATE FUNCTION snapshot_v1.play_country_authority(t text,s text,a text)
 RETURNS SETOF snapshot_v1.play_country_approval LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
 IF session_user<>'play_country_writer' THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.play_subject',s,true);
 RETURN QUERY SELECT * FROM snapshot_v1.play_country_current(t,s,a);END;$f$;
CREATE FUNCTION snapshot_v1.play_country_append(t text,s text,a text,n bigint,observed bigint,d date,c text,acq bigint,vis bigint,ah bytea,rq bytea,rs bytea,ph bytea,rh bytea)
 RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE r snapshot_v1.play_country_approval%ROWTYPE;
 BEGIN
 IF session_user<>'play_country_writer' OR observed IS NULL OR observed NOT BETWEEN extract(epoch FROM clock_timestamp())::bigint-120 AND extract(epoch FROM clock_timestamp())::bigint THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.play_subject',s,true);
 SELECT * INTO r FROM snapshot_v1.play_country_current(t,s,a);
 IF NOT FOUND OR (r.generation,r.day,r.country,r.approval_sha) IS DISTINCT FROM (n,d,c,ah) THEN RETURN NULL;END IF;
 -- Typed values only. Verify fixed request, canonical payload and receipt digests in SQL.
 IF rq IS DISTINCT FROM sha256(convert_to('GET https://storage.googleapis.com/storage/v1/b/'||r.bucket||'/o/stats%2Fstore_performance%2Fstore_performance_'||r.package||'_'||to_char(d,'YYYYMM')||'_country.csv?alt=media','UTF8')) THEN RETURN NULL;END IF;
 IF ph IS DISTINCT FROM sha256(convert_to('{"acquisitions":'||acq||',"country":"'||c||'","day":"'||to_char(d,'YYYY-MM-DD')||'","metric":"countryStoreListingAcquisitions","observedAt":'||observed||',"observedNotFinal":true,"source":"google_play_console","visitors":'||vis||'}','UTF8'))
 OR rh IS DISTINCT FROM sha256(convert_to('["'||encode(ah,'hex')||'",'||n||',"'||encode(rq,'hex')||'","'||encode(rs,'hex')||'","'||encode(ph,'hex')||'"]','UTF8')) THEN RETURN NULL;END IF;
 INSERT INTO snapshot_v1.play_country_receipt VALUES(t,s,a,n,observed,d,c,acq,vis,ah,rq,rs,ph,rh) ON CONFLICT DO NOTHING;
 IF FOUND THEN RETURN rh;END IF;
 RETURN NULL;END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.play_country_base(text,text,text),snapshot_v1.play_country_current(text,text,text),snapshot_v1.play_country_authority(text,text,text),snapshot_v1.play_country_approve(text,text,text,bigint,bigint,text,text,text,date,text,bigint,bytea,bytea,bytea,boolean,boolean),snapshot_v1.play_country_revoke(text,text,text,bigint),snapshot_v1.play_country_append(text,text,text,bigint,bigint,date,text,bigint,bigint,bytea,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO play_country_approver,play_country_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.play_country_approve(text,text,text,bigint,bigint,text,text,text,date,text,bigint,bytea,bytea,bytea,boolean,boolean),snapshot_v1.play_country_revoke(text,text,text,bigint) TO play_country_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.play_country_authority(text,text,text),snapshot_v1.play_country_append(text,text,text,bigint,bigint,date,text,bigint,bigint,bytea,bytea,bytea,bytea,bytea) TO play_country_writer;
COMMIT;
