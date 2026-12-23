-- Separate adult-only report permission; not a sessions grant expansion. Review only.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.ga4_report_approval(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, account text NOT NULL,
 grant_generation bigint NOT NULL,binding_generation bigint NOT NULL,binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 report text NOT NULL CHECK(report IN ('overview','channels','daily')),approval_generation bigint NOT NULL CHECK(approval_generation>=1),
 adult_attestation_sha256 bytea NOT NULL CHECK(octet_length(adult_attestation_sha256)=32), expires_at bigint NOT NULL, approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,account,report,approval_generation),
 FOREIGN KEY(tenant_id,subject,account,grant_generation,binding_generation) REFERENCES snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation));
CREATE TABLE snapshot_v1.ga4_report_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,account text NOT NULL,report text NOT NULL,approval_generation bigint NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,account,report,approval_generation),
 FOREIGN KEY(tenant_id,subject,account,report,approval_generation) REFERENCES snapshot_v1.ga4_report_approval(tenant_id,subject,account,report,approval_generation));
CREATE TABLE snapshot_v1.ga4_report_receipt(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,account text NOT NULL,report text NOT NULL,approval_generation bigint NOT NULL,
 as_of bigint NOT NULL,period_end date NOT NULL,request_sha256 bytea[] NOT NULL CHECK(cardinality(request_sha256)=2),
 response_sha256 bytea[] NOT NULL CHECK(cardinality(response_sha256)=2),payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 16384),
 payload_sha256 bytea NOT NULL CHECK(payload_sha256=sha256(payload)),receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),UNIQUE(tenant_id,subject,account,report,approval_generation,as_of),
 FOREIGN KEY(tenant_id,subject,account,report,approval_generation) REFERENCES snapshot_v1.ga4_report_approval(tenant_id,subject,account,report,approval_generation));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_report_approval','ga4_report_revocation','ga4_report_receipt'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY ext_report_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('ga4_report_approver','ga4_report_writer','ga4_report_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.ga4_ext_subject',true))$q$,tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','connector_grant','ga4_live_binding'] LOOP
 EXECUTE format($q$CREATE POLICY ext_report_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('ga4_report_approver','ga4_report_writer','ga4_report_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.ga4_ext_subject',true)%s)$q$,tab,CASE WHEN tab='connector_grant' THEN ' AND source=''ga4_firebase''' ELSE '' END);
 EXECUTE format($q$CREATE POLICY ext_report_source_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN ('ga4_report_approver','ga4_report_writer','ga4_report_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.ga4_ext_subject',true)%s) WITH CHECK(false)$q$,tab,CASE WHEN tab='connector_grant' THEN ' AND source=''ga4_firebase''' ELSE '' END);
 END LOOP;
END $pol$;
CREATE POLICY ext_report_approval_insert ON snapshot_v1.ga4_report_approval FOR INSERT TO snapshot_owner WITH CHECK(session_user='ga4_report_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.ga4_ext_subject',true));
CREATE POLICY ext_report_revoke_insert ON snapshot_v1.ga4_report_revocation FOR INSERT TO snapshot_owner WITH CHECK(session_user='ga4_report_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.ga4_ext_subject',true));
CREATE POLICY ext_report_receipt_insert ON snapshot_v1.ga4_report_receipt FOR INSERT TO snapshot_owner WITH CHECK(session_user='ga4_report_writer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.ga4_ext_subject',true));
CREATE POLICY ext_customer_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner USING(session_user='ga4_report_reader' AND encode(token_digest,'hex')=current_setting('smarton.ga4_ext_session',true));
CREATE POLICY ext_customer_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner USING(session_user='ga4_report_reader' AND encode(token_digest,'hex')=current_setting('smarton.ga4_ext_session',true)) WITH CHECK(false);

CREATE FUNCTION snapshot_v1.ga4_ext_base(t text,s text,a text)
 RETURNS SETOF snapshot_v1.ga4_live_binding LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE m snapshot_v1.membership%ROWTYPE;g snapshot_v1.connector_grant%ROWTYPE;b snapshot_v1.ga4_live_binding%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('ga4_report_approver','ga4_report_writer','ga4_report_reader') OR t IS NULL OR s IS NULL OR a IS NULL OR a !~ '^[A-Za-z0-9_-]{1,96}$' OR t IS DISTINCT FROM current_setting('smarton.tenant',true) OR s IS DISTINCT FROM current_setting('smarton.ga4_ext_subject',true) OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM snapshot_v1.ga4_scope_lock(t,s,a);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO g FROM snapshot_v1.connector_grant WHERE tenant_id=t AND subject=s AND source='ga4_firebase' AND account=a ORDER BY generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'property:read:sessions' OR g.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding WHERE tenant_id=t AND subject=s AND account=a AND grant_generation=g.generation ORDER BY binding_generation DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<=clock_timestamp() THEN RETURN; END IF;
 RETURN NEXT b;END;$f$;
CREATE FUNCTION snapshot_v1.ga4_ext_current(t text,s text,a text,k text)
 RETURNS SETOF snapshot_v1.ga4_report_approval LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE b snapshot_v1.ga4_live_binding%ROWTYPE;r snapshot_v1.ga4_report_approval%ROWTYPE;
 BEGIN
 SELECT * INTO b FROM snapshot_v1.ga4_ext_base(t,s,a);
 IF NOT FOUND OR k NOT IN ('overview','channels','daily') THEN RETURN; END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_report_approval WHERE tenant_id=t AND subject=s AND account=a AND report=k ORDER BY approval_generation DESC LIMIT 1;
 IF NOT FOUND OR r.expires_at<=extract(epoch FROM clock_timestamp()) OR (r.grant_generation,r.binding_generation,r.binding_sha256) IS DISTINCT FROM (b.grant_generation,b.binding_generation,b.binding_sha256)
 OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_report_revocation WHERE tenant_id=t AND subject=s AND account=a AND report=k AND approval_generation=r.approval_generation) THEN RETURN; END IF;
 RETURN NEXT r;END;$f$;
CREATE FUNCTION snapshot_v1.ga4_ext_approve(t text,s text,a text,k text,ag bigint,g bigint,bg bigint,bh bytea,attestation bytea,expiry bigint,adult_only_verified boolean)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE b snapshot_v1.ga4_live_binding%ROWTYPE; n bigint;
 BEGIN
 IF session_user<>'ga4_report_approver' OR k IS NULL OR ag IS NULL OR expiry IS NULL OR adult_only_verified IS NOT TRUE OR octet_length(attestation) IS DISTINCT FROM 32 OR expiry<=extract(epoch FROM clock_timestamp()) OR expiry>extract(epoch FROM clock_timestamp())+86400*30 OR k NOT IN ('overview','channels','daily') THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.ga4_ext_subject',s,true);
 SELECT * INTO b FROM snapshot_v1.ga4_ext_base(t,s,a);
 IF NOT FOUND OR (g,bg,bh) IS DISTINCT FROM (b.grant_generation,b.binding_generation,b.binding_sha256) THEN RETURN false; END IF;
 SELECT coalesce(max(approval_generation),0) INTO n FROM snapshot_v1.ga4_report_approval WHERE tenant_id=t AND subject=s AND account=a AND report=k;
 IF ag IS DISTINCT FROM n+1 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.ga4_report_approval(tenant_id,subject,account,report,approval_generation,grant_generation,binding_generation,binding_sha256,adult_attestation_sha256,expires_at) VALUES(t,s,a,k,ag,g,bg,bh,attestation,expiry);RETURN true;END;$f$;
CREATE FUNCTION snapshot_v1.ga4_ext_revoke(t text,s text,a text,k text,ag bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
 IF session_user<>'ga4_report_approver' THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.ga4_ext_subject',s,true);
 PERFORM snapshot_v1.ga4_scope_lock(t,s,a);
 INSERT INTO snapshot_v1.ga4_report_revocation(tenant_id,subject,account,report,approval_generation) VALUES(t,s,a,k,ag) ON CONFLICT DO NOTHING;
 RETURN FOUND;END;$f$;
CREATE FUNCTION snapshot_v1.ga4_ext_authority(t text,s text,a text,k text)
 RETURNS TABLE(grant_generation bigint,binding_generation bigint,binding_sha256 bytea,approval_generation bigint,adult_attestation_sha256 bytea,expires_at bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
 IF session_user<>'ga4_report_writer' THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.ga4_ext_subject',s,true);
 RETURN QUERY SELECT r.grant_generation,r.binding_generation,r.binding_sha256,r.approval_generation,r.adult_attestation_sha256,r.expires_at FROM snapshot_v1.ga4_ext_current(t,s,a,k) r;
 END;$f$;
-- SQL canonical fixed request hash. Text equals Python sorted ASCII JSON, not jsonb::text.
CREATE FUNCTION snapshot_v1.ga4_ext_request_hash(k text,stream text,platform text,a date,z date) RETURNS bytea
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to(format('{"dateRanges":[{"endDate":"%s","startDate":"%s"}],"dimensionFilter":{"andGroup":{"expressions":[{"filter":{"fieldName":"streamId","stringFilter":{"caseSensitive":true,"matchType":"EXACT","value":"%s"}}},{"filter":{"fieldName":"platform","stringFilter":{"caseSensitive":true,"matchType":"EXACT","value":"%s"}}}]}}%s,"keepEmptyRows":false,"limit":"32","metrics":[{"name":"sessions"},{"name":"engagedSessions"},{"name":"activeUsers"},{"name":"keyEvents"}],"offset":"0"}',to_char(z,'YYYY-MM-DD'),to_char(a,'YYYY-MM-DD'),stream,platform,CASE k WHEN 'channels' THEN ',"dimensions":[{"name":"sessionDefaultChannelGroup"}]' WHEN 'daily' THEN ',"dimensions":[{"name":"date"}]' ELSE '' END),'UTF8'));
 $f$;
CREATE FUNCTION snapshot_v1.ga4_ext_payload_ok(k text,p bytea,z date) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE doc jsonb;section text;r jsonb;labels text[];group_value text;v text;n numeric;i integer;
 BEGIN
 IF k IS NULL OR k NOT IN ('overview','channels','daily') OR z IS NULL OR p IS NULL OR octet_length(p) NOT BETWEEN 1 AND 16384 THEN RETURN false; END IF;
 doc:=convert_from(p,'UTF8')::jsonb;
 IF jsonb_typeof(doc)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(doc))<>5 OR doc->>'schemaVersion' IS DISTINCT FROM '1' OR doc->>'report' IS DISTINCT FROM k OR doc->>'quality' IS DISTINCT FROM 'observed_not_final' THEN RETURN false; END IF;
 FOREACH section IN ARRAY ARRAY['current','previous'] LOOP
 IF jsonb_typeof(doc->section) IS DISTINCT FROM 'array' OR jsonb_array_length(doc->section) NOT BETWEEN 1 AND 32 OR (k='overview' AND jsonb_array_length(doc->section)<>1) OR (k='daily' AND jsonb_array_length(doc->section)<>7) THEN RETURN false; END IF;
 labels:=ARRAY[]::text[];
 FOR r IN SELECT value FROM jsonb_array_elements(doc->section) LOOP
 IF jsonb_typeof(r)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(r))<>5 OR jsonb_typeof(r->'group') IS DISTINCT FROM 'string' THEN RETURN false; END IF;
 group_value:=r->>'group';
 IF group_value=ANY(labels) OR (k='overview' AND group_value<>'all') OR (k='channels' AND NOT group_value=ANY(ARRAY['Direct','Organic Search','Paid Search','Organic Social','Paid Social','Referral','Email','Display','Organic Video','Paid Video','Affiliates','Audio','SMS','Mobile Push Notifications','Organic Shopping','Paid Shopping','Cross-network','Paid Other','Unassigned'])) THEN RETURN false; END IF;
 IF k='daily' AND (group_value !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' OR group_value::date<z-(CASE section WHEN 'current' THEN 6 ELSE 13 END) OR group_value::date>z-(CASE section WHEN 'current' THEN 0 ELSE 7 END)) THEN RETURN false; END IF;
 labels:=array_append(labels,group_value);
 FOREACH v IN ARRAY ARRAY['sessions','engagedSessions','activeUsers','keyEventsMicros'] LOOP
 IF jsonb_typeof(r->v) IS DISTINCT FROM 'number' OR (r->>v) !~ '^(0|[1-9][0-9]{0,15})$' OR (r->>v)::numeric>9007199254740991 THEN RETURN false; END IF;
 END LOOP;
 IF (r->>'engagedSessions')::numeric>(r->>'sessions')::numeric OR (r->>'sessions')::numeric BETWEEN 1 AND 19 OR (r->>'activeUsers')::numeric BETWEEN 1 AND 19 OR ((r->>'sessions')::numeric=0 AND ((r->>'engagedSessions')::numeric+(r->>'activeUsers')::numeric+(r->>'keyEventsMicros')::numeric)>0) THEN RETURN false; END IF;
 END LOOP;END LOOP;RETURN true;
 EXCEPTION WHEN data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION snapshot_v1.ga4_ext_append(t text,s text,a text,k text,ag bigint,observed bigint,z date,req bytea[],resp bytea[],p bytea,ph bytea)
 RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE r snapshot_v1.ga4_report_approval%ROWTYPE;b snapshot_v1.ga4_live_binding%ROWTYPE;receipt bytea;
 BEGIN
 IF session_user<>'ga4_report_writer' OR observed IS NULL OR z IS NULL OR observed>extract(epoch FROM clock_timestamp()) OR observed<extract(epoch FROM clock_timestamp())-120 OR sha256(p) IS DISTINCT FROM ph OR NOT snapshot_v1.ga4_ext_payload_ok(k,p,z) OR cardinality(req) IS DISTINCT FROM 2 OR cardinality(resp) IS DISTINCT FROM 2 OR octet_length(resp[1]) IS DISTINCT FROM 32 OR octet_length(resp[2]) IS DISTINCT FROM 32 THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.ga4_ext_subject',s,true);
 SELECT * INTO r FROM snapshot_v1.ga4_ext_current(t,s,a,k);
 IF NOT FOUND OR ag IS DISTINCT FROM r.approval_generation THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_ext_base(t,s,a);
 IF NOT FOUND OR z IS DISTINCT FROM ((to_timestamp(observed) AT TIME ZONE b.time_zone)::date-1) OR req[1] IS DISTINCT FROM snapshot_v1.ga4_ext_request_hash(k,b.stream_id,b.platform,z-6,z) OR req[2] IS DISTINCT FROM snapshot_v1.ga4_ext_request_hash(k,b.stream_id,b.platform,z-13,z-7) THEN RETURN NULL; END IF;
 receipt:=sha256(convert_to(jsonb_build_array(t,s,a,k,ag,r.grant_generation,r.binding_generation,encode(r.binding_sha256,'hex'),encode(r.adult_attestation_sha256,'hex'),observed,z,encode(req[1],'hex'),encode(req[2],'hex'),encode(resp[1],'hex'),encode(resp[2],'hex'),encode(ph,'hex'))::text,'UTF8'));
 INSERT INTO snapshot_v1.ga4_report_receipt(tenant_id,subject,account,report,approval_generation,as_of,period_end,request_sha256,response_sha256,payload,payload_sha256,receipt_sha256) VALUES(t,s,a,k,ag,observed,z,req,resp,p,ph,receipt) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN NULL; END IF;RETURN receipt;END;$f$;
CREATE FUNCTION snapshot_v1.read_customer_ga4_report(d bytea,k text)
 RETURNS TABLE(status integer,body jsonb) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE ss snapshot_v1.customer_session%ROWTYPE;mm snapshot_v1.membership%ROWTYPE;a text;n integer;r snapshot_v1.ga4_report_approval%ROWTYPE;x snapshot_v1.ga4_report_receipt%ROWTYPE;
 BEGIN
 IF session_user<>'ga4_report_reader' OR octet_length(d) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 IF k IS NULL OR k NOT IN ('overview','channels','daily') THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.ga4_ext_session',encode(d,'hex'),true);PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.ga4_ext_subject','',true);
 -- The existing restrictive session_revoke_guard requires tenant scope even for FOR SHARE.
 -- First derive scope by exact digest read, then acquire the same current session row lock.
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.ga4_ext_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO mm FROM snapshot_v1.membership WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT mm.active OR mm.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT count(*),min(z.account) INTO n,a FROM(SELECT DISTINCT account FROM snapshot_v1.connector_grant WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND source='ga4_firebase' LIMIT 2) z;
 IF n<>1 THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.ga4_ext_current(ss.tenant_id,ss.subject,a,k);
 IF NOT FOUND THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO x FROM snapshot_v1.ga4_report_receipt WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND account=a AND report=k AND approval_generation=r.approval_generation ORDER BY as_of DESC LIMIT 1;
 IF NOT FOUND OR x.as_of>extract(epoch FROM clock_timestamp()) OR x.as_of<extract(epoch FROM clock_timestamp())-172800 OR sha256(x.payload)<>x.payload_sha256 OR NOT snapshot_v1.ga4_ext_payload_ok(k,x.payload,x.period_end) OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 RETURN QUERY SELECT 200,convert_from(x.payload,'UTF8')::jsonb||jsonb_build_object('asOf',x.as_of,'currentStart',to_char(x.period_end-6,'YYYY-MM-DD'),'currentEnd',to_char(x.period_end,'YYYY-MM-DD'),'previousStart',to_char(x.period_end-13,'YYYY-MM-DD'),'previousEnd',to_char(x.period_end-7,'YYYY-MM-DD'),'receiptSha',encode(x.receipt_sha256,'hex'));END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_ext_base(text,text,text),snapshot_v1.ga4_ext_current(text,text,text,text),snapshot_v1.ga4_ext_approve(text,text,text,text,bigint,bigint,bigint,bytea,bytea,bigint,boolean),snapshot_v1.ga4_ext_revoke(text,text,text,text,bigint),snapshot_v1.ga4_ext_authority(text,text,text,text),snapshot_v1.ga4_ext_request_hash(text,text,text,date,date),snapshot_v1.ga4_ext_payload_ok(text,bytea,date),snapshot_v1.ga4_ext_append(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea),snapshot_v1.read_customer_ga4_report(bytea,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO ga4_report_approver,ga4_report_writer,ga4_report_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_ext_approve(text,text,text,text,bigint,bigint,bigint,bytea,bytea,bigint,boolean),snapshot_v1.ga4_ext_revoke(text,text,text,text,bigint) TO ga4_report_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_ext_authority(text,text,text,text),snapshot_v1.ga4_ext_append(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea) TO ga4_report_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_ga4_report(bytea,text) TO ga4_report_reader;
RESET ROLE;
COMMIT;
