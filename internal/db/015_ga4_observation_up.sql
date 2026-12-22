-- Additive candidate after 014. Roles ga4_binding_approver, ga4_observation_writer,
-- ga4_strategy_reader provisioned independently; no raw provider response.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.ga4_live_binding (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 account text NOT NULL CHECK(account ~ '^[A-Za-z0-9_-]{1,96}$'),
 grant_generation bigint NOT NULL CHECK(grant_generation BETWEEN 1 AND 9007199254740991),
 binding_generation bigint NOT NULL CHECK(binding_generation BETWEEN 1 AND 9007199254740991),
 property_id text NOT NULL CHECK(property_id ~ '^[1-9][0-9]{0,18}$'),
 stream_id text NOT NULL CHECK(stream_id ~ '^[1-9][0-9]{0,18}$'),
 platform text NOT NULL CHECK(platform IN ('iOS','Android')),
 time_zone text NOT NULL CHECK(time_zone ~ '^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$' AND length(time_zone)<=80),
 binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 active boolean NOT NULL DEFAULT true,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,account,grant_generation,binding_generation),
 UNIQUE(tenant_id,subject,account,grant_generation,binding_sha256),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.ga4_live_observation (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 account text NOT NULL, grant_generation bigint NOT NULL,binding_generation bigint NOT NULL,
 binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 response_sha256 bytea NOT NULL CHECK(octet_length(response_sha256)=32),
 day date NOT NULL,as_of bigint NOT NULL CHECK(as_of BETWEEN 1 AND 253402300799),
 total bigint NOT NULL CHECK(total BETWEEN 0 AND 9007199254740991),
 receipt_sha256 bytea NOT NULL CHECK(octet_length(receipt_sha256)=32),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),
 UNIQUE(tenant_id,subject,account,grant_generation,request_sha256,response_sha256,as_of),
 FOREIGN KEY(tenant_id,subject,account,grant_generation,binding_generation) REFERENCES snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation)
);
CREATE TABLE snapshot_v1.ga4_live_ok (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 receipt_sha256 bytea NOT NULL,decision text NOT NULL CHECK(decision='OK'),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),
 FOREIGN KEY(tenant_id,subject,receipt_sha256) REFERENCES snapshot_v1.ga4_live_observation(tenant_id,subject,receipt_sha256)
);
ALTER TABLE snapshot_v1.ga4_live_observation ADD CONSTRAINT ga4_committed_ok
 FOREIGN KEY(tenant_id,subject,receipt_sha256) REFERENCES snapshot_v1.ga4_live_ok(tenant_id,subject,receipt_sha256) DEFERRABLE INITIALLY DEFERRED;
DO $policies$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['ga4_live_binding','ga4_live_observation','ga4_live_ok'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format($sql$CREATE POLICY ga4_owner_boundary ON snapshot_v1.%I TO snapshot_owner
  USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'')
   AND session_user IN ('ga4_observation_writer','ga4_strategy_reader'))
  WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'')
   AND session_user='ga4_observation_writer')$sql$,rel);
 END LOOP;
END;
$policies$;
CREATE POLICY ga4_approver_insert ON snapshot_v1.ga4_live_binding FOR INSERT TO ga4_binding_approver
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND active);
CREATE POLICY ga4_approver_read ON snapshot_v1.ga4_live_binding FOR SELECT TO ga4_binding_approver
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),''));
CREATE POLICY ga4_approver_revoke ON snapshot_v1.ga4_live_binding FOR UPDATE TO ga4_binding_approver
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND active)
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND NOT active);
CREATE POLICY ga4_binding_lock ON snapshot_v1.ga4_live_binding FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'')
 AND session_user IN ('ga4_observation_writer','ga4_strategy_reader')) WITH CHECK(false);
CREATE POLICY ga4_grant_owner_read ON snapshot_v1.connector_grant FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'')
 AND source='ga4_firebase' AND session_user IN ('ga4_observation_writer','ga4_strategy_reader'));
CREATE POLICY ga4_grant_owner_lock ON snapshot_v1.connector_grant FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'')
 AND source='ga4_firebase' AND session_user IN ('ga4_observation_writer','ga4_strategy_reader')) WITH CHECK(false);
CREATE POLICY ga4_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('ga4_observation_writer','ga4_strategy_reader')
 AND (subject=nullif(current_setting('smarton.connector_subject',true),'') OR (session_user='ga4_strategy_reader' AND subject=nullif(current_setting('smarton.ga4_worker',true),''))));
CREATE POLICY ga4_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('ga4_observation_writer','ga4_strategy_reader')
 AND (subject=nullif(current_setting('smarton.connector_subject',true),'') OR (session_user='ga4_strategy_reader' AND subject=nullif(current_setting('smarton.ga4_worker',true),'')))) WITH CHECK(false);
CREATE POLICY ga4_job_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND session_user='ga4_strategy_reader');
CREATE POLICY ga4_job_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND session_user='ga4_strategy_reader') WITH CHECK(false);
CREATE POLICY ga4_queue_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND session_user='ga4_strategy_reader');
CREATE POLICY ga4_queue_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND session_user='ga4_strategy_reader') WITH CHECK(false);
REVOKE ALL ON snapshot_v1.ga4_live_binding,snapshot_v1.ga4_live_observation,snapshot_v1.ga4_live_ok FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO ga4_binding_approver,ga4_observation_writer,ga4_strategy_reader;
GRANT INSERT,SELECT,UPDATE(active) ON snapshot_v1.ga4_live_binding TO ga4_binding_approver;

-- Serialize authorization against replacement INSERTs, including previously nonexistent
-- generations. Hash collisions only serialize unrelated scopes, never authorize them.
CREATE FUNCTION snapshot_v1.ga4_scope_lock(t text,s text,a text)
 RETURNS void LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$ SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array('smarton-ga4-v1',t,s,a)::text,0)) $fn$;
CREATE FUNCTION snapshot_v1.ga4_grant_insert_lock()
 RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
 IF NEW.source='ga4_firebase' THEN PERFORM snapshot_v1.ga4_scope_lock(NEW.tenant_id,NEW.subject,NEW.account); END IF;
 RETURN NEW;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.ga4_binding_insert_lock()
 RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
 PERFORM snapshot_v1.ga4_scope_lock(NEW.tenant_id,NEW.subject,NEW.account);
 RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_scope_lock(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_grant_insert_lock() FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_binding_insert_lock() FROM PUBLIC;
CREATE TRIGGER ga4_grant_scope_serialized BEFORE INSERT ON snapshot_v1.connector_grant
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.ga4_grant_insert_lock();
CREATE TRIGGER ga4_binding_scope_serialized BEFORE INSERT ON snapshot_v1.ga4_live_binding
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.ga4_binding_insert_lock();

-- Lock exact current grant/binding and requesting membership through the caller's commit.
CREATE FUNCTION snapshot_v1.ga4_current(t text,s text,a text,g bigint,bg bigint,bhash bytea)
 RETURNS SETOF snapshot_v1.ga4_live_binding LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE grant_row snapshot_v1.connector_grant%ROWTYPE; binding_row snapshot_v1.ga4_live_binding%ROWTYPE;
 member_row snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('ga4_observation_writer','ga4_strategy_reader') OR
 t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.connector_subject',true),'')
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM snapshot_v1.ga4_scope_lock(t,s,a);
 SELECT * INTO binding_row FROM snapshot_v1.ga4_live_binding WHERE tenant_id=t AND subject=s AND account=a AND grant_generation=g AND binding_generation=bg AND binding_sha256=bhash FOR SHARE;
 IF NOT FOUND OR NOT binding_row.active THEN RETURN; END IF;
 SELECT * INTO grant_row FROM snapshot_v1.connector_grant WHERE tenant_id=t AND subject=s AND source='ga4_firebase' AND account=a AND generation=g FOR SHARE;
 IF NOT FOUND OR NOT grant_row.active OR grant_row.scope<>'property:read:sessions' THEN RETURN; END IF;
 SELECT * INTO member_row FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT member_row.active OR member_row.member_role<>'viewer' THEN RETURN; END IF;
 IF binding_row.expires_at<=clock_timestamp() OR grant_row.expires_at<=extract(epoch FROM clock_timestamp())
 OR g IS DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x WHERE x.tenant_id=t AND x.subject=s AND x.source='ga4_firebase' AND x.account=a)
 OR bg IS DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x WHERE x.tenant_id=t AND x.subject=s AND x.account=a AND x.grant_generation=g)
 THEN RETURN; END IF;
 RETURN NEXT binding_row;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.ga4_source_allowed(t text,s text,a text,g bigint,bg bigint,bhash bytea,
 prop text,stream text,platform_value text,tz text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE b snapshot_v1.ga4_live_binding%ROWTYPE;
 BEGIN
 IF session_user<>'ga4_observation_writer' THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_current(t,s,a,g,bg,bhash);
 RETURN FOUND AND (b.property_id,b.stream_id,b.platform,b.time_zone) IS NOT DISTINCT FROM (prop,stream,platform_value,tz);
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.ga4_append(t text,s text,a text,g bigint,bg bigint,bhash bytea,prop text,stream text,platform_value text,
  req bytea,resp bytea,d date,observed bigint,n bigint)
 RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE binding_row snapshot_v1.ga4_live_binding%ROWTYPE; receipt bytea; canonical_req text;
 BEGIN
 IF session_user<>'ga4_observation_writer' OR octet_length(req) IS DISTINCT FROM 32 OR octet_length(resp) IS DISTINCT FROM 32
 OR n IS NULL OR n NOT BETWEEN 0 AND 9007199254740991 OR observed IS NULL OR observed NOT BETWEEN 1 AND 253402300799 THEN RETURN NULL; END IF;
 SELECT * INTO binding_row FROM snapshot_v1.ga4_current(t,s,a,g,bg,bhash);
 IF NOT FOUND OR (prop,stream,platform_value) IS DISTINCT FROM (binding_row.property_id,binding_row.stream_id,binding_row.platform)
 OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=binding_row.time_zone)
 OR observed>extract(epoch FROM clock_timestamp()) OR observed<extract(epoch FROM clock_timestamp())-120
 OR d IS DISTINCT FROM ((to_timestamp(observed) AT TIME ZONE binding_row.time_zone)::date-1)
 THEN RETURN NULL; END IF;
 canonical_req:=format('{"dateRanges":[{"endDate":"%s","startDate":"%s"}],"dimensionFilter":{"andGroup":{"expressions":[{"filter":{"fieldName":"streamId","stringFilter":{"caseSensitive":true,"matchType":"EXACT","value":"%s"}}},{"filter":{"fieldName":"platform","stringFilter":{"caseSensitive":true,"matchType":"EXACT","value":"%s"}}}]}},"keepEmptyRows":false,"limit":"1","metrics":[{"name":"sessions"}],"offset":"0"}',
 to_char(d,'YYYY-MM-DD'),to_char(d,'YYYY-MM-DD'),binding_row.stream_id,binding_row.platform);
 IF sha256(convert_to(canonical_req,'UTF8')) IS DISTINCT FROM req THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.ga4_current(t,s,a,g,bg,bhash)) THEN RETURN NULL; END IF;
 receipt:=sha256(convert_to(jsonb_build_array(t,s,a,g,bg,encode(bhash,'hex'),prop,stream,platform_value,encode(req,'hex'),encode(resp,'hex'),to_char(d,'YYYY-MM-DD'),observed,n,'OK')::text,'UTF8'));
 INSERT INTO snapshot_v1.ga4_live_observation(tenant_id,subject,account,grant_generation,binding_generation,binding_sha256,request_sha256,response_sha256,day,as_of,total,receipt_sha256)
 VALUES(t,s,a,g,bg,bhash,req,resp,d,observed,n,receipt);
 INSERT INTO snapshot_v1.ga4_live_ok(tenant_id,subject,receipt_sha256,decision) VALUES(t,s,receipt,'OK');
 RETURN receipt;
 END;
 $fn$;

-- Exact A13 lease + current grant/binding + matched OK receipt. No generic table read.
CREATE FUNCTION snapshot_v1.ga4_strategy_projection(t text,s text,jid text,w text,gen bigint,a text,receipt bytea)
 RETURNS TABLE(day date,as_of bigint,sessions bigint,receipt_sha256 bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE o snapshot_v1.ga4_live_observation%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 member_row snapshot_v1.membership%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user<>'ga4_strategy_reader' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS DISTINCT FROM nullif(current_setting('smarton.connector_subject',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.ga4_worker',true),'')
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation r WHERE r.tenant_id=t AND r.subject=s AND r.account=a AND r.receipt_sha256=receipt;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_ok k WHERE k.tenant_id=t AND k.subject=s AND k.receipt_sha256=receipt AND k.decision='OK') THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_current(t,s,a,o.grant_generation,o.binding_generation,o.binding_sha256);
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO member_row FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT member_row.active OR member_row.member_role<>'artifact_producer_A13' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=jid FOR SHARE;
 IF NOT FOUND OR j.state<>'RUNNING' OR j.lease_owner IS DISTINCT FROM w OR j.generation IS DISTINCT FROM gen
 OR j.deadline<=clock_timestamp() OR j.lease_until<=clock_timestamp() OR q.expires_at<=clock_timestamp()
 OR b.expires_at<=clock_timestamp() OR o.as_of>extract(epoch FROM clock_timestamp()) OR o.as_of<extract(epoch FROM clock_timestamp())-172800
 THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.ga4_current(t,s,a,o.grant_generation,o.binding_generation,o.binding_sha256)) THEN RETURN; END IF;
 RETURN QUERY SELECT o.day,o.as_of,o.total,o.receipt_sha256;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_current(text,text,text,bigint,bigint,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text) TO ga4_observation_writer;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_append(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_strategy_projection(text,text,text,text,bigint,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_append(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint) TO ga4_observation_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_strategy_projection(text,text,text,text,bigint,text,bytea) TO ga4_strategy_reader;
COMMIT;
