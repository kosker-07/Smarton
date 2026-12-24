-- Additive private proposal after 015_ga4_observation. No ledger registration, no activation, no provider call.
-- Request form 2 asks GA4 for streamId as a dimension, so every accepted answer names its stream.
-- Receipts of form 1 are kept byte for byte and stay readable until their 48 hours end; a new one
-- cannot be made, because the writer loses the old function.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.ga4_live_request_form (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 receipt_sha256 bytea NOT NULL,form smallint NOT NULL CHECK(form=2),
 credential_sha256 bytea NOT NULL CHECK(octet_length(credential_sha256)=32),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),
 FOREIGN KEY(tenant_id,subject,receipt_sha256) REFERENCES snapshot_v1.ga4_live_observation(tenant_id,subject,receipt_sha256)
);
ALTER TABLE snapshot_v1.ga4_live_request_form ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_live_request_form FORCE ROW LEVEL SECURITY;
CREATE POLICY ga4_owner_boundary ON snapshot_v1.ga4_live_request_form TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND session_user='ga4_observation_writer')
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.connector_subject',true),'') AND session_user='ga4_observation_writer');
REVOKE ALL ON snapshot_v1.ga4_live_request_form FROM PUBLIC;
CREATE FUNCTION snapshot_v1.ga4_append_stream(t text,s text,a text,g bigint,bg bigint,bhash bytea,prop text,stream text,platform_value text,
  req bytea,resp bytea,d date,observed bigint,n bigint,cred bytea)
 RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE binding_row snapshot_v1.ga4_live_binding%ROWTYPE; receipt bytea; canonical_req text;
 BEGIN
 IF session_user<>'ga4_observation_writer' OR octet_length(req) IS DISTINCT FROM 32 OR octet_length(resp) IS DISTINCT FROM 32 OR octet_length(cred) IS DISTINCT FROM 32
 OR n IS NULL OR n NOT BETWEEN 0 AND 9007199254740991 OR observed IS NULL OR observed NOT BETWEEN 1 AND 253402300799 THEN RETURN NULL; END IF;
 SELECT * INTO binding_row FROM snapshot_v1.ga4_current(t,s,a,g,bg,bhash);
 IF NOT FOUND OR (prop,stream,platform_value) IS DISTINCT FROM (binding_row.property_id,binding_row.stream_id,binding_row.platform)
 OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=binding_row.time_zone)
 OR observed>extract(epoch FROM clock_timestamp()) OR observed<extract(epoch FROM clock_timestamp())-120
 OR d IS DISTINCT FROM ((to_timestamp(observed) AT TIME ZONE binding_row.time_zone)::date-1)
 THEN RETURN NULL; END IF;
 canonical_req:=format('{"dateRanges":[{"endDate":"%s","startDate":"%s"}],"dimensionFilter":{"andGroup":{"expressions":[{"filter":{"fieldName":"streamId","stringFilter":{"caseSensitive":true,"matchType":"EXACT","value":"%s"}}},{"filter":{"fieldName":"platform","stringFilter":{"caseSensitive":true,"matchType":"EXACT","value":"%s"}}}]}},"dimensions":[{"name":"streamId"}],"keepEmptyRows":false,"limit":"1","metrics":[{"name":"sessions"}],"offset":"0"}',
 to_char(d,'YYYY-MM-DD'),to_char(d,'YYYY-MM-DD'),binding_row.stream_id,binding_row.platform);
 IF sha256(convert_to(canonical_req,'UTF8')) IS DISTINCT FROM req THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.ga4_current(t,s,a,g,bg,bhash)) THEN RETURN NULL; END IF;
 receipt:=sha256(convert_to(jsonb_build_array('ga4-stream-2',t,s,a,g,bg,encode(bhash,'hex'),prop,stream,platform_value,encode(req,'hex'),encode(resp,'hex'),to_char(d,'YYYY-MM-DD'),observed,n,encode(cred,'hex'),'OK')::text,'UTF8'));
 INSERT INTO snapshot_v1.ga4_live_observation(tenant_id,subject,account,grant_generation,binding_generation,binding_sha256,request_sha256,response_sha256,day,as_of,total,receipt_sha256)
 VALUES(t,s,a,g,bg,bhash,req,resp,d,observed,n,receipt);
 INSERT INTO snapshot_v1.ga4_live_ok(tenant_id,subject,receipt_sha256,decision) VALUES(t,s,receipt,'OK');
 INSERT INTO snapshot_v1.ga4_live_request_form(tenant_id,subject,receipt_sha256,form,credential_sha256) VALUES(t,s,receipt,2,cred);
 RETURN receipt;
 END;
 $fn$;

REVOKE ALL ON FUNCTION snapshot_v1.ga4_append_stream(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_append_stream(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea) TO ga4_observation_writer;
REVOKE EXECUTE ON FUNCTION snapshot_v1.ga4_append(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint) FROM ga4_observation_writer;
COMMIT;
