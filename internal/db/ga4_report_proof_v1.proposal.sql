-- Additive private proposal after 046_ga4_extended_reports and ga4_answer_stream_v1. No ledger registration, no activation, no provider call.
-- The three fixed reports follow the same rule as the daily session count: a new receipt needs the current approval of the
-- credential reference and Google's own confirmation of exactly this app stream, taken within the two minutes before the
-- report ended. Earlier receipts are kept byte for byte; the function without proof is closed for the writer.
BEGIN;
-- Everything here belongs to the schema owner, whoever installs it.
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.ga4_report_setup_proof (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_sha256 bytea NOT NULL,
 credential_sha256 bytea NOT NULL CHECK(octet_length(credential_sha256)=32),credential_generation bigint NOT NULL,
 request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),response_sha256 bytea NOT NULL CHECK(octet_length(response_sha256)=32),
 observed_at bigint NOT NULL,proof_sha256 bytea NOT NULL CHECK(octet_length(proof_sha256)=32),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_sha256),
 FOREIGN KEY(tenant_id,subject,receipt_sha256) REFERENCES snapshot_v1.ga4_report_receipt(tenant_id,subject,receipt_sha256)
);
ALTER TABLE snapshot_v1.ga4_report_setup_proof ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_report_setup_proof FORCE ROW LEVEL SECURITY;
CREATE POLICY ext_report_proof_insert ON snapshot_v1.ga4_report_setup_proof FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='ga4_report_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.ga4_ext_subject',true),''));
REVOKE ALL ON snapshot_v1.ga4_report_setup_proof FROM PUBLIC;
CREATE POLICY ext_report_credential_read ON snapshot_v1.ga4_live_credential FOR SELECT TO snapshot_owner
 USING(session_user='ga4_report_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.ga4_ext_subject',true),''));
CREATE FUNCTION snapshot_v1.ga4_ext_append_proven(t text,s text,a text,k text,ag bigint,observed bigint,z date,req bytea[],resp bytea[],p bytea,ph bytea,
  cred bytea,cg bigint,setup_req bytea,setup_resp bytea,setup_at bigint)
 RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE b snapshot_v1.ga4_live_binding%ROWTYPE;c snapshot_v1.ga4_live_credential%ROWTYPE;receipt bytea;
 BEGIN
 IF session_user<>'ga4_report_writer' OR observed IS NULL OR octet_length(cred) IS DISTINCT FROM 32 OR octet_length(setup_resp) IS DISTINCT FROM 32
 OR setup_at IS NULL OR setup_at>observed OR setup_at<observed-120 THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.ga4_ext_subject',s,true);
 -- Takes the scope lock: neither grant, binding nor credential approval can change before the receipt is written.
 SELECT * INTO b FROM snapshot_v1.ga4_ext_base(t,s,a);
 IF NOT FOUND OR setup_req IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RETURN NULL; END IF;
 SELECT * INTO c FROM snapshot_v1.ga4_live_credential x WHERE x.tenant_id=t AND x.subject=s AND x.account=a AND x.grant_generation=b.grant_generation AND x.binding_generation=b.binding_generation
  ORDER BY x.credential_generation DESC LIMIT 1;
 IF NOT FOUND OR NOT c.active OR c.expires_at<=clock_timestamp() OR (c.credential_generation,c.credential_sha256,c.property_id,c.stream_id) IS DISTINCT FROM (cg,cred,b.property_id,b.stream_id) THEN RETURN NULL; END IF;
 receipt:=snapshot_v1.ga4_ext_append(t,s,a,k,ag,observed,z,req,resp,p,ph);
 IF receipt IS NULL THEN RETURN NULL; END IF;
 INSERT INTO snapshot_v1.ga4_report_setup_proof(tenant_id,subject,receipt_sha256,credential_sha256,credential_generation,request_sha256,response_sha256,observed_at,proof_sha256)
 VALUES(t,s,receipt,cred,cg,setup_req,setup_resp,setup_at,
  sha256(convert_to(jsonb_build_array('ga4-report-proven-1',encode(receipt,'hex'),encode(cred,'hex'),cg,encode(setup_req,'hex'),encode(setup_resp,'hex'),setup_at)::text,'UTF8')));
 RETURN receipt;END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.ga4_ext_append_proven(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea,bytea,bigint,bytea,bytea,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_ext_append_proven(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea,bytea,bigint,bytea,bytea,bigint) TO ga4_report_writer;
REVOKE EXECUTE ON FUNCTION snapshot_v1.ga4_ext_append(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea) FROM ga4_report_writer;
COMMIT;
