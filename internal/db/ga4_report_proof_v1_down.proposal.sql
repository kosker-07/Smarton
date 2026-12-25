-- Takes ga4_report_proof_v1 back. Refused as soon as one proven report exists: evidence is never deleted.
BEGIN;
-- Everything here belongs to the schema owner, whoever installs it.
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,snapshot_v1;
LOCK TABLE snapshot_v1.ga4_report_setup_proof IN ACCESS EXCLUSIVE MODE;
-- Forced row security would hide the rows from the owner and make this check pass.
ALTER TABLE snapshot_v1.ga4_report_setup_proof NO FORCE ROW LEVEL SECURITY;
DO $check$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_report_setup_proof) THEN RAISE EXCEPTION 'proven GA4 reports exist'; END IF;
END $check$;
DROP FUNCTION snapshot_v1.ga4_ext_append_proven(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea,bytea,bigint,bytea,bytea,bigint);
DROP TABLE snapshot_v1.ga4_report_setup_proof;
DROP POLICY ext_report_credential_read ON snapshot_v1.ga4_live_credential;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_ext_append(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea) TO ga4_report_writer;
COMMIT;
