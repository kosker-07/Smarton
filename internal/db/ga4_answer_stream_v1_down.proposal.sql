-- Takes ga4_answer_stream_v1 back. Refused as soon as one receipt of form 2 or one credential approval exists: evidence is never deleted.
BEGIN;
-- Everything here belongs to the schema owner, whoever installs it.
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,snapshot_v1;
LOCK TABLE snapshot_v1.ga4_live_request_form,snapshot_v1.ga4_live_credential IN ACCESS EXCLUSIVE MODE;
-- Forced row security would hide the rows from the owner and make this check pass.
ALTER TABLE snapshot_v1.ga4_live_request_form NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_live_credential NO FORCE ROW LEVEL SECURITY;
DO $check$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_request_form) THEN RAISE EXCEPTION 'GA4 receipts of request form 2 exist'; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_credential) THEN RAISE EXCEPTION 'GA4 credential approvals exist'; END IF;
END $check$;
DROP FUNCTION snapshot_v1.ga4_append_stream(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint);
DROP FUNCTION snapshot_v1.ga4_credential_allowed(text,text,text,bigint,bigint,bytea,bytea,bigint);
DROP TABLE snapshot_v1.ga4_live_request_form;
DROP TABLE snapshot_v1.ga4_live_credential;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_append(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint) TO ga4_observation_writer;
COMMIT;
