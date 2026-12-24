-- Takes ga4_answer_stream_v1 back. Refused as soon as one receipt of form 2 exists: evidence is never deleted.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
LOCK TABLE snapshot_v1.ga4_live_request_form IN ACCESS EXCLUSIVE MODE;
-- Forced row security would hide the rows from the owner and make this check pass.
ALTER TABLE snapshot_v1.ga4_live_request_form NO FORCE ROW LEVEL SECURITY;
DO $check$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_request_form) THEN RAISE EXCEPTION 'GA4 receipts of request form 2 exist'; END IF;
END $check$;
DROP FUNCTION snapshot_v1.ga4_append_stream(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea);
DROP TABLE snapshot_v1.ga4_live_request_form;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_append(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint) TO ga4_observation_writer;
COMMIT;
