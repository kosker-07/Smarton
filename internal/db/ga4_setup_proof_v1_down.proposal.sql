-- Takes ga4_setup_proof_v1 back. Refused as soon as one proven receipt exists: evidence is never deleted.
BEGIN;
-- Everything here belongs to the schema owner, whoever installs it.
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,snapshot_v1;
LOCK TABLE snapshot_v1.ga4_live_setup_proof IN ACCESS EXCLUSIVE MODE;
-- Forced row security would hide the rows from the owner and make this check pass.
ALTER TABLE snapshot_v1.ga4_live_setup_proof NO FORCE ROW LEVEL SECURITY;
DO $check$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_setup_proof) THEN RAISE EXCEPTION 'proven GA4 receipts exist'; END IF;
END $check$;
DROP FUNCTION snapshot_v1.ga4_append_proven(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint,bytea,bytea,bigint);
DROP POLICY ga4_strategy_only_proven ON snapshot_v1.ga4_live_ok;
DROP TABLE snapshot_v1.ga4_live_setup_proof;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_append_stream(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint) TO ga4_observation_writer;
COMMIT;
