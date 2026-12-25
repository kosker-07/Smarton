-- No new state. Undo only the review-only diagnosis RPC.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP FUNCTION snapshot_v1.inspect_restricted_gpt_a13(text,text,text,text,text,bigint,text,text,text,text,text,bigint,text,text,text,bigint,text);
COMMIT;
