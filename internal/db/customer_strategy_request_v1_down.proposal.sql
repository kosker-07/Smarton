-- Takes the customer's request path away. Queued work stays; it refuses while the record of who asked would be lost.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.step_customer_strategy(text,text)') IS NOT NULL THEN RAISE EXCEPTION 'customer strategy dispatch is still installed';END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename IN ('customer_strategy_requester','customer_strategy_limit_admin')) THEN RAISE EXCEPTION 'customer strategy requester still connected';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
LOCK TABLE snapshot_v1.customer_strategy_request,snapshot_v1.customer_strategy_limit,snapshot_v1.customer_strategy_principal IN ACCESS EXCLUSIVE MODE;
-- Row security hides the rows from their owner too; it is lifted inside this transaction only.
ALTER TABLE snapshot_v1.customer_strategy_request NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_limit NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_principal NO FORCE ROW LEVEL SECURITY;
DO $kept$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request) THEN RAISE EXCEPTION 'customer strategy requests are recorded';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_limit) THEN RAISE EXCEPTION 'customer strategy limits are recorded';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_principal) THEN RAISE EXCEPTION 'customer strategy people are enrolled';END IF;
END $kept$;
DROP FUNCTION snapshot_v1.request_customer_strategy(bytea,text);
DROP FUNCTION snapshot_v1.read_customer_strategy_request(bytea);
DROP FUNCTION snapshot_v1.set_customer_strategy_limit(integer,integer,timestamptz);
DROP FUNCTION snapshot_v1.customer_strategy_actor(text);
DROP FUNCTION snapshot_v1.customer_strategy_unresolved(text,text,text);
DROP POLICY strategy_principal_enroll ON snapshot_v1.customer_strategy_principal;
DROP POLICY strategy_principal_member ON snapshot_v1.membership;DROP POLICY strategy_principal_member_lock ON snapshot_v1.membership;
DROP TABLE snapshot_v1.customer_strategy_principal;
DROP POLICY customer_request_count ON snapshot_v1.queue_job;
DROP TABLE snapshot_v1.customer_strategy_limit;
DROP TABLE snapshot_v1.customer_strategy_end;
DROP TABLE snapshot_v1.customer_strategy_request;
DROP POLICY customer_request_session_read ON snapshot_v1.customer_session;DROP POLICY customer_request_session_lock ON snapshot_v1.customer_session;
DROP POLICY customer_request_read ON snapshot_v1.membership;DROP POLICY customer_request_lock ON snapshot_v1.membership;
DROP POLICY customer_request_read ON snapshot_v1.queue_grant;DROP POLICY customer_request_lock ON snapshot_v1.queue_grant;
DROP POLICY customer_request_read ON snapshot_v1.queue_job;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_requester,customer_strategy_limit_admin;
COMMIT;
