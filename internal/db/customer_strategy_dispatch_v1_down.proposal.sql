-- Takes the step away. It refuses while the reasons of closed requests would be lost. Take this back before customer_strategy_request_v1.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_end') IS NULL THEN RAISE EXCEPTION 'customer strategy dispatch is not installed';END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='customer_strategy_dispatcher') THEN RAISE EXCEPTION 'customer strategy dispatcher still connected';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
LOCK TABLE snapshot_v1.customer_strategy_end IN ACCESS EXCLUSIVE MODE;
-- Row security hides the rows from their owner too; it is lifted inside this transaction only.
ALTER TABLE snapshot_v1.customer_strategy_end NO FORCE ROW LEVEL SECURITY;
DO $kept$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end) THEN RAISE EXCEPTION 'ended customer requests are recorded';END IF;
END $kept$;
DROP FUNCTION snapshot_v1.step_customer_strategy(text,text);
DROP TABLE snapshot_v1.customer_strategy_end;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant','queue_job','customer_strategy_request','gm_hold_approval','gm_hold_binding'] LOOP
  EXECUTE format('DROP POLICY customer_dispatch_read ON snapshot_v1.%I',tab);
 END LOOP;
END $pol$;
DROP POLICY customer_dispatch_lock ON snapshot_v1.queue_grant;DROP POLICY customer_dispatch_close ON snapshot_v1.queue_job;
DROP POLICY customer_dispatch_insert ON snapshot_v1.queue_event;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_dispatcher;
COMMIT;
