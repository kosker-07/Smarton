-- Takes the step away. Closed requests and their reasons stay. Take this back before customer_strategy_request_v1.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.step_customer_strategy(text,text)') IS NULL THEN RAISE EXCEPTION 'customer strategy dispatch is not installed';END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename IN ('customer_strategy_dispatcher','customer_strategy_starter','customer_strategy_limit_admin')) THEN RAISE EXCEPTION 'customer strategy dispatcher still connected';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
LOCK TABLE snapshot_v1.customer_strategy_run_policy,snapshot_v1.customer_strategy_run,snapshot_v1.customer_strategy_run_job IN ACCESS EXCLUSIVE MODE;
-- Row security hides the rows from their owner too; it is lifted inside this transaction only.
ALTER TABLE snapshot_v1.customer_strategy_run_policy NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_run NO FORCE ROW LEVEL SECURITY;
DO $kept$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run) THEN RAISE EXCEPTION 'customer strategy runs are recorded';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_policy) THEN RAISE EXCEPTION 'customer strategy run windows are recorded';END IF;
END $kept$;
DROP TRIGGER customer_strategy_run_guard ON snapshot_v1.queue_job;DROP TRIGGER customer_strategy_run_guard ON snapshot_v1.production_dispatch;
DROP FUNCTION snapshot_v1.step_customer_strategy(text,text);
DROP FUNCTION snapshot_v1.start_customer_strategy(text,text,integer);
DROP FUNCTION snapshot_v1.set_customer_strategy_run_window(integer,timestamptz);
DROP FUNCTION snapshot_v1.customer_strategy_run_guard();DROP FUNCTION snapshot_v1.customer_strategy_run_open(text,text,text);DROP FUNCTION snapshot_v1.customer_strategy_stage_key(text,text);
DROP POLICY customer_unresolved_stage ON snapshot_v1.queue_job;
DROP POLICY customer_unresolved_map ON snapshot_v1.customer_strategy_run_job;
CREATE OR REPLACE FUNCTION snapshot_v1.customer_strategy_unresolved(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.queue_job j WHERE j.tenant_id=t AND j.subject=s AND j.request_key=k AND j.state='UNKNOWN_EXTERNAL')
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_unresolved(text,text,text) FROM PUBLIC;
DROP TABLE snapshot_v1.customer_strategy_run_job;DROP TABLE snapshot_v1.customer_strategy_run;DROP TABLE snapshot_v1.customer_strategy_run_policy;
DROP POLICY customer_start_count ON snapshot_v1.queue_job;DROP POLICY customer_start_count ON snapshot_v1.customer_strategy_request;DROP POLICY customer_start_count ON snapshot_v1.customer_strategy_end;
DROP POLICY customer_dispatch_lock ON snapshot_v1.membership;
DROP POLICY customer_start_insert ON snapshot_v1.queue_job;DROP POLICY customer_start_insert ON snapshot_v1.queue_event;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant','queue_job','customer_strategy_request','customer_strategy_end','gm_hold_approval','gm_hold_binding'] LOOP
  EXECUTE format('DROP POLICY customer_dispatch_read ON snapshot_v1.%I',tab);
 END LOOP;
END $pol$;
DROP POLICY customer_dispatch_lock ON snapshot_v1.queue_grant;DROP POLICY customer_dispatch_close ON snapshot_v1.queue_job;
DROP POLICY customer_dispatch_insert ON snapshot_v1.queue_event;DROP POLICY customer_dispatch_insert ON snapshot_v1.customer_strategy_end;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_dispatcher,customer_strategy_starter;
COMMIT;
