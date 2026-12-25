-- Revert only the empty isolated A01 runtime review overlay, never populated authority evidence.
BEGIN;
DO $p$ BEGIN IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a01_prepared) THEN RAISE EXCEPTION 'manifest A01 runtime authority evidence exists';END IF;END $p$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a01_prepared_dispatch_stopped ON snapshot_v1.production_dispatch;
DROP TRIGGER manifest_a01_attempt_fence ON snapshot_v1.role_attempt;
DROP TRIGGER manifest_a01_claim_fence ON snapshot_v1.queue_job;
DROP FUNCTION snapshot_v1.manifest_a01_prepared_dispatch_stopped(),snapshot_v1.manifest_a01_attempt_fence(),snapshot_v1.manifest_a01_claim_fence(),snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a01_runtime_pins();
DROP POLICY manifest_a01_runtime_principal_lock ON snapshot_v1.customer_strategy_principal;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_manifest_a01_prepared'] LOOP
 EXECUTE format('DROP POLICY manifest_a01_runtime_read ON snapshot_v1.%I',tab);
 END LOOP;
END $p$;
COMMIT;
