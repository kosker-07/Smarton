-- Refuse rollback when independent plan/prepared/binding/authority exists.
BEGIN;
LOCK TABLE snapshot_v1.customer_strategy_manifest_a02_plan,snapshot_v1.customer_strategy_manifest_a02_binding,snapshot_v1.customer_strategy_manifest_a02_prepared,snapshot_v1.queue_job,snapshot_v1.role_attempt IN ACCESS EXCLUSIVE MODE;
DO $pre$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest A02 runtime rollback needs full evidence visibility';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_binding) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_prepared) THEN RAISE EXCEPTION 'manifest A02 runtime authority evidence exists';END IF;END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a02_attempt_fence ON snapshot_v1.role_attempt;
DROP TRIGGER manifest_a02_claim_fence ON snapshot_v1.queue_job;
DROP FUNCTION snapshot_v1.manifest_a02_attempt_fence();
DROP FUNCTION snapshot_v1.manifest_a02_claim_fence();
DROP FUNCTION snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text);
DROP FUNCTION snapshot_v1.manifest_a02_runtime_seams();
DROP FUNCTION snapshot_v1.manifest_a02_runtime_pins();
DROP POLICY manifest_a02_runtime_principal_lock ON snapshot_v1.customer_strategy_principal;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit','customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_manifest_a02_prepared','customer_strategy_manifest_a02_binding'] LOOP
 EXECUTE format('DROP POLICY manifest_a02_runtime_read ON snapshot_v1.%I',tab);
 END LOOP;
END $p$;
COMMIT;
