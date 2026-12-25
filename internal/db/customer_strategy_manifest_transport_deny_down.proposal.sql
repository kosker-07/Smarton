-- No removal of the denial if any managed manifest or immutable stage evidence exists.
BEGIN;
LOCK TABLE snapshot_v1.customer_strategy_manifest,snapshot_v1.customer_strategy_manifest_a01_prepared,snapshot_v1.customer_strategy_manifest_a02_plan,snapshot_v1.customer_strategy_manifest_a13_plan,snapshot_v1.customer_strategy_manifest_a14_plan,snapshot_v1.production_dispatch,snapshot_v1.deepseek_presend IN ACCESS EXCLUSIVE MODE;
DO $p$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest transport rollback full visibility required';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a01_prepared) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan) THEN RAISE EXCEPTION 'manifest transport authority evidence exists';END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER zz_manifest_transport_deny ON snapshot_v1.deepseek_presend;
DROP TRIGGER zz_manifest_transport_deny ON snapshot_v1.production_dispatch;
DROP FUNCTION snapshot_v1.manifest_transport_deny();
DROP FUNCTION snapshot_v1.manifest_transport_catalog();
DROP FUNCTION snapshot_v1.manifest_transport_identity(text,text,text);
DROP POLICY manifest_transport_exact_a01_identity ON snapshot_v1.customer_strategy_manifest_a01_prepared;
COMMIT;
