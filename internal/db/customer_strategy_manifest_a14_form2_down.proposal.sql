-- No removal of this protection while any managed A14 plan exists.
BEGIN;
LOCK TABLE snapshot_v1.customer_strategy_manifest_a14_plan,snapshot_v1.a14_hold_binding IN ACCESS EXCLUSIVE MODE;
DO $pre$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest A14 form2 rollback needs full visibility';END IF;
IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan) THEN RAISE EXCEPTION 'manifest A14 form2 plan evidence exists';END IF; END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a14_latest_ga4_fence ON snapshot_v1.a14_hold_binding;
DROP FUNCTION snapshot_v1.manifest_a14_latest_ga4_fence();
DROP POLICY manifest_a14_exact_form2_read ON snapshot_v1.ga4_live_request_form;
DROP POLICY manifest_a14_exact_form2_read ON snapshot_v1.ga4_live_setup_proof;
DROP POLICY manifest_a14_exact_credential_read ON snapshot_v1.ga4_live_credential;
DROP POLICY manifest_a14_exact_credential_lock ON snapshot_v1.ga4_live_credential;
COMMIT;
