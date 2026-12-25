-- Additive rollback only while no A14 plan, binding or prepared authority exists.
BEGIN;
LOCK TABLE snapshot_v1.managed_openai_a14_review_binding,snapshot_v1.customer_strategy_manifest_a14_plan,snapshot_v1.customer_strategy_manifest_a14_binding,snapshot_v1.customer_strategy_manifest_a14_prepared,snapshot_v1.a14_hold_approval,snapshot_v1.a14_hold_binding IN ACCESS EXCLUSIVE MODE;
DO $pre$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest A14 rollback needs full evidence visibility';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_a14_review_binding) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_binding) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_prepared) THEN RAISE EXCEPTION 'manifest A14 authority evidence exists';END IF;END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a14_dispatch_stopped ON snapshot_v1.production_dispatch;
DROP TRIGGER manifest_a14_hold_binding_fence ON snapshot_v1.a14_hold_binding;
DROP FUNCTION snapshot_v1.manifest_a14_dispatch_stopped();
DROP FUNCTION snapshot_v1.manifest_a14_hold_binding_fence();
DROP FUNCTION snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.manifest_a14_plan_current(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.manifest_a14_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant);
DROP POLICY manifest_a14_openai_registry_read ON snapshot_v1.managed_openai_review_configuration;
DROP POLICY manifest_a14_openai_registry_read ON snapshot_v1.managed_openai_review_config_revoked;
DROP POLICY manifest_a14_openai_reviewer_read ON snapshot_v1.membership;
DROP POLICY manifest_a14_openai_reviewer_lock ON snapshot_v1.membership;
DROP POLICY manifest_a14_openai_vault_read ON snapshot_v1.customer_api_vault;
DROP POLICY manifest_a14_openai_vault_lock ON snapshot_v1.customer_api_vault;
DROP TABLE snapshot_v1.managed_openai_a14_review_binding;
DROP FUNCTION snapshot_v1.approve_manifest_a14_plan(text,text,text,jsonb);
DROP POLICY manifest_a14_dispatch_check ON snapshot_v1.customer_strategy_manifest;
DROP POLICY manifest_a14_holder_principal_lock ON snapshot_v1.customer_strategy_principal;
DROP TABLE snapshot_v1.customer_strategy_manifest_a14_prepared;
DROP TABLE snapshot_v1.customer_strategy_manifest_a14_binding;
DROP TABLE snapshot_v1.customer_strategy_manifest_a14_plan;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('DROP POLICY manifest_a14_holder_read ON snapshot_v1.%I',tab);
 END LOOP;
  FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit','membership','queue_grant','queue_job','customer_api_vault'] LOOP
 EXECUTE format('DROP POLICY manifest_a14_read ON snapshot_v1.%I',tab);
 END LOOP;
  FOREACH tab IN ARRAY ARRAY['a14_hold_approval'] LOOP
 EXECUTE format('DROP POLICY manifest_a14_insert ON snapshot_v1.%I',tab);
 END LOOP;
  FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','customer_api_vault'] LOOP
 EXECUTE format('DROP POLICY manifest_a14_hold_lock ON snapshot_v1.%I',tab);
 END LOOP;
END $p$;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_manifest_a14_gate;
COMMIT;
