-- Offline rollback requires an unrestricted maintenance view and locks first; populated decision/hold history is retained.
BEGIN;
SET LOCAL row_security=off;
LOCK TABLE snapshot_v1.customer_strategy_manifest_a13_binding,snapshot_v1.customer_strategy_manifest_a13_plan,snapshot_v1.customer_strategy_manifest_a13_prepared,snapshot_v1.customer_strategy_manifest_used,snapshot_v1.a13_hold_approval,snapshot_v1.a13_hold_binding,snapshot_v1.role_attempt_grant,snapshot_v1.production_provider_approval,snapshot_v1.production_dispatch IN ACCESS EXCLUSIVE MODE;
DO $guard$ BEGIN
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_binding) OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_plan) OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_prepared) THEN RAISE EXCEPTION 'A13 derivation decisions exist'; END IF;
END $guard$;
SET LOCAL ROLE snapshot_owner;SET LOCAL row_security=on;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a13_dispatch_stopped ON snapshot_v1.production_dispatch;
DROP TRIGGER manifest_a13_hold_binding_fence ON snapshot_v1.a13_hold_binding;
DROP FUNCTION snapshot_v1.manifest_a13_dispatch_stopped();
DROP FUNCTION snapshot_v1.manifest_a13_hold_binding_fence();
DROP FUNCTION snapshot_v1.derive_manifest_a13(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.prepare_manifest_a13(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.manifest_a13_plan_current(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.manifest_a13_source_proof(text,text,text,snapshot_v1.role_attempt_grant);
DROP FUNCTION snapshot_v1.manifest_a13_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant);
DROP TRIGGER manifest_a13_openai_config_revocation_lock ON snapshot_v1.managed_openai_review_config_revoked;
DROP FUNCTION snapshot_v1.manifest_a13_openai_config_revocation_lock();
DROP POLICY manifest_a13_openai_registry_read ON snapshot_v1.managed_openai_review_configuration;
DROP POLICY manifest_a13_openai_registry_read ON snapshot_v1.managed_openai_review_config_revoked;
DROP POLICY manifest_a13_openai_registry_read ON snapshot_v1.managed_openai_review_binding;
DROP POLICY manifest_a13_openai_reviewer_read ON snapshot_v1.membership;
DROP POLICY manifest_a13_openai_reviewer_lock ON snapshot_v1.membership;
DROP POLICY manifest_a13_openai_vault_read ON snapshot_v1.customer_api_vault;
DROP POLICY manifest_a13_openai_vault_lock ON snapshot_v1.customer_api_vault;
DROP POLICY manifest_a13_dispatch_check ON snapshot_v1.customer_strategy_manifest;
DROP POLICY manifest_a13_holder_principal_lock ON snapshot_v1.customer_strategy_principal;
DROP POLICY manifest_a13_use ON snapshot_v1.customer_strategy_manifest_used;
DROP POLICY manifest_a13_global_lock ON snapshot_v1.owner_monthly_spend_policy;
DROP POLICY manifest_a13_holder_vault_lock ON snapshot_v1.customer_api_vault;
DROP POLICY manifest_a13_holder_credential_lock ON snapshot_v1.ga4_live_credential;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','membership','queue_grant','customer_strategy_limit','queue_job','customer_api_vault','budget','a13_provider_consent','a13_consent_revocation','a13_hold_approval','a13_hold_binding','role_attempt_grant','production_provider_approval','reservation','outbox','ga4_live_observation','ga4_live_ok','ga4_live_binding','connector_grant','ga4_live_request_form','ga4_live_setup_proof','ga4_live_credential'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_read ON snapshot_v1.%I',tab); END LOOP;
 FOREACH tab IN ARRAY ARRAY['a13_hold_approval','role_attempt_grant','production_provider_approval'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_insert ON snapshot_v1.%I',tab);END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','customer_api_vault','budget','reservation','outbox','ga4_live_binding','connector_grant','ga4_live_credential'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_lock ON snapshot_v1.%I',tab);END LOOP;
 FOREACH tab IN ARRAY ARRAY['owner_monthly_spend_policy','tenant_model_allocation'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_global_read ON snapshot_v1.%I',tab);END LOOP;
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof','ga4_live_credential'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_holder_proof ON snapshot_v1.%I',tab);END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_holder_read ON snapshot_v1.%I',tab);END LOOP;
END $pol$;
DROP TABLE snapshot_v1.customer_strategy_manifest_a13_prepared;
DROP TABLE snapshot_v1.customer_strategy_manifest_a13_plan;
DROP TABLE snapshot_v1.customer_strategy_manifest_a13_binding;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_manifest_a13_owner,customer_strategy_manifest_a13_gate;
COMMIT;
