-- Reviewed additive rollback only before any A01 execution-plan commitment; no deletion/invalidation of authority or evidence.
BEGIN;
LOCK TABLE snapshot_v1.managed_openai_a01_review_binding,snapshot_v1.customer_strategy_manifest,snapshot_v1.customer_strategy_manifest_used,snapshot_v1.customer_strategy_manifest_a01_prepared,snapshot_v1.a01_hold_approval,snapshot_v1.a01_hold_binding,snapshot_v1.role_attempt_grant,snapshot_v1.production_provider_approval,snapshot_v1.production_dispatch IN ACCESS EXCLUSIVE MODE;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest A01 rollback needs full evidence visibility';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_a01_review_binding) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest WHERE envelope->'A01'?'execution_plan_sha') OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a01_prepared) THEN RAISE EXCEPTION 'manifest A01 authority evidence exists';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a01_dispatch_stopped ON snapshot_v1.production_dispatch;
DROP TRIGGER manifest_a01_hold_binding_fence ON snapshot_v1.a01_hold_binding;
DROP FUNCTION snapshot_v1.manifest_a01_dispatch_stopped();
DROP FUNCTION snapshot_v1.manifest_a01_hold_binding_fence();
DROP FUNCTION snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.manifest_a01_plan_current(text,text,text,text,jsonb,jsonb);
DROP FUNCTION snapshot_v1.manifest_a01_source_proof(text,text,text,snapshot_v1.role_attempt_grant);
DROP FUNCTION snapshot_v1.manifest_a01_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant);
DROP POLICY manifest_a01_openai_registry_read ON snapshot_v1.managed_openai_review_configuration;
DROP POLICY manifest_a01_openai_registry_read ON snapshot_v1.managed_openai_review_config_revoked;
DROP POLICY manifest_a01_openai_reviewer_read ON snapshot_v1.membership;
DROP POLICY manifest_a01_openai_reviewer_lock ON snapshot_v1.membership;
DROP POLICY manifest_a01_openai_vault_read ON snapshot_v1.customer_api_vault;
DROP POLICY manifest_a01_openai_vault_lock ON snapshot_v1.customer_api_vault;
DROP TABLE snapshot_v1.managed_openai_a01_review_binding;
DROP POLICY manifest_a01_dispatch_check ON snapshot_v1.customer_strategy_manifest;
DROP POLICY manifest_a01_holder_principal_lock ON snapshot_v1.customer_strategy_principal;
DROP TABLE snapshot_v1.customer_strategy_manifest_a01_prepared;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('DROP POLICY manifest_a01_holder_read ON snapshot_v1.%I',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a01_public_approval','a01_public_snapshot','a01_public_revocation','a01_hold_approval','a01_hold_binding','role_attempt_grant','production_provider_approval','reservation','outbox'] LOOP
 EXECUTE format('DROP POLICY manifest_a01_read ON snapshot_v1.%I',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a01_hold_approval','role_attempt_grant','production_provider_approval'] LOOP
 EXECUTE format('DROP POLICY manifest_a01_insert ON snapshot_v1.%I',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['reservation','outbox'] LOOP
 EXECUTE format('DROP POLICY manifest_a01_hold_lock ON snapshot_v1.%I',tab);
 END LOOP;
END $p$;
COMMIT;
