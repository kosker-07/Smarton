-- Fail closed: do not remove claim fences/derivation while any A14 plan evidence exists.
BEGIN;
LOCK TABLE snapshot_v1.managed_openai_a14_review_binding,snapshot_v1.customer_strategy_manifest_a14_plan,snapshot_v1.a14_hold_binding,snapshot_v1.role_attempt_grant,snapshot_v1.production_provider_approval,snapshot_v1.deepseek_approval,snapshot_v1.queue_job,snapshot_v1.role_attempt IN ACCESS EXCLUSIVE MODE;
DO $p$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest A14 derivation rollback full visibility required';END IF;IF EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_a14_review_binding) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan) THEN RAISE EXCEPTION 'manifest A14 derivation evidence exists';END IF;END $p$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a14_attempt_fence ON snapshot_v1.role_attempt;
DROP TRIGGER manifest_a14_claim_fence ON snapshot_v1.queue_job;
DROP TRIGGER manifest_a14_derive_at_hold ON snapshot_v1.a14_hold_binding;
DROP FUNCTION snapshot_v1.manifest_a14_attempt_fence();
DROP FUNCTION snapshot_v1.manifest_a14_claim_fence();
DROP FUNCTION snapshot_v1.manifest_a14_derive_at_hold();
DROP FUNCTION snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text);
DROP FUNCTION snapshot_v1.manifest_a14_runtime_form2_current(text,text,text,bigint,text);
DROP FUNCTION snapshot_v1.manifest_a14_derivation_seams();
DROP FUNCTION snapshot_v1.manifest_a14_derivation_pins();
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['role_attempt_grant','production_provider_approval'] LOOP EXECUTE format('DROP POLICY manifest_a14_derived_insert ON snapshot_v1.%I',tab);END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit','customer_strategy_manifest_a14_prepared'] LOOP EXECUTE format('DROP POLICY manifest_a14_runtime_read ON snapshot_v1.%I',tab);END LOOP;
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof'] LOOP EXECUTE format('DROP POLICY manifest_a14_runtime_form2_read ON snapshot_v1.%I',tab);END LOOP;
END $p$;
DROP POLICY manifest_a14_runtime_principal_lock ON snapshot_v1.customer_strategy_principal;
DROP POLICY manifest_a14_runtime_credential_read ON snapshot_v1.ga4_live_credential;
DROP POLICY manifest_a14_runtime_credential_lock ON snapshot_v1.ga4_live_credential;
COMMIT;
