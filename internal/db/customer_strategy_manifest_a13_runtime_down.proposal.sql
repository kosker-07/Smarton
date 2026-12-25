-- Offline maintenance only: preserve existing approvals and every financial/attempt decision.
BEGIN;
SET LOCAL row_security=off;
LOCK TABLE snapshot_v1.customer_strategy_manifest_a13_binding,snapshot_v1.customer_strategy_manifest_a13_plan,snapshot_v1.customer_strategy_manifest_a13_prepared,snapshot_v1.customer_strategy_manifest_used,snapshot_v1.a13_hold_approval,snapshot_v1.a13_hold_binding,snapshot_v1.role_attempt_grant,snapshot_v1.production_provider_approval,snapshot_v1.deepseek_approval,snapshot_v1.queue_job,snapshot_v1.role_attempt,snapshot_v1.production_dispatch IN ACCESS EXCLUSIVE MODE;
DO $guard$ BEGIN
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_binding) OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_plan) OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_a13_prepared) THEN RAISE EXCEPTION 'A13 runtime decisions exist'; END IF;
END $guard$;
SET LOCAL ROLE snapshot_owner;SET LOCAL row_security=on;SET LOCAL search_path=pg_catalog,pg_temp;
DROP TRIGGER manifest_a13_claim_fence ON snapshot_v1.queue_job;
DROP TRIGGER manifest_a13_attempt_fence ON snapshot_v1.role_attempt;
DROP FUNCTION snapshot_v1.manifest_a13_claim_fence();
DROP FUNCTION snapshot_v1.manifest_a13_attempt_fence();
DROP FUNCTION snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text);
DROP FUNCTION snapshot_v1.manifest_a13_runtime_seams();
DROP FUNCTION snapshot_v1.manifest_a13_runtime_source_proof(text,text,text,snapshot_v1.role_attempt_grant);
DROP FUNCTION snapshot_v1.manifest_a13_runtime_pins();
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_manifest_a13_binding','customer_strategy_manifest_a13_prepared'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_runtime_read ON snapshot_v1.%I',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof'] LOOP
 EXECUTE format('DROP POLICY manifest_a13_runtime_form2_read ON snapshot_v1.%I',tab);
 END LOOP;
END $p$;
DROP POLICY manifest_a13_runtime_principal_lock ON snapshot_v1.customer_strategy_principal;
DROP POLICY manifest_a13_runtime_credential_read ON snapshot_v1.ga4_live_credential;
DROP POLICY manifest_a13_runtime_credential_lock ON snapshot_v1.ga4_live_credential;
COMMIT;
