-- Rollback refuses all populated authority, bindings and admission receipts; preserve evidence. Installer must have visibility.
BEGIN;
LOCK TABLE snapshot_v1.customer_strategy_manifest,snapshot_v1.customer_strategy_manifest_gate_binding,snapshot_v1.customer_strategy_manifest_used,snapshot_v1.customer_strategy_manifest_revoked IN ACCESS EXCLUSIVE MODE;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'manifest rollback needs full evidence visibility'; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_gate_binding)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked)
 THEN RAISE EXCEPTION 'customer strategy manifest evidence exists'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP FUNCTION snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint);
DROP FUNCTION snapshot_v1.revoke_customer_strategy_manifest(text,text);
DROP FUNCTION snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb);
DROP FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint);
DROP FUNCTION snapshot_v1.customer_strategy_manifest_map_exact(text,text,text);
DROP TABLE snapshot_v1.customer_strategy_manifest_used,snapshot_v1.customer_strategy_manifest_revoked,snapshot_v1.customer_strategy_manifest_gate_binding,snapshot_v1.customer_strategy_manifest;
DO $rls$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','customer_strategy_limit','queue_job'] LOOP
 EXECUTE format('DROP POLICY manifest_scope_read ON snapshot_v1.%I',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_api_vault','deepseek_vault'] LOOP
 EXECUTE format('DROP POLICY manifest_current_key ON snapshot_v1.%I',tab);
 EXECUTE format('DROP POLICY manifest_current_key_lock ON snapshot_v1.%I',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job'] LOOP
 EXECUTE format('DROP POLICY manifest_scope_lock ON snapshot_v1.%I',tab);
 END LOOP;
END $rls$;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_manifest_gate;
COMMIT;
