-- Refuse rollback of committed witness history. Gate must be removed first.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SELECT pg_advisory_xact_lock(726485108::bigint);
SELECT pg_advisory_xact_lock(726485109::bigint);
ALTER TABLE gm_raw_live_v1.source_row NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_live_v1.registration NO FORCE ROW LEVEL SECURITY;
DO $f$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid IN ('gm_raw_live_v1.source_row'::regclass,'gm_raw_live_v1.registration'::regclass) AND NOT t.tgisinternal AND (left(t.tgname,15)='a_recovery_gate' OR t.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()'))) THEN RAISE EXCEPTION 'reverse raw live witness recovery gate first';END IF;
 IF EXISTS(SELECT 1 FROM gm_raw_live_v1.source_row) OR EXISTS(SELECT 1 FROM gm_raw_live_v1.registration) THEN RAISE EXCEPTION 'nonempty raw live witness history';END IF;
END;$f$;
DO $pol$ DECLARE t text;BEGIN
 FOREACH t IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','customer_strategy_limit','customer_strategy_run_policy','customer_strategy_run','customer_strategy_run_job','deepseek_vault','deepseek_execution_configuration'] LOOP
 EXECUTE format('DROP POLICY gm_raw_live_read ON snapshot_v1.%I',t);
 EXECUTE format('DROP POLICY gm_raw_live_lock ON snapshot_v1.%I',t);
 END LOOP;
END;$pol$;
DROP POLICY gm_raw_live_manifest_read ON snapshot_v1.customer_strategy_manifest;
DROP POLICY gm_raw_live_manifest_lock ON snapshot_v1.customer_strategy_manifest;
DROP POLICY gm_raw_live_manifest_revoke_read ON snapshot_v1.customer_strategy_manifest_revoked;
DROP POLICY gm_raw_live_custody_read ON gm_custody_v1.enrollment;
DROP POLICY gm_raw_live_custody_decision_read ON gm_custody_v1.decision;
DROP POLICY gm_raw_live_credential_read ON snapshot_v1.ga4_live_credential;
DROP POLICY gm_raw_live_source_read ON gm_full_witness_v1.source_row;
DROP POLICY live_read ON gm_raw_purpose_v1.enrollment;
DROP POLICY live_lock ON gm_raw_purpose_v1.enrollment;
DROP POLICY live_read ON gm_raw_purpose_v1.decision;
DROP FUNCTION gm_raw_live_v1.observe_custody(text),gm_raw_live_v1.binding_matches(text,text,text,bigint,bigint,bigint),gm_raw_live_v1.custody_ready(text),gm_raw_live_v1.custody_finish(text),gm_raw_live_v1.custody_current(text),gm_raw_live_v1.custody_begin(text),gm_raw_live_v1.custody_locked(text,boolean),gm_raw_live_v1.register(text),gm_raw_live_v1.source_current(text),gm_raw_live_v1.publish(text);
DROP FUNCTION gm_raw_live_v1.live_source(gm_raw_live_v1.source_row),gm_raw_live_v1.marker_exact(gm_raw_purpose_v1.enrollment,gm_raw_live_v1.source_row),gm_raw_live_v1.managed_locked(gm_raw_purpose_v1.enrollment),gm_raw_live_v1.scope_locked(text),gm_raw_live_v1.role_exact(name);
DROP TABLE gm_raw_live_v1.registration;
DROP TABLE gm_raw_live_v1.source_row;
DROP SCHEMA gm_raw_live_v1 RESTRICT;
RESET ROLE;
COMMIT;
