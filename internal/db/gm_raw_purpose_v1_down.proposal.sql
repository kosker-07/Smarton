-- Empty rollback only. Refuse to erase any independent purpose record or decision.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SELECT pg_advisory_xact_lock(726485108::bigint);
SELECT pg_advisory_xact_lock(726485109::bigint);
ALTER TABLE gm_raw_purpose_v1.enrollment NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_purpose_v1.decision NO FORCE ROW LEVEL SECURITY;
DO $f$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid IN ('gm_raw_purpose_v1.enrollment'::regclass,'gm_raw_purpose_v1.decision'::regclass) AND NOT t.tgisinternal AND (left(t.tgname,15)='a_recovery_gate' OR t.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()'))) THEN RAISE EXCEPTION 'reverse independent raw purpose recovery gate first';END IF;
 IF EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment) OR EXISTS(SELECT 1 FROM gm_raw_purpose_v1.decision) THEN RAISE EXCEPTION 'nonempty independent raw purpose history'; END IF;
END;$f$;
DO $p$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','customer_strategy_limit','customer_strategy_run_policy','customer_strategy_run','customer_strategy_run_job','deepseek_vault','deepseek_execution_configuration'] LOOP
 EXECUTE format('DROP POLICY gm_raw_current_read ON snapshot_v1.%I',t);
 END LOOP;
END;$p$;
DROP POLICY gm_raw_manifest_read ON snapshot_v1.customer_strategy_manifest;
DROP POLICY gm_raw_manifest_revoke_read ON snapshot_v1.customer_strategy_manifest_revoked;
DROP POLICY gm_raw_custody_read ON gm_custody_v1.enrollment;
DROP POLICY gm_raw_custody_decision_read ON gm_custody_v1.decision;
DROP FUNCTION gm_raw_purpose_v1.decide(text,text);
DROP FUNCTION gm_raw_purpose_v1.role_exact(name);
DROP FUNCTION gm_raw_purpose_v1.scope_matches(gm_raw_purpose_v1.enrollment);
DROP FUNCTION gm_raw_purpose_v1.record_approved(gm_raw_purpose_v1.enrollment);
DROP FUNCTION gm_raw_purpose_v1.record_sha(gm_raw_purpose_v1.enrollment);
DROP TABLE gm_raw_purpose_v1.decision;
DROP TABLE gm_raw_purpose_v1.enrollment;
DROP SCHEMA gm_raw_purpose_v1 RESTRICT;
RESET ROLE;
COMMIT;
