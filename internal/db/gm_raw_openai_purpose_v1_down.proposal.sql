-- Refuse any rollback with independent approval history.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolsuper) THEN RAISE EXCEPTION 'review rollback requires isolated administrator';END IF;
 IF EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment) OR EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.decision) THEN RAISE EXCEPTION 'nonempty independent OpenAI raw purpose history';END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;
DROP TRIGGER zz_gm_managed_openai_hold_stopped ON snapshot_v1.gm_hold_binding;
DROP TRIGGER zz_gm_managed_openai_hold_stopped ON snapshot_v1.gm_hold_approval;
DROP FUNCTION snapshot_v1.gm_managed_openai_hold_stopped();
DROP POLICY gm_managed_openai_hold_scope ON snapshot_v1.customer_strategy_manifest;
DROP POLICY gm_openai_raw_projector_custody_decision ON gm_custody_v1.decision;
DROP POLICY gm_openai_raw_projector_custody ON gm_custody_v1.enrollment;
DROP POLICY gm_openai_raw_custody_read ON gm_custody_v1.enrollment;
DROP POLICY gm_openai_raw_custody_decision_read ON gm_custody_v1.decision;
DROP POLICY gm_openai_raw_manifest_read ON snapshot_v1.customer_strategy_manifest;
DROP POLICY gm_openai_raw_manifest_revoke_read ON snapshot_v1.customer_strategy_manifest_revoked;
DO $p$ DECLARE t text;BEGIN
 FOREACH t IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','customer_strategy_limit','customer_strategy_run_policy','customer_strategy_run','customer_strategy_run_job','customer_api_vault','managed_openai_review_binding','managed_openai_review_configuration','managed_openai_review_config_revoked','customer_strategy_end'] LOOP
  EXECUTE format('DROP POLICY gm_openai_raw_current_read ON snapshot_v1.%I',t);
 END LOOP;
END $p$;
DROP POLICY raw_projector_decisions ON gm_raw_openai_purpose_v1.decision;
DROP POLICY raw_projector_read ON gm_raw_openai_purpose_v1.enrollment;
DROP FUNCTION gm_raw_openai_purpose_v1.hold_precondition();
DROP FUNCTION gm_raw_openai_purpose_v1.decide(text,text);
DROP FUNCTION gm_raw_openai_purpose_v1.scope_matches(gm_raw_openai_purpose_v1.enrollment);
DROP FUNCTION gm_raw_openai_purpose_v1.record_approved(gm_raw_openai_purpose_v1.enrollment);
DROP FUNCTION gm_raw_openai_purpose_v1.record_sha(gm_raw_openai_purpose_v1.enrollment);
DROP FUNCTION gm_raw_openai_purpose_v1.plan_pinned();
DROP FUNCTION gm_raw_openai_purpose_v1.role_exact(name);
DROP TABLE gm_raw_openai_purpose_v1.decision;
DROP TABLE gm_raw_openai_purpose_v1.enrollment;
DROP SCHEMA gm_raw_openai_purpose_v1;
COMMIT;
