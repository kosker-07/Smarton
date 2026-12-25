BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $guard$ BEGIN
 IF current_user<>session_user OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper) THEN RAISE EXCEPTION 'execution rollback requires isolated installer';END IF;
END $guard$;
LOCK TABLE snapshot_v1.ga4_core_execution_peers,snapshot_v1.ga4_core_execution_run,snapshot_v1.ga4_core_execution_audit IN ACCESS EXCLUSIVE MODE;
DO $p$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_execution_peers) OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_execution_run) OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_execution_audit) THEN RAISE EXCEPTION 'execution history retained'; END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;
DROP FUNCTION snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea);
DROP FUNCTION snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint);
DROP FUNCTION snapshot_v1.ga4_core_execution_payload(bytea,bytea,date,bigint,bigint,bytea,bytea,bigint);
DROP FUNCTION snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea);
DROP FUNCTION snapshot_v1.ga4_core_execution_bound(bytea,bytea,bytea);
DROP FUNCTION snapshot_v1.ga4_core_execution_peer();
DROP POLICY core_exec_read ON snapshot_v1.ga4_core_consent_enrollment;
DROP POLICY core_exec_read ON snapshot_v1.ga4_core_consent_challenge;
DROP POLICY core_exec_scope_read ON snapshot_v1.ga4_core_preflight_scope;
DROP POLICY core_exec_review_read ON snapshot_v1.ga4_core_preflight_review;
DO $p$ DECLARE target text;BEGIN
 FOREACH target IN ARRAY ARRAY['membership','connector_grant','ga4_live_binding','ga4_live_credential'] LOOP
  EXECUTE format('DROP POLICY core_exec_scope_read ON snapshot_v1.%I',target);
  IF target<>'ga4_live_credential' THEN EXECUTE format('DROP POLICY core_exec_scope_lock ON snapshot_v1.%I',target);END IF;
 END LOOP;
END $p$;
DROP TABLE snapshot_v1.ga4_core_execution_audit,snapshot_v1.ga4_core_execution_run,snapshot_v1.ga4_core_execution_peers;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM ga4_core_execution_source,ga4_core_execution_audit;
GRANT EXECUTE ON FUNCTION snapshot_v1.ga4_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text),snapshot_v1.ga4_credential_allowed(text,text,text,bigint,bigint,bytea,bytea,bigint),snapshot_v1.ga4_append_proven(text,text,text,bigint,bigint,bytea,text,text,text,bytea,bytea,date,bigint,bigint,bytea,bigint,bytea,bytea,bigint) TO ga4_observation_writer;
COMMIT;
