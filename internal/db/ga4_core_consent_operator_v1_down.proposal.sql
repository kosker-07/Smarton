-- Empty, independently reviewed local rollback only; populated evidence is retained.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$
BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_consent_enrollment) OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_consent_challenge)
 THEN RAISE EXCEPTION 'populated consent evidence retained'; END IF;
END $p$;
DROP FUNCTION snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea);
DROP FUNCTION snapshot_v1.ga4_core_consent_bound(bytea);
DROP FUNCTION snapshot_v1.ga4_core_consent_acl();
DROP FUNCTION snapshot_v1.ga4_core_consent_peer();
DROP POLICY core_consent_scope_read ON snapshot_v1.ga4_core_preflight_scope;
DROP POLICY core_consent_review_read ON snapshot_v1.ga4_core_preflight_review;
DO $p$
DECLARE target text;
BEGIN
 FOREACH target IN ARRAY ARRAY['membership','connector_grant','ga4_live_binding','ga4_live_credential'] LOOP
  EXECUTE format('DROP POLICY ga4_core_consent_read ON snapshot_v1.%I',target);
  IF target<>'ga4_live_credential' THEN EXECUTE format('DROP POLICY ga4_core_consent_lock ON snapshot_v1.%I',target); END IF;
 END LOOP;
END $p$;
DROP TABLE snapshot_v1.ga4_core_consent_challenge;
DROP TABLE snapshot_v1.ga4_core_consent_enrollment;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM ga4_core_consent_operator;
COMMIT;
