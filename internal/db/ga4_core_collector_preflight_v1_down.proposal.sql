-- Only an empty, not-yet-enrolled isolated candidate may be removed.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- snapshot_owner RLS sees all rows as a login; require that exact identity.
DO $p$ BEGIN IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'core preflight rollback requires schema owner login'; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_preflight_scope) OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_core_preflight_review) THEN RAISE EXCEPTION 'core preflight evidence exists'; END IF; END $p$;
DROP FUNCTION snapshot_v1.ga4_core_preflight_status(bytea,bigint),snapshot_v1.ga4_core_revoke_review(bytea,bigint),snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz);
DROP FUNCTION snapshot_v1.ga4_core_preflight_current(snapshot_v1.ga4_core_preflight_scope),snapshot_v1.ga4_core_preflight_bound(bytea),snapshot_v1.ga4_core_preflight_acl(),snapshot_v1.ga4_core_peer_sha256();
DROP POLICY ga4_core_preflight_read ON snapshot_v1.membership;
DROP POLICY ga4_core_preflight_lock ON snapshot_v1.membership;
DROP POLICY ga4_core_preflight_read ON snapshot_v1.connector_grant;
DROP POLICY ga4_core_preflight_lock ON snapshot_v1.connector_grant;
DROP POLICY ga4_core_preflight_read ON snapshot_v1.ga4_live_binding;
DROP POLICY ga4_core_preflight_lock ON snapshot_v1.ga4_live_binding;
DROP POLICY ga4_core_preflight_read ON snapshot_v1.ga4_live_credential;
DROP TABLE snapshot_v1.ga4_core_preflight_review,snapshot_v1.ga4_core_preflight_scope;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM ga4_core_preflight_reader,ga4_core_consent_reviewer;
COMMIT;
