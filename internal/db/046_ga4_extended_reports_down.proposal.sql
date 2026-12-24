-- Takes 046_ga4_extended_reports back. Refused as soon as one report exists: evidence is never deleted.
-- Restores every function and right exactly as before 046: no ga4_report_* tables, no ext_* policies,
-- no ga4_ext_* functions, no read_customer_ga4_report, no grants to ga4_report_*.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,snapshot_v1;
LOCK TABLE snapshot_v1.ga4_report_approval,snapshot_v1.ga4_report_revocation,snapshot_v1.ga4_report_receipt IN ACCESS EXCLUSIVE MODE;
-- Forced row security would hide the rows from the owner and make this check pass.
ALTER TABLE snapshot_v1.ga4_report_approval NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_report_revocation NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.ga4_report_receipt NO FORCE ROW LEVEL SECURITY;
DO $check$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.ga4_report_approval)
  OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_report_revocation)
  OR EXISTS(SELECT 1 FROM snapshot_v1.ga4_report_receipt) THEN
  RAISE EXCEPTION 'GA4 report evidence exists';
 END IF;
END $check$;
-- The rights on the functions go with them.
DROP FUNCTION snapshot_v1.read_customer_ga4_report(bytea,text);
DROP FUNCTION snapshot_v1.ga4_ext_append(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea);
DROP FUNCTION snapshot_v1.ga4_ext_payload_ok(text,bytea,date);
DROP FUNCTION snapshot_v1.ga4_ext_request_hash(text,text,text,date,date);
DROP FUNCTION snapshot_v1.ga4_ext_authority(text,text,text,text);
DROP FUNCTION snapshot_v1.ga4_ext_revoke(text,text,text,text,bigint);
DROP FUNCTION snapshot_v1.ga4_ext_approve(text,text,text,text,bigint,bigint,bigint,bytea,bytea,bigint,boolean);
DROP FUNCTION snapshot_v1.ga4_ext_current(text,text,text,text);
DROP FUNCTION snapshot_v1.ga4_ext_base(text,text,text);
REVOKE USAGE ON SCHEMA snapshot_v1 FROM ga4_report_approver,ga4_report_writer,ga4_report_reader;
DROP POLICY ext_customer_session_lock ON snapshot_v1.customer_session;
DROP POLICY ext_customer_session_read ON snapshot_v1.customer_session;
DROP POLICY ext_report_source_lock ON snapshot_v1.ga4_live_binding;
DROP POLICY ext_report_source_read ON snapshot_v1.ga4_live_binding;
DROP POLICY ext_report_source_lock ON snapshot_v1.connector_grant;
DROP POLICY ext_report_source_read ON snapshot_v1.connector_grant;
DROP POLICY ext_report_source_lock ON snapshot_v1.membership;
DROP POLICY ext_report_source_read ON snapshot_v1.membership;
DROP TABLE snapshot_v1.ga4_report_receipt;
DROP TABLE snapshot_v1.ga4_report_revocation;
DROP TABLE snapshot_v1.ga4_report_approval;
COMMIT;
