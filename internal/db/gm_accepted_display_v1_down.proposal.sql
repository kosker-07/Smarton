-- Takes the separate display away; the original reader works as before. It refuses while display decisions are recorded.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.gm_accepted_display') IS NULL THEN RAISE EXCEPTION 'accepted display is not installed';END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='gm_display_approver') THEN RAISE EXCEPTION 'display approver still connected';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
LOCK TABLE snapshot_v1.gm_accepted_display,snapshot_v1.gm_display_principal IN ACCESS EXCLUSIVE MODE;
-- Row security hides the rows from their owner too; it is lifted inside this transaction only.
ALTER TABLE snapshot_v1.gm_accepted_display NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.gm_display_principal NO FORCE ROW LEVEL SECURITY;
DO $kept$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.gm_accepted_display) THEN RAISE EXCEPTION 'display decisions are recorded';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.gm_display_principal) THEN RAISE EXCEPTION 'display principal is enrolled';END IF;
END $kept$;
DROP FUNCTION snapshot_v1.read_gm_accepted_draft_v1(bytea);
DROP FUNCTION snapshot_v1.gm_shown_receipts_current(text,text,text,bigint,text,text);
DROP FUNCTION snapshot_v1.gm_shown_source_rows(text,text,text,bigint,text);
DROP FUNCTION snapshot_v1.gm_shown_handoff_status(text,text,text,text);
DROP FUNCTION snapshot_v1.gm_shown_handoff_current(text,text,text,text);
DROP FUNCTION snapshot_v1.gm_shown_a02_a14_current(text,text,text,bigint,text,text);
DROP FUNCTION snapshot_v1.gm_shown_a02_a14_rows(text,text,text,bigint,text,text);
DROP FUNCTION snapshot_v1.gm_shown_a14_current(text,text,text,text,bigint,text,bigint,text);
DROP FUNCTION snapshot_v1.gm_shown_a14_rows(text,text,text,text,bigint,text,bigint,text);
DROP FUNCTION snapshot_v1.gm_shown_a14_aggregate(text,text,text,bigint);
DROP FUNCTION snapshot_v1.gm_shown_admitted(text,text,text,bigint);
DROP FUNCTION snapshot_v1.gm_shown_current(text,text,text,bigint,text,text);
DROP FUNCTION snapshot_v1.gm_shown_rules_unchanged();
DROP FUNCTION snapshot_v1.approve_gm_display(text,text,text,bigint,text,text,text,timestamptz);
DROP FUNCTION snapshot_v1.revoke_gm_display(text,text,text,bigint,text);
DROP TABLE snapshot_v1.gm_accepted_display;
DROP TABLE snapshot_v1.gm_display_principal;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_job','queue_grant','artifact_receipt','gm_customer_draft_projection'] LOOP
  EXECUTE format('DROP POLICY gm_display_approve_read ON snapshot_v1.%I',tab);
 END LOOP;
END $pol$;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM gm_display_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_customer_draft(bytea) TO gm_customer_draft_reader;
COMMIT;
