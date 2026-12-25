-- Review rollback refuses any approved/offboarded history. Never reactivate a membership.
BEGIN;
LOCK TABLE snapshot_v1.customer_offboard_approval,snapshot_v1.customer_offboard_audit IN ACCESS EXCLUSIVE MODE;
DO $rollback$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_offboard_approval) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_offboard_audit) THEN RAISE EXCEPTION 'offboarding history retained'; END IF;
END $rollback$;
DROP FUNCTION snapshot_v1.offboard_approved_customer(bytea,text,text);
DROP POLICY offboard_member_update_scope ON snapshot_v1.membership;
DROP POLICY offboard_member_update ON snapshot_v1.membership;
DROP POLICY offboard_member_read ON snapshot_v1.membership;
DROP TABLE snapshot_v1.customer_offboard_audit,snapshot_v1.customer_offboard_approval;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_offboard_approver,customer_offboard_runtime,customer_offboard_auditor;
COMMIT;
