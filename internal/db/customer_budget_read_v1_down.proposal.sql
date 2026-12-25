-- Roll back only an empty proposal. The control-plane maintenance caller must
-- have an unrestricted view, otherwise row_security=off rejects inspection.
BEGIN;
SET LOCAL row_security=off;
LOCK TABLE snapshot_v1.customer_budget_read_approval IN ACCESS EXCLUSIVE MODE;
DO $guard$ BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_budget_read_approval) THEN
 RAISE EXCEPTION 'customer budget approvals are enrolled';
 END IF;
END $guard$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL row_security=on;
SET LOCAL search_path=pg_catalog,pg_temp;
DROP FUNCTION snapshot_v1.read_customer_budget(bytea);
DROP POLICY cb_allocation_read ON snapshot_v1.tenant_model_allocation;
DROP POLICY cb_owner_lock ON snapshot_v1.owner_monthly_spend_policy;
DROP POLICY cb_owner_read ON snapshot_v1.owner_monthly_spend_policy;
DROP POLICY cb_member_lock ON snapshot_v1.membership;
DROP POLICY cb_member_read ON snapshot_v1.membership;
DROP POLICY cb_member_enroll ON snapshot_v1.membership;
DROP POLICY cb_session_lock ON snapshot_v1.customer_session;
DROP POLICY cb_session_read ON snapshot_v1.customer_session;
DROP TABLE snapshot_v1.customer_budget_read_approval;
-- Up rejected any previous schema usage; withdraw only our dedicated grant.
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_budget_reader;
COMMIT;
