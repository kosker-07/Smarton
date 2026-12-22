-- Remove permissions without deleting customer records or undoing revocations.
BEGIN;
DROP POLICY revoke_membership_read ON snapshot_v1.membership;
DROP POLICY revoke_membership_write ON snapshot_v1.membership;
DROP POLICY revoke_grant_read ON snapshot_v1.read_grant;
DROP POLICY revoke_grant_write ON snapshot_v1.read_grant;
REVOKE SELECT (tenant_id, subject, active), UPDATE (active)
    ON snapshot_v1.membership FROM snapshot_revoke;
REVOKE SELECT (tenant_id, subject, source_ref, active), UPDATE (active)
    ON snapshot_v1.read_grant FROM snapshot_revoke;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM snapshot_revoke;
COMMIT;
