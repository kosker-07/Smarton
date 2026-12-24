-- Route controlled revocations through a dedicated, non-BYPASSRLS role.
-- The login is provisioned separately by the authorized operator.
BEGIN;
LOCK TABLE snapshot_v1.membership, snapshot_v1.read_grant IN SHARE ROW EXCLUSIVE MODE;
GRANT USAGE ON SCHEMA snapshot_v1 TO snapshot_revoke;
GRANT SELECT (tenant_id, subject, active), UPDATE (active)
    ON snapshot_v1.membership TO snapshot_revoke;
GRANT SELECT (tenant_id, subject, source_ref, active), UPDATE (active)
    ON snapshot_v1.read_grant TO snapshot_revoke;
CREATE POLICY revoke_membership_read ON snapshot_v1.membership
    FOR SELECT TO snapshot_revoke
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''));
CREATE POLICY revoke_membership_write ON snapshot_v1.membership
    FOR UPDATE TO snapshot_revoke
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), '') AND active)
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), '') AND NOT active);
CREATE POLICY revoke_grant_read ON snapshot_v1.read_grant
    FOR SELECT TO snapshot_revoke
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''));
CREATE POLICY revoke_grant_write ON snapshot_v1.read_grant
    FOR UPDATE TO snapshot_revoke
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), '') AND active)
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), '') AND NOT active);
COMMIT;
