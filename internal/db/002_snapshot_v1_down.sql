-- Extracted unchanged from D04 f6c97f30ba2b3aae88c04cb6f768026abe904fe5:internal/auth/W07.md (Down)
BEGIN;
DROP TABLE snapshot_v1.outbox, snapshot_v1.reservation;
DROP TABLE snapshot_v1.budget;
DROP TABLE snapshot_v1.snapshot, snapshot_v1.read_grant;
DROP TABLE snapshot_v1.source, snapshot_v1.membership;
DROP TABLE snapshot_v1.tenant;
DROP DOMAIN snapshot_v1.label;
DROP SCHEMA snapshot_v1;
COMMIT;
