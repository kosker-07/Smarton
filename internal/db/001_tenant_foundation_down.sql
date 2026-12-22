-- Destructive revert ONLY in disposable CI. Never run on a customer DB.
BEGIN;
DROP TABLE smarton.snapshots, smarton.grants, smarton.sources, smarton.memberships, smarton.tenants;
DROP SCHEMA smarton;
COMMIT;
