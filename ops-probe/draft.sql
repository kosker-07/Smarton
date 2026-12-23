-- D04 MVP-D04-06 draft: tenant-scoped versioned profile store (UNNUMBERED).
-- Canonical migration number is assigned by D02; do not reference as 019 or
-- add to the canonical 014-018 sequence before D02 assigns it.
-- Apply on a disposable synthetic database only; product, brand, market,
-- price and goal profiles, no credential fields and no child PII.

BEGIN;
CREATE SCHEMA profile_v1;
REVOKE ALL ON SCHEMA profile_v1 FROM PUBLIC;
SET LOCAL search_path = pg_catalog, profile_v1;
CREATE DOMAIN profile_v1.label AS text COLLATE "C" CHECK (VALUE ~ '[^[:space:]]');
CREATE TABLE profile_v1.tenant (
    tenant_id label PRIMARY KEY
);
CREATE TABLE profile_v1.profile (
    tenant_id label REFERENCES tenant (tenant_id),
    kind label CHECK (kind IN ('product','brand','market','price','goal')),
    version bigint NOT NULL
        CHECK (version BETWEEN 1 AND 9999999999999999999 AND version = trunc(version)),
    source_key label NOT NULL,
    payload jsonb NOT NULL,
    valid_until bigint NOT NULL,
    updated_at bigint NOT NULL,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, kind, version),
    UNIQUE (tenant_id, kind, source_key)
);
-- RLS tenant boundary via session-level GUC, forced for all roles including owner.
ALTER TABLE profile_v1.profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE profile_v1.profile FORCE ROW LEVEL SECURITY;
CREATE POLICY profile_tenant_boundary ON profile_v1.profile
    USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''));
REVOKE ALL ON ALL TABLES IN SCHEMA profile_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA profile_v1 TO profile_reader, profile_seed;
GRANT SELECT ON profile_v1.profile TO profile_reader;
GRANT INSERT ON profile_v1.profile TO profile_seed;
COMMIT;

-- Down · disposable fixture database only.
BEGIN;
DROP TABLE profile_v1.profile;
DROP TABLE profile_v1.tenant;
DROP DOMAIN profile_v1.label;
DROP SCHEMA profile_v1;
COMMIT;
