-- W07 first foundation slice. Execute as a separate migration owner.
BEGIN;
CREATE SCHEMA smarton;
CREATE TABLE smarton.tenants (
    tenant_id text PRIMARY KEY CHECK (tenant_id <> ''),
    active boolean NOT NULL DEFAULT true
);
CREATE TABLE smarton.memberships (
    tenant_id text NOT NULL REFERENCES smarton.tenants(tenant_id),
    principal_id text NOT NULL CHECK (principal_id <> ''),
    role text NOT NULL CHECK (role IN ('viewer', 'operator', 'owner')),
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, principal_id)
);
CREATE TABLE smarton.sources (
    tenant_id text NOT NULL REFERENCES smarton.tenants(tenant_id),
    source_id text NOT NULL CHECK (source_id <> ''),
    verified boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, source_id)
);
CREATE TABLE smarton.grants (
    tenant_id text NOT NULL,
    principal_id text NOT NULL,
    source_id text NOT NULL,
    scope text NOT NULL CHECK (scope IN ('snapshot:read')),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, principal_id, source_id, scope),
    FOREIGN KEY (tenant_id, principal_id) REFERENCES smarton.memberships(tenant_id, principal_id),
    FOREIGN KEY (tenant_id, source_id) REFERENCES smarton.sources(tenant_id, source_id)
);
CREATE TABLE smarton.snapshots (
    tenant_id text NOT NULL,
    source_id text NOT NULL,
    snapshot_name text NOT NULL CHECK (snapshot_name <> ''),
    version bigint NOT NULL CHECK (version > 0),
    valid_until timestamptz NOT NULL,
    total bigint NOT NULL,
    PRIMARY KEY (tenant_id, snapshot_name, version),
    FOREIGN KEY (tenant_id, source_id) REFERENCES smarton.sources(tenant_id, source_id)
);
-- Provision smarton_app independently, never as owner, superuser or BYPASSRLS.
-- Transaction-scoped identity is supplied by trusted server authentication only.
DO $$ DECLARE tbl text; BEGIN
    FOREACH tbl IN ARRAY ARRAY['tenants','memberships','sources','grants','snapshots'] LOOP
        EXECUTE format('ALTER TABLE smarton.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE smarton.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('CREATE POLICY tenant_scope ON smarton.%I FOR SELECT TO smarton_app USING (tenant_id = nullif(current_setting(''smarton.tenant_id'', true), ''''))', tbl);
    END LOOP;
END $$;
GRANT USAGE ON SCHEMA smarton TO smarton_app;
-- Only snapshot reads are exposed to the runtime. Authorization is independently enforced below.
GRANT SELECT ON smarton.tenants, smarton.memberships, smarton.sources, smarton.grants, smarton.snapshots TO smarton_app;
-- Restrict principal/grant metadata to the current principal within that tenant.
CREATE POLICY own_membership ON smarton.memberships AS RESTRICTIVE FOR SELECT TO smarton_app
USING (principal_id = nullif(current_setting('smarton.principal_id', true), ''));
CREATE POLICY own_grants ON smarton.grants AS RESTRICTIVE FOR SELECT TO smarton_app
USING (principal_id = nullif(current_setting('smarton.principal_id', true), ''));
-- Restrictive snapshot gate composes with tenant policy. No session identity -> no rows.
CREATE POLICY active_snapshot ON smarton.snapshots AS RESTRICTIVE FOR SELECT TO smarton_app USING (
    valid_until > statement_timestamp()
    AND EXISTS (SELECT 1 FROM smarton.tenants t WHERE t.tenant_id = snapshots.tenant_id AND t.active)
    AND EXISTS (SELECT 1 FROM smarton.sources s WHERE s.tenant_id = snapshots.tenant_id AND s.source_id = snapshots.source_id AND s.verified)
    AND EXISTS (SELECT 1 FROM smarton.memberships m JOIN smarton.grants g USING (tenant_id, principal_id)
        WHERE m.tenant_id = snapshots.tenant_id AND m.principal_id = nullif(current_setting('smarton.principal_id', true), '')
          AND m.active AND g.source_id = snapshots.source_id AND g.scope = 'snapshot:read'
          AND g.revoked_at IS NULL AND g.expires_at > statement_timestamp())
);
COMMIT;
