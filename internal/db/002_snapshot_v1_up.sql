-- Extracted unchanged from D04 f6c97f30ba2b3aae88c04cb6f768026abe904fe5:internal/auth/W07.md (Up)
BEGIN;
CREATE SCHEMA snapshot_v1;
REVOKE ALL ON SCHEMA snapshot_v1 FROM PUBLIC;
SET LOCAL search_path = pg_catalog, snapshot_v1;
CREATE DOMAIN snapshot_v1.label AS text COLLATE "C" CHECK (VALUE ~ '[^[:space:]]');
CREATE TABLE snapshot_v1.tenant (
    tenant_id label PRIMARY KEY
);
CREATE TABLE snapshot_v1.membership (
    tenant_id label REFERENCES tenant (tenant_id), subject label,
    member_role label NOT NULL, active boolean NOT NULL,
    PRIMARY KEY (tenant_id, subject)
);
CREATE TABLE snapshot_v1.source (
    tenant_id label REFERENCES tenant (tenant_id), source_ref label,
    state label NOT NULL,
    PRIMARY KEY (tenant_id, source_ref)
);
CREATE TABLE snapshot_v1.read_grant (
    tenant_id label, subject label, source_ref label,
    scopes text[] NOT NULL CHECK (scopes = ARRAY['snapshot:read']),
    active boolean NOT NULL, expires_at bigint NOT NULL,
    PRIMARY KEY (tenant_id, subject, source_ref),
    FOREIGN KEY (tenant_id, subject) REFERENCES membership (tenant_id, subject),
    FOREIGN KEY (tenant_id, source_ref) REFERENCES source (tenant_id, source_ref)
);
CREATE TABLE snapshot_v1.snapshot (
    tenant_id label, name label CHECK (name !~ '[/?]'),
    version numeric CHECK (version BETWEEN 1 AND 9999999999999999999
                           AND version = trunc(version)),
    source_ref label NOT NULL, valid_until bigint NOT NULL, total bigint NOT NULL,
    PRIMARY KEY (tenant_id, name, version),
    FOREIGN KEY (tenant_id, source_ref) REFERENCES source (tenant_id, source_ref)
);
CREATE TABLE snapshot_v1.budget (
    tenant_id label REFERENCES tenant (tenant_id),
    kind label CHECK (kind IN ('operating','ads')), period_start date,
    currency label CHECK (currency ~ '^[A-Z]{3}$'),
    cap bigint NOT NULL CHECK (cap >= 0),
    settled bigint NOT NULL DEFAULT 0 CHECK (settled BETWEEN 0 AND cap),
    held bigint NOT NULL DEFAULT 0 CHECK (held BETWEEN 0 AND cap - settled),
    PRIMARY KEY (tenant_id, kind, period_start, currency)
);
CREATE TABLE snapshot_v1.reservation (
    tenant_id label, request_key label, kind label NOT NULL,
    period_start date NOT NULL, currency label NOT NULL,
    amount bigint NOT NULL CHECK (amount > 0),
    PRIMARY KEY (tenant_id, request_key),
    FOREIGN KEY (tenant_id, kind, period_start, currency)
        REFERENCES budget (tenant_id, kind, period_start, currency)
);
CREATE TABLE snapshot_v1.outbox (
    tenant_id label, request_key label,
    state label NOT NULL DEFAULT 'HELD' CHECK (state IN ('HELD','UNKNOWN_EXTERNAL')),
    PRIMARY KEY (tenant_id, request_key),
    FOREIGN KEY (tenant_id, request_key) REFERENCES reservation (tenant_id, request_key)
);
-- A reservation without its matching event cannot survive commit either.
ALTER TABLE reservation ADD CONSTRAINT requires_event
    FOREIGN KEY (tenant_id, request_key) REFERENCES outbox (tenant_id, request_key)
    DEFERRABLE INITIALLY DEFERRED;
DO $policies$
DECLARE rel text;
BEGIN
    FOREACH rel IN ARRAY ARRAY['tenant','membership','source','read_grant','snapshot',
                               'budget','reservation','outbox'] LOOP
        EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY', rel);
        EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY', rel);
        EXECUTE format($sql$
            CREATE POLICY tenant_boundary ON snapshot_v1.%I
            TO snapshot_reader, snapshot_seed, budget_fixture
            USING (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
            WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant', true), ''))
        $sql$, rel);
    END LOOP;
END;
$policies$;
REVOKE ALL ON ALL TABLES IN SCHEMA snapshot_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO snapshot_reader, snapshot_seed, budget_fixture;
GRANT SELECT ON snapshot_v1.membership, snapshot_v1.source,
    snapshot_v1.read_grant, snapshot_v1.snapshot TO snapshot_reader;
GRANT INSERT ON snapshot_v1.tenant, snapshot_v1.membership, snapshot_v1.source,
    snapshot_v1.read_grant, snapshot_v1.snapshot TO snapshot_seed;
GRANT INSERT (tenant_id,kind,period_start,currency,cap) ON snapshot_v1.budget TO snapshot_seed;
GRANT SELECT, UPDATE (held) ON snapshot_v1.budget TO budget_fixture;
GRANT SELECT, INSERT ON snapshot_v1.reservation TO budget_fixture;
GRANT SELECT, INSERT (tenant_id,request_key), UPDATE (state) ON snapshot_v1.outbox TO budget_fixture;
COMMIT;
