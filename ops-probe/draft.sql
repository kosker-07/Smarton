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
    payload_sha256 text NOT NULL,
    valid_until bigint NOT NULL,
    updated_at bigint NOT NULL,
    active boolean NOT NULL DEFAULT true,
    revoked_at bigint,
    revoked_by text,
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

-- Allow-list of stored fields per kind (enforced by import_profile, recursive,
-- case-insensitive). Credentials and child PII are absent from every list.
CREATE TABLE profile_v1.profile_allow_list (
    kind label NOT NULL,
    field label NOT NULL,
    PRIMARY KEY (kind, field)
);
INSERT INTO profile_v1.profile_allow_list (kind, field) VALUES
    ('product','title'), ('product','description'), ('product','price_cents'),
    ('product','currency'), ('product','age_min'), ('product','age_max'),
    ('brand','name'), ('brand','slogan'), ('brand','logo_ref'), ('brand','primary_color'),
    ('market','region'), ('market','language'), ('market','segment'), ('market','size'),
    ('price','price_cents'), ('price','currency'), ('price','denominator'), ('price','interval'),
    ('goal','registrations'), ('goal','completions'), ('goal','subscribers'), ('goal','retention');

-- Recursive, case-insensitive allow-list validation for a jsonb payload.
CREATE OR REPLACE FUNCTION profile_v1._payload_keys_allowed(p_kind label, p_payload jsonb, p_path text)
RETURNS bool LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
    v_key text;
    v_value jsonb;
BEGIN
    IF jsonb_typeof(p_payload) = 'object' THEN
        FOREACH v_key IN SELECT jsonb_object_keys(p_payload) LOOP
            IF NOT EXISTS (
                SELECT 1 FROM profile_v1.profile_allow_list
                WHERE kind = p_kind AND lower(field) = lower(v_key)
            ) THEN
                RETURN false;
            END IF;
            v_value := p_payload -> v_key;
            IF NOT profile_v1._payload_keys_allowed(p_kind, v_value, p_path || '.' || v_key) THEN
                RETURN false;
            END IF;
        END LOOP;
        RETURN true;
    ELSIF jsonb_typeof(p_payload) = 'array' THEN
        FOREACH v_value IN SELECT * FROM jsonb_array_elements(p_payload) LOOP
            IF NOT profile_v1._payload_keys_allowed(p_kind, v_value, p_path || '[*]') THEN
                RETURN false;
            END IF;
        END LOOP;
        RETURN true;
    ELSE
        RETURN true;
    END IF;
END;
$$;

-- Server assigns the next version; writer cannot pick it. Enforces the
-- allow-list and records the canonical payload digest.
CREATE OR REPLACE FUNCTION profile_v1.import_profile(
    p_tenant_id label, p_kind label, p_source_key label,
    p_payload jsonb, p_valid_until bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    v_next bigint;
    v_digest text;
BEGIN
    SET LOCAL search_path = pg_catalog, profile_v1;
    IF NOT profile_v1._payload_keys_allowed(p_kind, p_payload, '$') THEN
        RAISE EXCEPTION 'field not allowed for kind %', p_kind USING ERRCODE = '23514';
    END IF;
    SELECT digest FROM (
        SELECT encode(digest(p_payload::text, 'sha256'), 'hex') AS digest
    ) d INTO v_digest;
    SELECT COALESCE(max(version), 0) + 1 INTO v_next
    FROM profile_v1.profile
    WHERE tenant_id = p_tenant_id AND kind = p_kind;
    INSERT INTO profile_v1.profile (
        tenant_id, kind, version, source_key, payload, payload_sha256,
        valid_until, updated_at, active
    ) VALUES (
        p_tenant_id, p_kind, v_next, p_source_key, p_payload, v_digest,
        p_valid_until, extract(epoch from now())::bigint, true
    );
    RETURN v_next;
END;
$$;

-- Tenant is bound inside this fixed-search_path SECURITY DEFINER function;
-- profile_reader has no direct table SELECT and cannot move the smarton.tenant
-- GUC to read another tenant's rows.
CREATE OR REPLACE FUNCTION profile_v1.read_profile(
    p_tenant_id label, p_kind label, p_version bigint
) RETURNS TABLE (
    version bigint, source_key label, payload jsonb, payload_sha256 text,
    valid_until bigint, active boolean
) LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
    SET LOCAL search_path = pg_catalog, profile_v1;
    SET LOCAL smarton.tenant = p_tenant_id;
    RETURN QUERY
    SELECT p.version, p.source_key, p.payload, p.payload_sha256,
           p.valid_until, p.active
    FROM profile_v1.profile p
    WHERE p.tenant_id = p_tenant_id AND p.kind = p_kind AND p.version = p_version;
END;
$$;

-- Audited revoke: marks the latest active version of a source inactive and
-- records the revocation. server-assigned, no writer-chosen version.
CREATE OR REPLACE FUNCTION profile_v1.revoke_profile(
    p_tenant_id label, p_kind label, p_source_key label, p_revoked_by text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    v_version bigint;
BEGIN
    SET LOCAL search_path = pg_catalog, profile_v1;
    SELECT version INTO v_version
    FROM profile_v1.profile
    WHERE tenant_id = p_tenant_id AND kind = p_kind AND source_key = p_source_key
      AND active IS TRUE
    ORDER BY version DESC LIMIT 1;
    IF v_version IS NULL THEN
        RETURN;
    END IF;
    UPDATE profile_v1.profile
    SET active = false, revoked_at = extract(epoch from now())::bigint,
        revoked_by = p_revoked_by
    WHERE tenant_id = p_tenant_id AND kind = p_kind AND version = v_version;
END;
$$;

GRANT EXECUTE ON FUNCTION profile_v1.read_profile(label,label,bigint) TO profile_reader;
GRANT EXECUTE ON FUNCTION profile_v1.import_profile(label,label,label,jsonb,bigint) TO profile_seed;
GRANT EXECUTE ON FUNCTION profile_v1.revoke_profile(label,label,label,text) TO profile_seed;
REVOKE ALL ON ALL TABLES IN SCHEMA profile_v1 FROM profile_reader, profile_seed;

COMMIT;

-- Down · disposable fixture database only.
BEGIN;
DROP TABLE profile_v1.profile;
DROP TABLE profile_v1.profile_allow_list;
DROP FUNCTION profile_v1.read_profile(label,label,bigint);
DROP FUNCTION profile_v1.import_profile(label,label,label,jsonb,bigint);
DROP FUNCTION profile_v1.revoke_profile(label,label,label,text);
DROP FUNCTION profile_v1._payload_keys_allowed(label,jsonb,text);
DROP TABLE profile_v1.tenant;
DROP DOMAIN profile_v1.label;
DROP SCHEMA profile_v1;
COMMIT;
