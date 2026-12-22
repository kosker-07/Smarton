-- Approved local aggregate storage only; no raw provider payload or credentials.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.connector_grant (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 source text NOT NULL, account text NOT NULL CHECK(account ~ '^[A-Za-z0-9_-]{1,96}$'),
 scope text NOT NULL CHECK(
 (source,scope) IN (('app_store_connect','app:read:firstTimeDownloads'),
 ('google_play_console','app:read:storeListingAcquisitions'),('apple_ads','campaign_group:read:taps'),
 ('ga4_firebase','property:read:sessions'),('meta_instagram','profile:read:reach'))),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 active boolean NOT NULL DEFAULT true, expires_at bigint NOT NULL CHECK(expires_at BETWEEN 1 AND 253402300799),
 PRIMARY KEY(tenant_id,subject,source,account,generation),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.connector_aggregate (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 source text NOT NULL, account text NOT NULL CHECK(account ~ '^[A-Za-z0-9_-]{1,96}$'),
 metric text NOT NULL CHECK((source,metric) IN (('app_store_connect','firstTimeDownloads'),
 ('google_play_console','storeListingAcquisitions'),('apple_ads','taps'),
 ('ga4_firebase','sessions'),('meta_instagram','reach'))),
 day date NOT NULL CHECK(day BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
 as_of bigint NOT NULL CHECK(as_of BETWEEN 0 AND 253402300799),
 total bigint NOT NULL CHECK(total BETWEEN 0 AND 9007199254740991),
 PRIMARY KEY(tenant_id,source,account,metric)
);
CREATE TABLE snapshot_v1.connector_audit (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 decision text NOT NULL CHECK(decision IN ('OK','UNAUTHORIZED','INVALID_REQUEST','WRITE_DENIED',
 'NO_GRANT','RECONNECT_REQUIRED','UNAVAILABLE','INVALID_AGGREGATE','STALE')),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.connector_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.connector_grant FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.connector_aggregate ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.connector_aggregate FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.connector_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.connector_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.connector_grant TO connector_reader,connector_seed,connector_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND
 subject=nullif(current_setting('smarton.connector_subject',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND
 subject=nullif(current_setting('smarton.connector_subject',true),''));
CREATE POLICY connector_grant_insert ON snapshot_v1.connector_grant AS RESTRICTIVE FOR INSERT TO connector_seed
 WITH CHECK(active);
CREATE POLICY connector_grant_revoke ON snapshot_v1.connector_grant AS RESTRICTIVE FOR UPDATE TO connector_revoker
 USING(active) WITH CHECK(NOT active);
CREATE POLICY connector_membership_read ON snapshot_v1.membership FOR SELECT TO connector_reader
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND
 subject=nullif(current_setting('smarton.connector_subject',true),''));
CREATE POLICY tenant_boundary ON snapshot_v1.connector_aggregate TO connector_seed,connector_reader
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY connector_aggregate_grant ON snapshot_v1.connector_aggregate AS RESTRICTIVE FOR SELECT TO connector_reader
 USING(EXISTS(SELECT 1 FROM snapshot_v1.connector_grant g
 JOIN snapshot_v1.membership m ON m.tenant_id=g.tenant_id AND m.subject=g.subject
 WHERE g.tenant_id=connector_aggregate.tenant_id AND g.source=connector_aggregate.source
 AND g.account=connector_aggregate.account AND g.active AND m.active
 AND g.expires_at>extract(epoch FROM statement_timestamp())
 AND g.generation=(SELECT max(g2.generation) FROM snapshot_v1.connector_grant g2
 WHERE g2.tenant_id=g.tenant_id AND g2.subject=g.subject AND g2.source=g.source AND g2.account=g.account)));
CREATE POLICY tenant_boundary ON snapshot_v1.connector_audit TO connector_audit,connector_audit_review
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND
 subject=nullif(current_setting('smarton.connector_subject',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND
 subject=nullif(current_setting('smarton.connector_subject',true),''));
REVOKE ALL ON snapshot_v1.connector_grant,snapshot_v1.connector_aggregate,snapshot_v1.connector_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO connector_reader,connector_seed,connector_revoker,connector_audit,connector_audit_review;
GRANT SELECT ON snapshot_v1.connector_grant,snapshot_v1.connector_aggregate TO connector_reader;
GRANT SELECT(tenant_id,subject,active) ON snapshot_v1.membership TO connector_reader;
GRANT INSERT ON snapshot_v1.connector_grant,snapshot_v1.connector_aggregate TO connector_seed;
GRANT SELECT, UPDATE(active) ON snapshot_v1.connector_grant TO connector_revoker;
GRANT INSERT(tenant_id,subject,decision) ON snapshot_v1.connector_audit TO connector_audit;
GRANT SELECT ON snapshot_v1.connector_audit TO connector_audit_review;
COMMIT;
