-- Forward-only W08 queue. No provider calls or campaign execution.
BEGIN;
SET LOCAL search_path = pg_catalog, snapshot_v1;
CREATE TABLE snapshot_v1.queue_grant (
    tenant_id snapshot_v1.label, subject snapshot_v1.label, active boolean NOT NULL, expires_at timestamptz NOT NULL,
    PRIMARY KEY(tenant_id,subject), FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.queue_job (
    tenant_id snapshot_v1.label, subject snapshot_v1.label, request_key snapshot_v1.label CHECK (request_key ~ '^[A-Za-z0-9_-]{1,64}$'),
    predecessor snapshot_v1.label, kind text NOT NULL DEFAULT 'strategy_draft' CHECK(kind='strategy_draft'),
    state text NOT NULL DEFAULT 'PLANNED' CHECK(state IN ('PLANNED','RUNNING','REVIEW_PENDING','ACCEPTED','RETRY_WAIT','FAILED','UNKNOWN_EXTERNAL')),
    revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0), generation bigint NOT NULL DEFAULT 0 CHECK(generation BETWEEN 0 AND 2),
    lease_owner snapshot_v1.label, lease_until timestamptz, retry_at timestamptz, producer snapshot_v1.label, reviewer snapshot_v1.label,
    draft_sha256 text CHECK(draft_sha256 ~ '^[a-f0-9]{64}$'),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(), deadline timestamptz NOT NULL,
    PRIMARY KEY(tenant_id,subject,request_key),
    FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
    FOREIGN KEY(tenant_id,subject,predecessor) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
    CHECK(predecessor IS DISTINCT FROM request_key), CHECK(deadline>created_at),
    CHECK((state='RUNNING')=(lease_owner IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK((lease_owner IS NULL)=(lease_until IS NULL)),
    CHECK((state='RETRY_WAIT')=(retry_at IS NOT NULL)),
    CHECK((state IN ('REVIEW_PENDING','ACCEPTED'))=(draft_sha256 IS NOT NULL AND producer IS NOT NULL)),
    CHECK((state='ACCEPTED')=(reviewer IS NOT NULL)), CHECK(reviewer IS NULL OR reviewer<>producer)
);
CREATE TABLE snapshot_v1.queue_event (
    tenant_id snapshot_v1.label, subject snapshot_v1.label, request_key snapshot_v1.label, revision bigint NOT NULL CHECK(revision>=0),
    state text NOT NULL CHECK(state IN ('PLANNED','RUNNING','REVIEW_PENDING','ACCEPTED','RETRY_WAIT','FAILED','UNKNOWN_EXTERNAL')),
    observed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY(tenant_id,subject,request_key,revision,state),
    UNIQUE(tenant_id,subject,request_key,revision),
    FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key)
);
-- An exact current event is mandatory at commit for every job transition.
ALTER TABLE snapshot_v1.queue_job ADD CONSTRAINT queue_event_required
 FOREIGN KEY(tenant_id,subject,request_key,revision,state)
 REFERENCES snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) DEFERRABLE INITIALLY DEFERRED;
DO $policies$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['queue_grant','queue_job','queue_event'] LOOP
   EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',rel);
   EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',rel);
   EXECUTE format($sql$CREATE POLICY tenant_boundary ON snapshot_v1.%I
     TO queue_runtime,queue_reviewer,snapshot_seed,snapshot_revoke
     USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
     WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''))$sql$,rel);
 END LOOP;
END;
$policies$;
CREATE POLICY queue_membership_read ON snapshot_v1.membership FOR SELECT TO queue_runtime,queue_reviewer
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''));
GRANT USAGE ON SCHEMA snapshot_v1 TO queue_runtime,queue_reviewer;
GRANT SELECT (tenant_id,subject,active,member_role) ON snapshot_v1.membership TO queue_runtime,queue_reviewer;
GRANT SELECT ON snapshot_v1.queue_grant,snapshot_v1.queue_job,snapshot_v1.queue_event TO queue_runtime;
GRANT INSERT(tenant_id,subject,request_key,predecessor,deadline) ON snapshot_v1.queue_job TO queue_runtime;
GRANT UPDATE(state,revision,generation,lease_owner,lease_until,retry_at,producer,draft_sha256) ON snapshot_v1.queue_job TO queue_runtime;
GRANT SELECT ON snapshot_v1.queue_grant,snapshot_v1.queue_job,snapshot_v1.queue_event TO queue_reviewer;
GRANT UPDATE(state,revision,reviewer) ON snapshot_v1.queue_job TO queue_reviewer;
GRANT INSERT(tenant_id,subject,request_key,revision,state) ON snapshot_v1.queue_event TO queue_runtime,queue_reviewer;
GRANT INSERT ON snapshot_v1.queue_grant TO snapshot_seed;
-- Existing revoke role can deny future admission, cannot regrant.
-- Separate restrictive policy combines with permissive tenant policy.
CREATE POLICY queue_grant_revoke_guard ON snapshot_v1.queue_grant AS RESTRICTIVE FOR UPDATE TO snapshot_revoke
 USING(active) WITH CHECK(NOT active);
GRANT SELECT(tenant_id,subject,active),UPDATE(active) ON snapshot_v1.queue_grant TO snapshot_revoke;
COMMIT;
