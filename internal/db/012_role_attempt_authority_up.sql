-- Narrow fixture-only durable one-attempt authority. No provider dispatch or raw output storage.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.role_attempt_grant (
 tenant_id snapshot_v1.label NOT NULL,
 subject snapshot_v1.label NOT NULL CHECK(subject ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 job_id snapshot_v1.label NOT NULL CHECK(job_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 worker_actor snapshot_v1.label NOT NULL CHECK(worker_actor ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 lease_generation bigint NOT NULL CHECK(lease_generation BETWEEN 1 AND 2),
 role text NOT NULL CHECK(role ~ '^(GM|A0[1-9]|A1[0-5])$'),
 skill text NOT NULL CHECK(skill ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 version text NOT NULL CHECK(version ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 skill_sha256 text NOT NULL CHECK(skill_sha256 ~ '^[a-f0-9]{64}$'),
 envelope_sha256 text NOT NULL CHECK(envelope_sha256 ~ '^[a-f0-9]{64}$'),
 manifest_sha256 text NOT NULL CHECK(manifest_sha256='a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'),
 role_job_sha256 text NOT NULL CHECK(role_job_sha256 ~ '^[a-f0-9]{64}$'),
 authority_sha256 text NOT NULL CHECK(authority_sha256 ~ '^[a-f0-9]{64}$'),
 policy_version text NOT NULL CHECK(policy_version ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 scope_grant_id text NOT NULL CHECK(scope_grant_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 scope_generation bigint NOT NULL CHECK(scope_generation>=1),
 reservation_id snapshot_v1.label NOT NULL CHECK(reservation_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 reservation_generation bigint NOT NULL CHECK(reservation_generation=1),
 reserved_microusd bigint NOT NULL CHECK(reserved_microusd BETWEEN 1 AND 1000000000000),
 model text NOT NULL CHECK(model='gpt-fixture-only'),
 route text NOT NULL CHECK(route IN ('gpt-primary','gpt-fallback','gpt-repair')),
 idempotency_key text NOT NULL CHECK(idempotency_key ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 deadline bigint NOT NULL CHECK(deadline BETWEEN 1 AND 253402300799),
 lease_until bigint NOT NULL CHECK(lease_until BETWEEN 1 AND 253402300799),
 grant_expires_at bigint NOT NULL CHECK(grant_expires_at BETWEEN 1 AND 253402300799),
 reservation_expires_at bigint NOT NULL CHECK(reservation_expires_at BETWEEN 1 AND 253402300799),
 max_input_tokens integer NOT NULL CHECK(max_input_tokens BETWEEN 1 AND 100000),
 max_output_tokens integer NOT NULL CHECK(max_output_tokens BETWEEN 1 AND 100000),
 fixture_only boolean NOT NULL CHECK(fixture_only),
 active boolean NOT NULL DEFAULT true,
 kill_switch_clear boolean NOT NULL DEFAULT true,
 inputs_reviewed boolean NOT NULL CHECK(inputs_reviewed),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 UNIQUE(tenant_id,scope_grant_id,scope_generation), UNIQUE(tenant_id,reservation_id), UNIQUE(tenant_id,idempotency_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,reservation_id) REFERENCES snapshot_v1.reservation(tenant_id,request_key)
);
CREATE TABLE snapshot_v1.role_attempt (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL, worker_actor snapshot_v1.label NOT NULL,
 reservation_id snapshot_v1.label NOT NULL, idempotency_key text NOT NULL,
 attempt_id text NOT NULL CHECK(attempt_id ~ '^[a-f0-9]{32}$'),
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[a-f0-9]{64}$'),
 authority_sha256 text NOT NULL CHECK(authority_sha256 ~ '^[a-f0-9]{64}$'),
 state text NOT NULL CHECK(state IN ('CLAIMED','PRESEND','NOT_SENT','UNKNOWN_EXTERNAL','INVALID_OUTPUT','AUTHORIZATION_CHANGED','BUDGET_EXCEEDED','AUDIT_BLOCKED','REVIEW_PENDING','BLOCKED')),
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(), presend_at timestamptz, finished_at timestamptz,
 output_sha256 text CHECK(output_sha256 IS NULL OR output_sha256 ~ '^[a-f0-9]{64}$'),
 raw_reply_sha256 text CHECK(raw_reply_sha256 IS NULL OR raw_reply_sha256 ~ '^[a-f0-9]{64}$'),
 input_tokens bigint CHECK(input_tokens BETWEEN 0 AND 1000000000000),
 output_tokens bigint CHECK(output_tokens BETWEEN 0 AND 1000000000000),
 cost_microusd bigint CHECK(cost_microusd BETWEEN 0 AND 1000000000000),
 PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(tenant_id,attempt_id), UNIQUE(tenant_id,reservation_id), UNIQUE(tenant_id,idempotency_key),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,lease_generation),
 CHECK((state IN ('CLAIMED','PRESEND'))=(finished_at IS NULL)),
 CHECK((state IN ('REVIEW_PENDING','BLOCKED'))=(output_sha256 IS NOT NULL)),
 CHECK((input_tokens IS NULL)=(output_tokens IS NULL) AND (input_tokens IS NULL)=(cost_microusd IS NULL)),
 CHECK(presend_at IS NULL OR presend_at>=claimed_at)
);
CREATE TABLE snapshot_v1.role_attempt_audit (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL, worker_actor snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage IN ('SKILL_LOAD','DENIED','PRECLAIM','CLAIM','PRESEND','PRECOMMIT','FINISH','FINAL')),
 state text NOT NULL CHECK(state IN ('ALLOW','DENY','AUTHORIZED','CLAIMED','DENIED','NOT_SENT','UNKNOWN_EXTERNAL','INVALID_OUTPUT','AUTHORIZATION_CHANGED','BUDGET_EXCEEDED','AUDIT_BLOCKED','REVIEW_PENDING','BLOCKED')),
 request_sha256 text CHECK(request_sha256 IS NULL OR request_sha256 ~ '^[a-f0-9]{64}$'),
 output_sha256 text CHECK(output_sha256 IS NULL OR output_sha256 ~ '^[a-f0-9]{64}$'),
 metadata_sha256 text NOT NULL CHECK(metadata_sha256 ~ '^[a-f0-9]{64}$'),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,lease_generation)
);
ALTER TABLE snapshot_v1.role_attempt_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.role_attempt_grant FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.role_attempt ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.role_attempt FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.role_attempt_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.role_attempt_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.role_attempt_grant TO snapshot_owner,role_attempt_fixture_seed,role_attempt_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY attempt_scope_insert ON snapshot_v1.role_attempt_grant AS RESTRICTIVE FOR INSERT TO role_attempt_fixture_seed
 WITH CHECK(active AND kill_switch_clear AND fixture_only);
CREATE POLICY attempt_scope_revoke ON snapshot_v1.role_attempt_grant AS RESTRICTIVE FOR UPDATE TO role_attempt_revoker
 USING(active OR kill_switch_clear) WITH CHECK(NOT active AND NOT kill_switch_clear);
CREATE POLICY tenant_boundary ON snapshot_v1.role_attempt TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime')
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime');
CREATE POLICY tenant_boundary ON snapshot_v1.role_attempt_audit TO snapshot_owner,role_attempt_audit_review
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime');
-- Owner-definer read/row-lock access to current canonical membership and queue authority.
CREATE POLICY attempt_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime');
CREATE POLICY attempt_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime') WITH CHECK(false);
CREATE POLICY attempt_job_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime');
CREATE POLICY attempt_job_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime') WITH CHECK(false);
CREATE POLICY attempt_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime');
CREATE POLICY attempt_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='role_attempt_runtime') WITH CHECK(false);
REVOKE ALL ON snapshot_v1.role_attempt_grant,snapshot_v1.role_attempt,snapshot_v1.role_attempt_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO role_attempt_runtime,role_attempt_fixture_seed,role_attempt_revoker,role_attempt_audit_review;
GRANT INSERT ON snapshot_v1.role_attempt_grant TO role_attempt_fixture_seed;
GRANT SELECT,UPDATE(active,kill_switch_clear) ON snapshot_v1.role_attempt_grant TO role_attempt_revoker;
GRANT SELECT ON snapshot_v1.role_attempt_audit TO role_attempt_audit_review;

CREATE FUNCTION snapshot_v1.attempt_bound(t text,sub text,jk text,worker text,gen bigint)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 SELECT session_user='role_attempt_runtime' AND t IS NOT NULL AND t=nullif(current_setting('smarton.tenant',true),'')
 AND worker IS NOT NULL AND worker=nullif(current_setting('smarton.attempt_worker',true),'')
 AND sub IS NOT NULL AND sub ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 AND jk IS NOT NULL AND jk ~ '^[A-Za-z0-9_-]{1,64}$'
 AND worker ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND gen BETWEEN 1 AND 2;
 $fn$;
CREATE FUNCTION snapshot_v1.attempt_current_row(t text,sub text,jk text,worker text,gen bigint)
 RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE
   r snapshot_v1.role_attempt_grant%ROWTYPE;
   j snapshot_v1.queue_job%ROWTYPE;
   m snapshot_v1.membership%ROWTYPE;
   q snapshot_v1.queue_grant%ROWTYPE;
   h snapshot_v1.reservation%ROWTYPE;
   b snapshot_v1.budget%ROWTYPE;
   o snapshot_v1.outbox%ROWTYPE;
   instant numeric;
   actor_role text;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
   SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk
    AND worker_actor=worker AND lease_generation=gen FOR SHARE;
   IF NOT FOUND OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.fixture_only OR NOT r.inputs_reviewed THEN RETURN; END IF;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT m.active THEN RETURN; END IF;
   actor_role:=CASE WHEN r.role='A15' THEN 'artifact_reviewer_A15' ELSE 'artifact_producer_'||r.role END;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
   IF NOT FOUND OR NOT m.active OR m.member_role<>actor_role THEN RETURN; END IF;
   SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT q.active THEN RETURN; END IF;
   SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR SHARE;
   IF NOT FOUND OR j.state<>'RUNNING' OR j.generation<>gen OR j.lease_owner IS DISTINCT FROM worker
    OR floor(extract(epoch FROM j.deadline))<>r.deadline OR floor(extract(epoch FROM j.lease_until))<>r.lease_until THEN RETURN; END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD'
    OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
   IF NOT FOUND OR b.held<h.amount THEN RETURN; END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR o.state<>'HELD' THEN RETURN; END IF;
   instant:=extract(epoch FROM clock_timestamp());
   IF instant>=least(r.deadline,r.lease_until,r.grant_expires_at,r.reservation_expires_at,extract(epoch FROM q.expires_at))
     THEN RETURN; END IF;
   RETURN NEXT r;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.role_attempt_current(t text,sub text,jk text,worker text,gen bigint)
 RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR EXISTS(
     SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
       AND a.state NOT IN ('CLAIMED','PRESEND')) THEN RETURN; END IF;
   RETURN QUERY SELECT * FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.attempt_log(t text,sub text,jk text,worker text,gen bigint,stage_value text,
 state_value text,request_hash text,output_hash text,metadata_hash text)
 RETURNS void LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 INSERT INTO snapshot_v1.role_attempt_audit(tenant_id,subject,job_id,lease_generation,worker_actor,stage,state,
  request_sha256,output_sha256,metadata_sha256)
 VALUES(t,sub,jk,gen,worker,stage_value,state_value,request_hash,output_hash,metadata_hash);
 $fn$;
CREATE FUNCTION snapshot_v1.role_attempt_audit_event(t text,sub text,jk text,worker text,gen bigint,
 stage_value text,state_value text,request_hash text,output_hash text,metadata_hash text,manifest_hash text,skill_hash text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE
   g snapshot_v1.role_attempt_grant%ROWTYPE;
   a snapshot_v1.role_attempt%ROWTYPE;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR stage_value IS NULL OR state_value IS NULL
      OR metadata_hash IS NULL OR metadata_hash !~ '^[a-f0-9]{64}$'
      OR (request_hash IS NOT NULL AND request_hash !~ '^[a-f0-9]{64}$')
      OR (output_hash IS NOT NULL AND output_hash !~ '^[a-f0-9]{64}$') THEN RETURN false; END IF;
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
   SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk
    AND worker_actor=worker AND lease_generation=gen FOR SHARE;
   IF NOT FOUND THEN RETURN false; END IF;
   IF stage_value='SKILL_LOAD' THEN
      IF state_value NOT IN ('ALLOW','DENY') OR request_hash IS NOT NULL OR output_hash IS NOT NULL
        OR manifest_hash IS DISTINCT FROM g.manifest_sha256 OR skill_hash IS DISTINCT FROM g.skill_sha256
        OR (state_value='ALLOW' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)))
        THEN RETURN false; END IF;
   ELSIF stage_value='PRECLAIM' THEN
      IF state_value<>'AUTHORIZED' OR request_hash IS NULL OR output_hash IS NOT NULL
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen))
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
           AND e.worker_actor=worker AND e.lease_generation=gen AND e.stage='SKILL_LOAD' AND e.state='ALLOW')
        THEN RETURN false; END IF;
   ELSIF stage_value IN ('PRESEND','PRECOMMIT') THEN
      SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=jk
       AND worker_actor=worker AND lease_generation=gen AND request_sha256=request_hash FOR UPDATE;
      IF NOT FOUND OR a.state NOT IN ('CLAIMED','PRESEND') THEN RETURN false; END IF;
      IF stage_value='PRESEND' THEN
         IF a.state<>'CLAIMED' OR state_value<>'AUTHORIZED' OR output_hash IS NOT NULL
           OR NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RETURN false; END IF;
         UPDATE snapshot_v1.role_attempt SET state='PRESEND',presend_at=clock_timestamp()
          WHERE tenant_id=t AND subject=sub AND job_id=jk;
      ELSE
         IF state_value NOT IN ('NOT_SENT','UNKNOWN_EXTERNAL','INVALID_OUTPUT','AUTHORIZATION_CHANGED','BUDGET_EXCEEDED','AUDIT_BLOCKED','REVIEW_PENDING','BLOCKED')
           OR (state_value IN ('REVIEW_PENDING','BLOCKED')) IS DISTINCT FROM (output_hash IS NOT NULL)
           OR (output_hash IS NOT NULL AND (a.state<>'PRESEND'
             OR NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)))) THEN RETURN false; END IF;
      END IF;
   ELSIF stage_value IN ('DENIED','CLAIM','FINAL') THEN
      IF stage_value='DENIED' AND (state_value<>'DENIED' OR request_hash IS NOT NULL OR output_hash IS NOT NULL) THEN RETURN false; END IF;
      IF stage_value='CLAIM' AND (state_value<>'UNKNOWN_EXTERNAL' OR request_hash IS NULL OR output_hash IS NOT NULL) THEN RETURN false; END IF;
      IF stage_value='FINAL' THEN
         IF state_value NOT IN ('NOT_SENT','UNKNOWN_EXTERNAL','INVALID_OUTPUT','AUTHORIZATION_CHANGED','BUDGET_EXCEEDED','AUDIT_BLOCKED','REVIEW_PENDING','BLOCKED')
          OR request_hash IS NULL THEN RETURN false; END IF;
         -- UNKNOWN_EXTERNAL is explicitly conservative best-effort telemetry:
         -- an unconfirmed commit may have succeeded. It never carries output.
         -- Every other final verdict must match persisted authoritative FINISH.
         IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt f
            WHERE f.tenant_id=t AND f.subject=sub AND f.job_id=jk AND f.worker_actor=worker
             AND f.lease_generation=gen AND f.request_sha256=request_hash
             AND ((state_value='UNKNOWN_EXTERNAL' AND output_hash IS NULL)
               OR (state_value<>'UNKNOWN_EXTERNAL' AND f.state=state_value
                 AND f.finished_at IS NOT NULL AND f.output_sha256 IS NOT DISTINCT FROM output_hash)))
          THEN RETURN false; END IF;
      END IF;
   ELSE RETURN false; END IF;
   PERFORM snapshot_v1.attempt_log(t,sub,jk,worker,gen,stage_value,state_value,request_hash,output_hash,metadata_hash);
   IF stage_value IN ('PRECLAIM','PRESEND') AND NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen))
    THEN RAISE EXCEPTION 'attempt fence expired'; END IF;
   RETURN true;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.claim_role_attempt(t text,sub text,jk text,worker text,gen bigint,
 authority_hash text,request_hash text,attempt_value text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true
      OR authority_hash IS NULL OR authority_hash !~ '^[a-f0-9]{64}$'
      OR request_hash IS NULL OR request_hash !~ '^[a-f0-9]{64}$'
      OR attempt_value IS NULL OR attempt_value !~ '^[a-f0-9]{32}$' THEN RETURN false; END IF;
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
   SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
   IF NOT FOUND OR g.authority_sha256<>authority_hash OR NOT EXISTS(
      SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
       AND e.worker_actor=worker AND e.lease_generation=gen AND e.stage='PRECLAIM' AND e.state='AUTHORIZED'
       AND e.request_sha256=request_hash AND e.output_sha256 IS NULL) THEN RETURN false; END IF;
   INSERT INTO snapshot_v1.role_attempt(tenant_id,subject,job_id,lease_generation,worker_actor,reservation_id,idempotency_key,
    attempt_id,request_sha256,authority_sha256,state)
   VALUES(t,sub,jk,gen,worker,g.reservation_id,g.idempotency_key,attempt_value,request_hash,authority_hash,'CLAIMED')
   ON CONFLICT DO NOTHING;
   IF NOT FOUND THEN RETURN false; END IF;
   PERFORM snapshot_v1.attempt_log(t,sub,jk,worker,gen,'CLAIM','CLAIMED',request_hash,NULL,authority_hash);
   IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen))
    THEN RAISE EXCEPTION 'attempt fence expired'; END IF;
   RETURN true;
 END;
 $fn$;

-- Conservative unknown state without a debit/release. Existing independent
-- receipt settlement is HOLD for every bound attempt, even terminal results.
-- An exact verified final-receipt-to-attempt usage authority is not yet implemented.
CREATE POLICY attempt_budget_reconcile_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user='budget_reconciler');
CREATE FUNCTION snapshot_v1.attempt_settlement_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
   IF NEW.state='SETTLED' AND session_user='budget_reconciler' AND EXISTS(
       SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=NEW.tenant_id AND a.reservation_id=NEW.request_key)
     THEN RAISE EXCEPTION 'unreconciled model attempt'; END IF;
   RETURN NEW;
 END;
 $fn$;
CREATE TRIGGER role_attempt_settlement_guard BEFORE UPDATE OF state ON snapshot_v1.outbox
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.attempt_settlement_guard();
CREATE FUNCTION snapshot_v1.attempt_hold_unknown(t text,reservation_value text) RETURNS void
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE h snapshot_v1.reservation%ROWTYPE;
 BEGIN
   SELECT r.* INTO h FROM snapshot_v1.reservation AS r WHERE r.tenant_id=t AND r.request_key=reservation_value;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' THEN RAISE EXCEPTION 'reservation unavailable'; END IF;
   PERFORM 1 FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
   UPDATE snapshot_v1.outbox AS o SET state='UNKNOWN_EXTERNAL' WHERE o.tenant_id=t AND o.request_key=reservation_value AND o.state='HELD';
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.finish_role_attempt(t text,sub text,jk text,worker text,gen bigint,
 attempt_value text,reservation_value text,authority_hash text,request_hash text,state_value text,
 output_hash text,raw_hash text,input_count bigint,output_count bigint,cost_value bigint)
 RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE
    a snapshot_v1.role_attempt%ROWTYPE;
    g snapshot_v1.role_attempt_grant%ROWTYPE;
    d text;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true
      OR attempt_value IS NULL OR reservation_value IS NULL OR authority_hash IS NULL OR request_hash IS NULL
      OR state_value IS NULL OR state_value NOT IN ('NOT_SENT','UNKNOWN_EXTERNAL','INVALID_OUTPUT','AUTHORIZATION_CHANGED','BUDGET_EXCEEDED','AUDIT_BLOCKED','REVIEW_PENDING','BLOCKED')
      OR (output_hash IS NOT NULL AND output_hash !~ '^[a-f0-9]{64}$')
      OR (raw_hash IS NOT NULL AND raw_hash !~ '^[a-f0-9]{64}$')
      OR (input_count IS NULL)<>(output_count IS NULL) OR (input_count IS NULL)<>(cost_value IS NULL)
      OR (input_count IS NOT NULL AND (input_count NOT BETWEEN 0 AND 1000000000000 OR output_count NOT BETWEEN 0 AND 1000000000000 OR cost_value NOT BETWEEN 0 AND 1000000000000))
      OR (state_value IN ('REVIEW_PENDING','BLOCKED')) IS DISTINCT FROM (output_hash IS NOT NULL)
      OR (state_value='NOT_SENT' AND (input_count IS NOT NULL OR raw_hash IS NOT NULL))
      THEN RETURN NULL; END IF;
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
   SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=jk AND worker_actor=worker
       AND lease_generation=gen AND attempt_id=attempt_value AND reservation_id=reservation_value
       AND authority_sha256=authority_hash AND request_sha256=request_hash FOR UPDATE;
   IF NOT FOUND OR a.state NOT IN ('CLAIMED','PRESEND') THEN RETURN NULL; END IF;
   d:=state_value;
   IF output_hash IS NOT NULL THEN
     SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
     IF NOT FOUND OR g.authority_sha256<>authority_hash THEN d:='AUTHORIZATION_CHANGED'; output_hash:=NULL;
     ELSIF a.state<>'PRESEND' OR input_count IS NULL OR input_count=0 OR output_count=0
        OR input_count>g.max_input_tokens OR output_count>g.max_output_tokens OR cost_value>g.reserved_microusd
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
         AND e.worker_actor=worker AND e.lease_generation=gen AND e.stage='PRECOMMIT' AND e.state=state_value
         AND e.request_sha256=request_hash AND e.output_sha256=output_hash)
       THEN d:='AUDIT_BLOCKED'; output_hash:=NULL; END IF;
   END IF;
   IF output_hash IS NOT NULL THEN
      -- If the fence expires while writing the mandatory audit, roll back
      -- this subtransaction including provisional output metadata/audit.
      BEGIN
         UPDATE snapshot_v1.role_attempt SET state=d,finished_at=clock_timestamp(),output_sha256=output_hash,
            raw_reply_sha256=raw_hash,input_tokens=input_count,output_tokens=output_count,cost_microusd=cost_value
         WHERE tenant_id=t AND subject=sub AND job_id=jk;
         PERFORM snapshot_v1.attempt_log(t,sub,jk,worker,gen,'FINISH',d,request_hash,output_hash,authority_hash);
         IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen))
            THEN RAISE EXCEPTION 'attempt fence expired' USING ERRCODE='P0002'; END IF;
         RETURN d;
      EXCEPTION WHEN no_data_found THEN
         d:='AUTHORIZATION_CHANGED'; output_hash:=NULL;
      END;
   END IF;
   IF d='UNKNOWN_EXTERNAL' OR (a.state='PRESEND' AND d IN ('AUTHORIZATION_CHANGED','AUDIT_BLOCKED','BUDGET_EXCEEDED','INVALID_OUTPUT'))
      THEN PERFORM snapshot_v1.attempt_hold_unknown(t,a.reservation_id); END IF;
   UPDATE snapshot_v1.role_attempt SET state=d,finished_at=clock_timestamp(),output_sha256=NULL,
       raw_reply_sha256=raw_hash,input_tokens=input_count,output_tokens=output_count,cost_microusd=cost_value
    WHERE tenant_id=t AND subject=sub AND job_id=jk;
   PERFORM snapshot_v1.attempt_log(t,sub,jk,worker,gen,'FINISH',d,request_hash,NULL,authority_hash);
   RETURN d;
 END;
 $fn$;

REVOKE ALL ON FUNCTION snapshot_v1.attempt_bound(text,text,text,text,bigint),
 snapshot_v1.attempt_current_row(text,text,text,text,bigint),
 snapshot_v1.attempt_log(text,text,text,text,bigint,text,text,text,text,text),
 snapshot_v1.attempt_hold_unknown(text,text),snapshot_v1.attempt_settlement_guard(),
 snapshot_v1.role_attempt_current(text,text,text,text,bigint),
 snapshot_v1.role_attempt_audit_event(text,text,text,text,bigint,text,text,text,text,text,text,text),
 snapshot_v1.claim_role_attempt(text,text,text,text,bigint,text,text,text),
 snapshot_v1.finish_role_attempt(text,text,text,text,bigint,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.role_attempt_current(text,text,text,text,bigint),
 snapshot_v1.role_attempt_audit_event(text,text,text,text,bigint,text,text,text,text,text,text,text),
 snapshot_v1.claim_role_attempt(text,text,text,text,bigint,text,text,text),
 snapshot_v1.finish_role_attempt(text,text,text,text,bigint,text,text,text,text,text,text,text,bigint,bigint,bigint)
 TO role_attempt_runtime;
COMMIT;
