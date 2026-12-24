-- Explicit production provider grants; no automatic seed, spend or settlement.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
ALTER TABLE snapshot_v1.role_attempt_grant DROP CONSTRAINT role_attempt_grant_model_check;
ALTER TABLE snapshot_v1.role_attempt_grant DROP CONSTRAINT role_attempt_grant_fixture_only_check;
ALTER TABLE snapshot_v1.role_attempt_grant ADD CONSTRAINT exact_fixture_or_production_model
 CHECK((fixture_only AND model='gpt-fixture-only') OR (NOT fixture_only AND model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'));
ALTER POLICY tenant_boundary ON snapshot_v1.role_attempt_grant TO snapshot_owner,role_attempt_fixture_seed,role_attempt_revoker,production_grant_issuer;
CREATE POLICY production_grant_insert ON snapshot_v1.role_attempt_grant AS RESTRICTIVE FOR INSERT TO production_grant_issuer
 WITH CHECK(active AND kill_switch_clear AND NOT fixture_only);
GRANT USAGE ON SCHEMA snapshot_v1 TO production_grant_issuer,production_provider_approver,production_provider_revoker,production_usage_reviewer;
GRANT INSERT ON snapshot_v1.role_attempt_grant TO production_grant_issuer;
CREATE TABLE snapshot_v1.production_provider_approval (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 authority_sha256 text NOT NULL CHECK(authority_sha256 ~ '^[a-f0-9]{64}$'),
 model text NOT NULL CHECK(model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'),
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[a-f0-9]{64}$'),
 payload_sha256 text NOT NULL CHECK(payload_sha256 ~ '^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),
 credential_ref text NOT NULL CHECK(credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$'),
 approved_input_tokens integer NOT NULL CHECK(approved_input_tokens BETWEEN 1 AND 100000),
 input_rate_microusd_per_million bigint NOT NULL CHECK(input_rate_microusd_per_million BETWEEN 1 AND 1000000000000),
 output_rate_microusd_per_million bigint NOT NULL CHECK(output_rate_microusd_per_million BETWEEN 1 AND 1000000000000),
 owner_cap_microusd bigint NOT NULL CHECK(owner_cap_microusd BETWEEN 1 AND 1000000000000),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,lease_generation)
);
CREATE TABLE snapshot_v1.production_dispatch (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[a-f0-9]{64}$'),payload_sha256 text NOT NULL CHECK(payload_sha256 ~ '^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),
 approved_input_tokens integer NOT NULL CHECK(approved_input_tokens BETWEEN 1 AND 100000),
 max_output_tokens integer NOT NULL CHECK(max_output_tokens BETWEEN 1 AND 100000),
 quoted_ceiling_microusd bigint NOT NULL CHECK(quoted_ceiling_microusd BETWEEN 1 AND 1000000000000),
 owner_cap_microusd bigint NOT NULL CHECK(owner_cap_microusd BETWEEN 1 AND 1000000000000),
 reserved_microusd bigint NOT NULL CHECK(reserved_microusd BETWEEN 1 AND 1000000000000),
 CHECK(quoted_ceiling_microusd<=least(owner_cap_microusd,reserved_microusd)),
 dispatched_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id),
 UNIQUE(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.role_attempt(tenant_id,subject,job_id)
);
CREATE TABLE snapshot_v1.production_usage_receipt (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 request_sha256 text NOT NULL,payload_sha256 text NOT NULL,configuration_sha256 text NOT NULL,
 response_id_sha256 text NOT NULL CHECK(response_id_sha256 ~ '^[a-f0-9]{64}$'),
 response_sha256 text NOT NULL CHECK(response_sha256 ~ '^[a-f0-9]{64}$'),
 reply_sha256 text NOT NULL CHECK(reply_sha256 ~ '^[a-f0-9]{64}$'),
 input_tokens bigint NOT NULL CHECK(input_tokens BETWEEN 1 AND 100000),
 output_tokens bigint NOT NULL CHECK(output_tokens BETWEEN 1 AND 100000),
 cost_microusd bigint NOT NULL CHECK(cost_microusd BETWEEN 0 AND 1000000000000),
 PRIMARY KEY(tenant_id,subject,job_id),UNIQUE(response_id_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
);
ALTER TABLE snapshot_v1.production_provider_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_provider_approval FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.production_provider_approval TO snapshot_owner,production_provider_approver,production_provider_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.production_provider_approval FROM PUBLIC;
ALTER TABLE snapshot_v1.production_dispatch ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_dispatch FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.production_dispatch TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.production_dispatch FROM PUBLIC;
ALTER TABLE snapshot_v1.production_usage_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_usage_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.production_usage_receipt TO snapshot_owner,production_usage_reviewer
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.production_usage_receipt FROM PUBLIC;
CREATE POLICY production_approval_insert ON snapshot_v1.production_provider_approval AS RESTRICTIVE FOR INSERT TO production_provider_approver WITH CHECK(active);
CREATE POLICY production_approval_revoke ON snapshot_v1.production_provider_approval AS RESTRICTIVE FOR UPDATE TO production_provider_revoker USING(active) WITH CHECK(NOT active);
GRANT INSERT ON snapshot_v1.production_provider_approval TO production_provider_approver;
GRANT SELECT,UPDATE(active) ON snapshot_v1.production_provider_approval TO production_provider_revoker;
GRANT INSERT ON snapshot_v1.production_usage_receipt TO production_usage_reviewer;
CREATE FUNCTION snapshot_v1.production_usage_ceiling_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE d snapshot_v1.production_dispatch%ROWTYPE;
 BEGIN
 SELECT * INTO d FROM snapshot_v1.production_dispatch WHERE tenant_id=NEW.tenant_id AND subject=NEW.subject AND job_id=NEW.job_id
   AND request_sha256=NEW.request_sha256 AND payload_sha256=NEW.payload_sha256 AND configuration_sha256=NEW.configuration_sha256;
 IF session_user<>'production_usage_reviewer' OR NOT FOUND OR NEW.input_tokens>d.approved_input_tokens
   OR NEW.output_tokens>d.max_output_tokens OR NEW.cost_microusd>least(d.quoted_ceiling_microusd,d.owner_cap_microusd,d.reserved_microusd)
   THEN RAISE EXCEPTION 'production usage exceeds approved ceiling'; END IF;
 RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.production_usage_ceiling_guard() FROM PUBLIC;
CREATE TRIGGER production_usage_ceiling_guard BEFORE INSERT ON snapshot_v1.production_usage_receipt
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.production_usage_ceiling_guard();
CREATE OR REPLACE FUNCTION snapshot_v1.attempt_current_row(t text,sub text,jk text,worker text,gen bigint)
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
   p snapshot_v1.production_provider_approval%ROWTYPE;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
   SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk
    AND worker_actor=worker AND lease_generation=gen FOR SHARE;
   IF NOT FOUND OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.inputs_reviewed THEN RETURN; END IF;
   IF NOT r.fixture_only THEN
      SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
      IF NOT FOUND OR NOT p.active OR p.authority_sha256<>r.authority_sha256 OR p.model<>r.model OR p.expires_at<=clock_timestamp()
       OR p.approved_input_tokens>r.max_input_tokens
       OR ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million + r.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000) > least(r.reserved_microusd,p.owner_cap_microusd)
       THEN RETURN; END IF;
   END IF;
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
   IF NOT r.fixture_only AND p.expires_at<=clock_timestamp() THEN RETURN; END IF;
   RETURN NEXT r;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.claim_role_attempt(t text,sub text,jk text,worker text,gen bigint,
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
   IF NOT g.fixture_only AND NOT EXISTS(SELECT 1 FROM snapshot_v1.production_provider_approval p
       WHERE p.tenant_id=t AND p.subject=sub AND p.job_id=jk AND p.lease_generation=gen
       AND p.request_sha256=request_hash AND p.active AND p.expires_at>clock_timestamp()) THEN RETURN false; END IF;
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

CREATE FUNCTION snapshot_v1.consume_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text) TO role_attempt_runtime;
CREATE FUNCTION snapshot_v1.reverify_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk
   AND d.request_sha256=request_hash AND d.payload_sha256=payload_hash AND d.configuration_sha256=p.configuration_sha256)
 THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text) TO role_attempt_runtime;
CREATE OR REPLACE FUNCTION snapshot_v1.finish_role_attempt(t text,sub text,jk text,worker text,gen bigint,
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
   -- Production telemetry is accepted only with independently persisted,
   -- exact bounded receipt, including when the live grant was later revoked.
   SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
   IF NOT FOUND THEN RETURN NULL; END IF;
   IF NOT g.fixture_only AND (input_count IS NOT NULL OR output_hash IS NOT NULL)
     AND NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
       USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
       WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.request_sha256=request_hash
        AND u.input_tokens=input_count AND u.output_tokens=output_count AND u.cost_microusd=cost_value AND u.reply_sha256=raw_hash
        AND u.input_tokens<=x.approved_input_tokens AND u.output_tokens<=x.max_output_tokens
        AND u.cost_microusd<=least(x.quoted_ceiling_microusd,x.owner_cap_microusd,x.reserved_microusd))
     THEN d:='UNKNOWN_EXTERNAL'; output_hash:=NULL; input_count:=NULL; output_count:=NULL; cost_value:=NULL; END IF;
   IF output_hash IS NOT NULL THEN
     SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
     IF NOT FOUND OR g.authority_sha256<>authority_hash THEN d:='AUTHORIZATION_CHANGED'; output_hash:=NULL;
     ELSIF (NOT g.fixture_only AND NOT EXISTS(
       SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
       USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
       WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.request_sha256=request_hash
        AND u.input_tokens=input_count AND u.output_tokens=output_count AND u.cost_microusd=cost_value
        AND u.reply_sha256=raw_hash AND u.input_tokens<=x.approved_input_tokens AND u.output_tokens<=x.max_output_tokens
        AND u.cost_microusd<=least(x.quoted_ceiling_microusd,x.owner_cap_microusd,x.reserved_microusd)))
        OR a.state<>'PRESEND' OR input_count IS NULL OR input_count=0 OR output_count=0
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

COMMIT;
