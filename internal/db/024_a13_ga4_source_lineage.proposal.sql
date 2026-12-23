-- Review-only 024. Source revocation fence for already-produced A13 analysis.
-- No backfill: artifacts promoted before this proposal remain unavailable.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.a13_ga4_lineage(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation BETWEEN 1 AND 2),
 worker_actor snapshot_v1.label NOT NULL,
 output_sha256 text NOT NULL CHECK(output_sha256 ~ '^[a-f0-9]{64}$'),
 artifact_receipt_id text NOT NULL CHECK(artifact_receipt_id='draft-'||output_sha256),
 account text NOT NULL CHECK(account ~ '^[A-Za-z0-9_-]{1,96}$'),
 source_receipt_sha256 bytea NOT NULL CHECK(octet_length(source_receipt_sha256)=32),
 grant_generation bigint NOT NULL CHECK(grant_generation BETWEEN 1 AND 9007199254740991),
 binding_generation bigint NOT NULL CHECK(binding_generation BETWEEN 1 AND 9007199254740991),
 binding_sha256 bytea NOT NULL CHECK(octet_length(binding_sha256)=32),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.role_attempt(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,artifact_receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,subject,source_receipt_sha256) REFERENCES snapshot_v1.ga4_live_observation(tenant_id,subject,receipt_sha256),
 FOREIGN KEY(tenant_id,subject,account,grant_generation,binding_generation) REFERENCES snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation)
);
ALTER TABLE snapshot_v1.a13_ga4_lineage ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a13_ga4_lineage FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a13_ga4_lineage FROM PUBLIC;
CREATE POLICY a13_ga4_lineage_read ON snapshot_v1.a13_ga4_lineage FOR SELECT TO snapshot_owner
 USING(session_user IN ('a13_projection_writer','a13_customer_reader')
 AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.draft_subject',true),'')
 AND worker_actor=nullif(current_setting('smarton.draft_worker',true),''));
CREATE POLICY a13_ga4_lineage_insert ON snapshot_v1.a13_ga4_lineage FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'')
 AND worker_actor=nullif(current_setting('smarton.attempt_worker',true),''));
-- A13 display/collector definer can inspect only its derived tenant/subject
-- source scopes, and acquire row locks; WITH CHECK false prevents mutation.
DO $ga4pol$ DECLARE tab text; filter text; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant'] LOOP
  filter:=CASE WHEN tab='connector_grant' THEN ' AND source=''ga4_firebase''' ELSE '' END;
  EXECUTE format($q$CREATE POLICY a13_source_projection_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('a13_projection_writer','a13_customer_reader')
   AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.draft_subject',true),'')%s)$q$,tab,filter);
  IF tab IN ('ga4_live_binding','connector_grant') THEN
   EXECUTE format($q$CREATE POLICY a13_source_projection_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user IN ('a13_projection_writer','a13_customer_reader')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.draft_subject',true),'')%s) WITH CHECK(false)$q$,tab,filter);
  END IF;
 END LOOP;
END $ga4pol$;
-- This fixed internal helper is not a customer/worker API. The only
-- currently allowed sessions are the already constrained 021 definer calls.
-- No raw identifiers or source fields leave it.
CREATE FUNCTION snapshot_v1.a13_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('a13_projection_writer','a13_customer_reader')
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.draft_worker',true),'')
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 SELECT x.* INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk
 AND x.lease_generation=gen AND x.worker_actor=worker AND x.output_sha256=digest;
 IF NOT FOUND THEN RETURN false; END IF;
 -- Same replacement insertion advisory lock as 015/022. Lock order:
 -- exact source binding, then connector grant, then caller's membership/queue.
 PERFORM snapshot_v1.ga4_scope_lock(t,sub,l.account);
 SELECT x.* INTO b FROM snapshot_v1.ga4_live_binding x WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account
 AND x.grant_generation=l.grant_generation AND x.binding_generation=l.binding_generation AND x.binding_sha256=l.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT b.active THEN RETURN false; END IF;
 SELECT x.* INTO g FROM snapshot_v1.connector_grant x WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase'
 AND x.account=l.account AND x.generation=l.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'property:read:sessions' THEN RETURN false; END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok ok
 ON (ok.tenant_id,ok.subject,ok.receipt_sha256)=(x.tenant_id,x.subject,x.receipt_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.receipt_sha256=l.source_receipt_sha256
 AND x.grant_generation=l.grant_generation AND x.binding_generation=l.binding_generation AND x.binding_sha256=l.binding_sha256 AND ok.decision='OK';
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=b.time_zone) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 RETURN b.expires_at>instant AND g.expires_at>extract(epoch FROM instant)
 AND g.generation IS NOT DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x
  WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase' AND x.account=l.account)
 AND b.binding_generation IS NOT DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x
  WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.grant_generation=g.generation)
 AND o.as_of<=extract(epoch FROM instant) AND o.as_of>extract(epoch FROM instant)-172800
 AND o.day IS NOT DISTINCT FROM ((to_timestamp(o.as_of) AT TIME ZONE b.time_zone)::date-1);
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION snapshot_v1.promote_a13_draft(t text,sub text,jk text,worker text,gen bigint,digest_value text,account_value text,receipt_hex text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 ga snapshot_v1.ga4_live_observation%ROWTYPE; gb snapshot_v1.ga4_live_binding%ROWTYPE; gg snapshot_v1.connector_grant%ROWTYPE;
 instant timestamptz; next_revision bigint; receipt_id_value text;
 BEGIN
 IF session_user<>'a13_promotion_writer' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR worker !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest_value IS NULL OR digest_value !~ '^[a-f0-9]{64}$'
 OR account_value IS NULL OR account_value !~ '^[A-Za-z0-9_-]{1,96}$'
 OR receipt_hex IS NULL OR receipt_hex !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.promotion_subject',sub,true);
 -- Same attempt advisory lock, then lock mutable authority and queue. No external call.
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'A13' OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-attribution' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
 OR g.envelope_sha256<>'3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da'
 OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model THEN RETURN false; END IF;
 -- Lock GA4 scope BEFORE membership/queue, matching 015's lock order.
 PERFORM snapshot_v1.ga4_scope_lock(t,sub,account_value);
 SELECT * INTO ga FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND account=account_value AND receipt_sha256=decode(receipt_hex,'hex');
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.ga4_live_ok k WHERE k.tenant_id=t AND k.subject=sub AND k.receipt_sha256=ga.receipt_sha256 AND k.decision='OK') THEN RETURN false; END IF;
 SELECT * INTO gb FROM snapshot_v1.ga4_live_binding WHERE tenant_id=t AND subject=sub AND account=account_value AND grant_generation=ga.grant_generation
  AND binding_generation=ga.binding_generation AND binding_sha256=ga.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT gb.active THEN RETURN false; END IF;
 SELECT * INTO gg FROM snapshot_v1.connector_grant WHERE tenant_id=t AND subject=sub AND source='ga4_firebase' AND account=account_value AND generation=ga.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT gg.active OR gg.scope<>'property:read:sessions'
 OR gg.generation IS DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase' AND x.account=account_value)
 OR gb.binding_generation IS DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x WHERE x.tenant_id=t AND x.subject=sub AND x.account=account_value AND x.grant_generation=gg.generation)
 THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A13' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN false; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR UPDATE;
 IF NOT FOUND OR j.state<>'RUNNING' OR j.kind<>'strategy_draft' OR j.generation<>gen OR j.lease_owner IS DISTINCT FROM worker
 OR floor(extract(epoch FROM j.deadline))<>g.deadline OR floor(extract(epoch FROM j.lease_until))<>g.lease_until THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=jk;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.finished_at IS NULL OR a.lease_generation<>gen OR a.worker_actor<>worker
 OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id OR a.idempotency_key<>g.idempotency_key
 OR a.output_sha256 IS DISTINCT FROM digest_value OR a.raw_reply_sha256 IS NULL
 OR a.input_tokens IS NULL OR a.output_tokens IS NULL OR a.cost_microusd IS NULL
 OR a.input_tokens NOT BETWEEN 1 AND g.max_input_tokens OR a.output_tokens NOT BETWEEN 1 AND g.max_output_tokens
 OR a.cost_microusd NOT BETWEEN 0 AND g.reserved_microusd THEN RETURN false; END IF;
 IF p.request_sha256<>a.request_sha256 THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
 IF NOT FOUND OR b.held<h.amount THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN false; END IF;
 SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd
 AND u.input_tokens<=x.approved_input_tokens AND u.output_tokens<=x.max_output_tokens
 AND u.cost_microusd<=least(x.quoted_ceiling_microusd,x.owner_cap_microusd,x.reserved_microusd)) THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
 AND e.lease_generation=gen AND e.worker_actor=worker AND e.stage='PRECOMMIT' AND e.state='REVIEW_PENDING'
 AND e.request_sha256=a.request_sha256 AND e.output_sha256=digest_value)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
 AND e.lease_generation=gen AND e.worker_actor=worker AND e.stage='FINISH' AND e.state='REVIEW_PENDING'
 AND e.request_sha256=a.request_sha256 AND e.output_sha256=digest_value) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 IF ga.as_of>extract(epoch FROM instant) OR instant>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),gb.expires_at,to_timestamp(gg.expires_at),to_timestamp(ga.as_of+172800)) THEN RETURN false; END IF;
 receipt_id_value:='draft-'||digest_value;
 -- All mutations in one subtransaction. A conflict or expired fence rolls back the queue, event and receipt.
 BEGIN
  UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',revision=revision+1,producer=worker,
   draft_sha256=digest_value,lease_owner=NULL,lease_until=NULL
   WHERE tenant_id=t AND subject=sub AND request_key=jk AND state='RUNNING' AND generation=gen AND lease_owner=worker
   RETURNING revision INTO next_revision;
  IF NOT FOUND THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,sub,jk,next_revision,'REVIEW_PENDING');
  INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
   VALUES(t,receipt_id_value,sub,jk,gen,'A13_attribution_evidence',digest_value,'AGENT_ARTIFACT',worker,'A13');
  INSERT INTO snapshot_v1.a13_ga4_lineage(tenant_id,subject,job_id,lease_generation,worker_actor,output_sha256,artifact_receipt_id,
   account,source_receipt_sha256,grant_generation,binding_generation,binding_sha256)
  VALUES(t,sub,jk,gen,worker,digest_value,receipt_id_value,ga.account,ga.receipt_sha256,ga.grant_generation,ga.binding_generation,ga.binding_sha256);
  PERFORM snapshot_v1.artifact_log(t,worker,jk,receipt_id_value,'draft','registered');
  IF NOT snapshot_v1.recovery_is_open() OR clock_timestamp()>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),gb.expires_at,to_timestamp(gg.expires_at),to_timestamp(ga.as_of+172800))
  THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN false;
 END;
 RETURN true;
 END; $fn$;

CREATE OR REPLACE FUNCTION snapshot_v1.a13_projection_lineage(t text,s text,j text,w text,generation_value bigint)
 RETURNS TABLE(output_digest text,input_count bigint,output_count bigint,cost_value bigint,review_state text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_grant%ROWTYPE; job snapshot_v1.queue_job%ROWTYPE; a snapshot_v1.role_attempt%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 approval snapshot_v1.production_provider_approval%ROWTYPE; draft snapshot_v1.artifact_receipt%ROWTYPE; source_digest text;
 BEGIN
 IF session_user NOT IN ('a13_projection_writer','a13_customer_reader')
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR generation_value NOT BETWEEN 1 AND 2 OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.draft_worker',w,true);
 -- Scope lock and source row locks precede membership/queue locks.
 SELECT l.output_sha256 INTO source_digest FROM snapshot_v1.a13_ga4_lineage l
 WHERE l.tenant_id=t AND l.subject=s AND l.job_id=j AND l.lease_generation=generation_value AND l.worker_actor=w;
 IF NOT FOUND OR NOT snapshot_v1.a13_source_lineage_current(t,s,j,w,generation_value,source_digest) THEN RETURN; END IF;
 SELECT x.* INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT x.* INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A13' THEN RETURN; END IF;
 SELECT x.* INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN; END IF;
 SELECT x.* INTO job FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 IF NOT FOUND OR job.kind<>'strategy_draft' OR job.state NOT IN ('REVIEW_PENDING','ACCEPTED') OR job.generation<>generation_value
 OR job.producer IS DISTINCT FROM w OR job.draft_sha256 IS NULL THEN RETURN; END IF;
 SELECT x.* INTO g FROM snapshot_v1.role_attempt_grant x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.lease_generation=generation_value FOR SHARE;
 IF NOT FOUND OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear OR NOT g.inputs_reviewed OR g.worker_actor<>w
 OR g.role<>'A13' OR g.skill<>'marketing-attribution' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
 OR g.envelope_sha256<>'3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da'
 OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN; END IF;
 SELECT x.* INTO a FROM snapshot_v1.role_attempt x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.finished_at IS NULL OR a.lease_generation<>generation_value
 OR a.worker_actor<>w OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id
 OR a.idempotency_key<>g.idempotency_key OR a.output_sha256 IS DISTINCT FROM job.draft_sha256 OR a.raw_reply_sha256 IS NULL
 OR a.input_tokens IS NULL OR a.output_tokens IS NULL OR a.cost_microusd IS NULL
 OR a.input_tokens NOT BETWEEN 1 AND g.max_input_tokens OR a.output_tokens NOT BETWEEN 1 AND g.max_output_tokens
 OR a.cost_microusd NOT BETWEEN 0 AND g.reserved_microusd THEN RETURN; END IF;
 SELECT x.* INTO approval FROM snapshot_v1.production_provider_approval x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.lease_generation=generation_value FOR SHARE;
 -- Historical dispatch/approval expiration is not a fresh provider call;
 -- active revocation flags still fence visibility.
 IF NOT FOUND OR NOT approval.active OR approval.authority_sha256<>a.authority_sha256 OR approval.request_sha256<>a.request_sha256 OR approval.model<>g.model THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
  USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
  WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.request_sha256=a.request_sha256
  AND x.payload_sha256=approval.payload_sha256 AND x.configuration_sha256=approval.configuration_sha256
  AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd
  AND u.input_tokens<=x.approved_input_tokens AND u.output_tokens<=x.max_output_tokens
  AND u.cost_microusd<=least(x.quoted_ceiling_microusd,x.owner_cap_microusd,x.reserved_microusd)) THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=s AND e.job_id=j
  AND e.lease_generation=generation_value AND e.worker_actor=w AND e.stage='PRECOMMIT' AND e.state='REVIEW_PENDING'
  AND e.request_sha256=a.request_sha256 AND e.output_sha256=a.output_sha256)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=s AND e.job_id=j
  AND e.lease_generation=generation_value AND e.worker_actor=w AND e.stage='FINISH' AND e.state='REVIEW_PENDING'
  AND e.request_sha256=a.request_sha256 AND e.output_sha256=a.output_sha256) THEN RETURN; END IF;
 SELECT x.* INTO draft FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.job_subject=s AND x.job_key=j
 AND x.generation=generation_value AND x.actor_id=w AND x.actor_role='A13' AND x.kind='A13_attribution_evidence'
 AND x.provenance='AGENT_ARTIFACT' AND x.digest=a.output_sha256;
 IF NOT FOUND THEN RETURN; END IF;
 -- Reject any FAIL. ACCEPTED requires exact independent PASS + test receipt;
 -- it still remains A13 analysis, never a final GM strategy.
 IF EXISTS(SELECT 1 FROM snapshot_v1.artifact_receipt r WHERE r.tenant_id=t AND r.target_id=draft.receipt_id AND r.verdict='FAIL') THEN RETURN; END IF;
 IF job.state='ACCEPTED' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.artifact_receipt r JOIN snapshot_v1.artifact_receipt e
  ON e.tenant_id=r.tenant_id AND e.receipt_id=r.evidence_id
  WHERE r.tenant_id=t AND r.job_subject=s AND r.job_key=j AND r.generation=generation_value
  AND r.actor_role='A15' AND r.actor_id=job.reviewer AND r.provenance='INDEPENDENT_VERDICT' AND r.verdict='PASS'
  AND r.target_id=draft.receipt_id AND r.target_sha256=draft.digest AND r.target_producer=w
  AND e.job_subject=s AND e.job_key=j AND e.generation=generation_value AND e.provenance='VERIFIED_TEST_EVIDENCE'
  AND e.actor_role='EVIDENCE' AND e.target_id=draft.receipt_id AND e.target_sha256=draft.digest AND e.target_producer=w
  AND e.actor_id NOT IN (w,r.actor_id)) THEN RETURN; END IF;
 IF q.expires_at<=clock_timestamp() OR a.output_sha256 IS DISTINCT FROM source_digest
 OR NOT snapshot_v1.a13_source_lineage_current(t,s,j,w,generation_value,a.output_sha256) THEN RETURN; END IF;
 RETURN QUERY SELECT a.output_sha256,a.input_tokens,a.output_tokens,a.cost_microusd,job.state;
 END; $fn$;

CREATE OR REPLACE FUNCTION snapshot_v1.publish_a13_projection(t text,s text,j text,w text,g bigint,raw bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE line record; doc jsonb; action_row jsonb; action_code text; artifact_hash text;
 codes text[]:=ARRAY[]::text[]; seen jsonb:='[]'::jsonb; conf numeric; existing snapshot_v1.a13_draft_projection%ROWTYPE;
 BEGIN
 IF session_user<>'a13_projection_writer' OR raw IS NULL OR octet_length(raw) NOT BETWEEN 1 AND 65536
 OR current_setting('log_parameter_max_length',true) IS DISTINCT FROM '0'
 OR current_setting('log_parameter_max_length_on_error',true) IS DISTINCT FROM '0'
 THEN RETURN false; END IF;
 -- Defense in depth only: the collector verifies these settings BEFORE
 -- reading bytes and binding. This guard cannot prevent pre-bind logging.
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.draft_subject',s,true);
 SELECT * INTO line FROM snapshot_v1.a13_projection_lineage(t,s,j,w,g);
 IF NOT FOUND OR encode(sha256(raw),'hex') IS DISTINCT FROM line.output_digest THEN RETURN false; END IF;
 -- Hash equality is against the exact canonical normalized output digest
 -- committed by the real model execution gate, not a caller-supplied digest.
 -- No raw bytes are written into any table or output.
 doc:=convert_from(raw,'UTF8')::jsonb;
 IF jsonb_typeof(doc) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(doc))<>14 OR NOT doc ?& ARRAY[
   'result_schema_version','status','evidence_ids','proposed_actions','artifact_hashes','confidence','blockers','next_task_proposals',
   'route','usage','skill','skill_sha256','role','role_envelope_sha256'] THEN RETURN false; END IF;
 IF doc->'result_schema_version' IS DISTINCT FROM '1'::jsonb OR doc->>'status' IS DISTINCT FROM 'DRAFT'
 OR doc->>'role' IS DISTINCT FROM 'A13' OR doc->>'skill' IS DISTINCT FROM 'marketing-attribution'
 OR doc->>'skill_sha256' IS DISTINCT FROM 'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
 OR doc->>'role_envelope_sha256' IS DISTINCT FROM '3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da'
 OR doc->>'route' IS DISTINCT FROM 'gpt-primary' OR doc->'blockers' IS DISTINCT FROM '[]'::jsonb
 OR doc->'next_task_proposals' IS DISTINCT FROM '[]'::jsonb
 OR doc->'usage' IS DISTINCT FROM jsonb_build_object('input_tokens',line.input_count,'output_tokens',line.output_count,'cost_microusd',line.cost_value)
 OR jsonb_typeof(doc->'confidence') IS DISTINCT FROM 'number' OR jsonb_typeof(doc->'evidence_ids') IS DISTINCT FROM 'array'
 OR jsonb_typeof(doc->'artifact_hashes') IS DISTINCT FROM 'array' OR jsonb_typeof(doc->'proposed_actions') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
 conf:=(doc->>'confidence')::numeric;
 IF conf NOT BETWEEN 0 AND 1 OR jsonb_array_length(doc->'evidence_ids')<>3 OR jsonb_array_length(doc->'artifact_hashes')>3
 OR jsonb_array_length(doc->'proposed_actions')>16 THEN RETURN false; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(doc->'evidence_ids') e(v) WHERE jsonb_typeof(e.v)<>'string' OR (e.v#>>'{}') !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$')
 OR (SELECT count(DISTINCT e.v) FROM jsonb_array_elements(doc->'evidence_ids') e(v))<>3
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(doc->'artifact_hashes') e(v) WHERE jsonb_typeof(e.v)<>'string' OR (e.v#>>'{}') !~ '^[a-f0-9]{64}$')
 OR (SELECT count(DISTINCT e.v) FROM jsonb_array_elements(doc->'artifact_hashes') e(v))<>jsonb_array_length(doc->'artifact_hashes') THEN RETURN false; END IF;
 FOR action_row IN SELECT v FROM jsonb_array_elements(doc->'proposed_actions') e(v) LOOP
   IF jsonb_typeof(action_row) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
   IF (SELECT count(*) FROM jsonb_object_keys(action_row))<>2 OR NOT action_row ?& ARRAY['action','artifact_hash']
   OR jsonb_typeof(action_row->'action') IS DISTINCT FROM 'string' THEN RETURN false; END IF;
   action_code:=action_row->>'action';artifact_hash:=action_row->>'artifact_hash';
   IF action_code NOT IN ('draft_attribution_evidence','read_authorized_aggregate')
   OR (action_row->'artifact_hash' IS DISTINCT FROM 'null'::jsonb AND (jsonb_typeof(action_row->'artifact_hash') IS DISTINCT FROM 'string'
     OR artifact_hash !~ '^[a-f0-9]{64}$' OR NOT (doc->'artifact_hashes') @> jsonb_build_array(artifact_hash)))
   OR seen @> jsonb_build_array(action_row) THEN RETURN false; END IF;
   seen:=seen||jsonb_build_array(action_row);
   IF NOT action_code=ANY(codes) THEN codes:=array_append(codes,action_code); END IF;
 END LOOP;
 INSERT INTO snapshot_v1.a13_draft_projection(tenant_id,subject,job_id,lease_generation,worker_actor,output_sha256,action_codes,model_confidence,evidence_count)
 VALUES(t,s,j,g,w,line.output_digest,codes,conf,3) ON CONFLICT DO NOTHING;
 SELECT x.* INTO existing FROM snapshot_v1.a13_draft_projection x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j;
 IF NOT FOUND OR (existing.lease_generation,existing.worker_actor,existing.output_sha256,existing.action_codes,existing.model_confidence,existing.evidence_count)
 IS DISTINCT FROM (g,w,line.output_digest,codes,conf,3)
 OR NOT snapshot_v1.a13_source_lineage_current(t,s,j,w,g,line.output_digest)
 THEN RAISE EXCEPTION 'projection unavailable' USING ERRCODE='P0002'; END IF;
 RETURN true;
 EXCEPTION WHEN data_exception OR no_data_found THEN RETURN false;
 END; $fn$;

CREATE OR REPLACE FUNCTION snapshot_v1.read_customer_a13_projection(d bytea)
 RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE ss snapshot_v1.customer_session%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 job snapshot_v1.queue_job%ROWTYPE; pr snapshot_v1.a13_draft_projection%ROWTYPE; line record;
 BEGIN
 IF session_user<>'a13_customer_reader' OR d IS NULL OR octet_length(d)<>32 THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 PERFORM set_config('smarton.draft_digest',encode(d,'hex'),true);
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.draft_subject','',true);PERFORM set_config('smarton.draft_worker','',true);
 IF NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 SELECT x.* INTO ss FROM snapshot_v1.customer_session x WHERE x.token_digest=d;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.draft_subject',ss.subject,true);
 SELECT x.* INTO ss FROM snapshot_v1.customer_session x WHERE x.token_digest=d FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 SELECT x.* INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 -- Latest admitted job only; no stale fallback if the latest is incomplete.
 SELECT x.* INTO job FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject
 AND x.kind='strategy_draft' ORDER BY x.created_at DESC,x.request_key DESC LIMIT 1;
 IF NOT FOUND OR job.state NOT IN ('REVIEW_PENDING','ACCEPTED') OR job.producer IS NULL
 OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject
   AND x.kind='strategy_draft' AND x.created_at=job.created_at AND x.request_key<>job.request_key)
 THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 SELECT x.* INTO pr FROM snapshot_v1.a13_draft_projection x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.job_id=job.request_key;
 IF NOT FOUND THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 SELECT * INTO line FROM snapshot_v1.a13_projection_lineage(ss.tenant_id,ss.subject,job.request_key,job.producer,job.generation);
 IF NOT FOUND THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 IF ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 IF pr.output_sha256 IS DISTINCT FROM line.output_digest OR pr.lease_generation<>job.generation
 OR pr.worker_actor IS DISTINCT FROM job.producer
 OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject
   AND x.kind='strategy_draft' AND x.created_at>=job.created_at AND x.request_key<>job.request_key)
 THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 -- Final exact source and clock fence after the last latest-row check.
 IF NOT snapshot_v1.a13_source_lineage_current(ss.tenant_id,ss.subject,job.request_key,job.producer,job.generation,line.output_digest)
 THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
 IF ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('kind','A13_ANALYSIS_DRAFT','source','OPENAI_GPT',
 'actionCodes',to_jsonb(pr.action_codes),'modelConfidence',pr.model_confidence,'evidenceCount',pr.evidence_count,
 'reviewState',line.review_state,'finalStrategy',false);
 END; $fn$;
-- Replacement preserves exact existing role grants; no new executable
-- function is granted to any external role.
RESET ROLE;
COMMIT;
