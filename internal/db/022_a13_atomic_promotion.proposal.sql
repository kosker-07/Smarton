-- Review-only proposal. No canonical ledger change or role provisioning.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY a13_promotion_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),'')));
CREATE POLICY a13_promotion_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),''))) WITH CHECK(false);
DO $pol$ DECLARE tab text; col text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt'] LOOP
  EXECUTE format($q$CREATE POLICY a13_promotion_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND subject=nullif(current_setting('smarton.promotion_subject',true),''))$q$,tab);
  IF tab IN ('queue_grant','role_attempt_grant','production_provider_approval') THEN
   EXECUTE format($q$CREATE POLICY a13_promotion_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.promotion_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $pol$;
DO $ga4pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant'] LOOP
  EXECUTE format($q$CREATE POLICY a13_promotion_ga4_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.promotion_subject',true),''))$q$,tab);
  IF tab IN ('ga4_live_binding','connector_grant') THEN
   EXECUTE format($q$CREATE POLICY a13_promotion_ga4_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.promotion_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $ga4pol$;
CREATE POLICY a13_promotion_job_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='RUNNING'
 AND lease_owner=nullif(current_setting('smarton.attempt_worker',true),''))
 WITH CHECK(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING'
 AND producer=nullif(current_setting('smarton.attempt_worker',true),''));
CREATE POLICY a13_promotion_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING');
CREATE POLICY a13_promotion_receipt_insert ON snapshot_v1.artifact_receipt FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),'') AND actor_id=nullif(current_setting('smarton.attempt_worker',true),'')
 AND actor_role='A13' AND provenance='AGENT_ARTIFACT' AND kind='A13_attribution_evidence');
CREATE POLICY a13_promotion_receipt_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
 USING(session_user='a13_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),''));
CREATE FUNCTION snapshot_v1.promote_a13_draft(t text,sub text,jk text,worker text,gen bigint,digest_value text,account_value text,receipt_hex text)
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
  PERFORM snapshot_v1.artifact_log(t,worker,jk,receipt_id_value,'draft','registered');
  IF NOT snapshot_v1.recovery_is_open() OR clock_timestamp()>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),gb.expires_at,to_timestamp(gg.expires_at),to_timestamp(ga.as_of+172800))
  THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN false;
 END;
 RETURN true;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.promote_a13_draft(text,text,text,text,bigint,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a13_promotion_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.promote_a13_draft(text,text,text,text,bigint,text,text,text) TO a13_promotion_writer;
COMMIT;
