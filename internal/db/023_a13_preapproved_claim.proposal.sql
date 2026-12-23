-- Review-only 023, requires separately reviewed 022. No canonical adoption.
-- Claim the precise preapproved lease epoch rather than inventing a new
-- timestamp after the request/authority digest is already approved.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY a13_preapproved_claim_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.claim_subject',true),'') AND request_key=nullif(current_setting('smarton.claim_job',true),'')
 AND state IN ('PLANNED','RETRY_WAIT'))
 WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.claim_subject',true),'') AND request_key=nullif(current_setting('smarton.claim_job',true),'')
 AND state='RUNNING' AND lease_owner=nullif(current_setting('smarton.attempt_worker',true),''));
CREATE POLICY a13_preapproved_claim_event ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.claim_subject',true),'') AND request_key=nullif(current_setting('smarton.claim_job',true),'')
 AND state='RUNNING');
CREATE FUNCTION snapshot_v1.claim_preapproved_a13(t text,sub text,jk text,worker text,scope_id text,ref_value text,config_hash text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 next_gen bigint; next_rev bigint; instant timestamptz; expiry timestamptz;
 BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR worker !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR ref_value IS NULL OR ref_value !~ '^ref-[A-Za-z0-9_-]{1,90}$' OR config_hash IS NULL OR config_hash !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.claim_subject',sub,true);
 PERFORM set_config('smarton.claim_job',jk,true);
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 -- Lock combined owner cap before budget/membership/queue locks.
 IF NOT snapshot_v1.customer_vault_worker_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
 IF NOT FOUND OR j.state NOT IN ('PLANNED','RETRY_WAIT') OR j.generation>=2 THEN RETURN NULL; END IF;
 next_gen:=j.generation+1;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'A13' OR g.scope_grant_id<>scope_id OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-attribution' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
 OR g.envelope_sha256<>'3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da'
 OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN NULL; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model
 OR p.configuration_sha256<>config_hash OR p.credential_ref<>ref_value OR p.approved_input_tokens>g.max_input_tokens THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A13' THEN RETURN NULL; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR UPDATE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.state NOT IN ('PLANNED','RETRY_WAIT') OR j.generation+1<>next_gen
 OR (j.retry_at IS NOT NULL AND j.retry_at>clock_timestamp())
 OR floor(extract(epoch FROM j.deadline))<>g.deadline
 OR (j.predecessor IS NOT NULL AND NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=sub AND z.request_key=j.predecessor AND z.state='ACCEPTED'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk) THEN RETURN NULL; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
 IF NOT FOUND OR b.held<h.amount THEN RETURN NULL; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN NULL; END IF;
 SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.customer_vault_worker_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 instant:=clock_timestamp(); expiry:=to_timestamp(g.lease_until);
 -- A fixed whole-second value already present in signed authority. Never
 -- extend it, claim stale plans, or reduce required checks to a time tolerance.
 IF expiry<=instant+interval '15 seconds' OR expiry>instant+interval '60 seconds' OR expiry>j.deadline
 OR expiry>least(p.expires_at,q.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at)) THEN RETURN NULL; END IF;
 BEGIN
  UPDATE snapshot_v1.queue_job SET state='RUNNING',revision=revision+1,generation=next_gen,lease_owner=worker,
   lease_until=expiry,retry_at=NULL WHERE tenant_id=t AND subject=sub AND request_key=jk AND generation=next_gen-1
   AND state IN ('PLANNED','RETRY_WAIT') RETURNING revision INTO next_rev;
  IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,sub,jk,next_rev,'RUNNING');
  IF NOT snapshot_v1.recovery_is_open() OR expiry<=clock_timestamp()+interval '15 seconds'
  OR NOT snapshot_v1.customer_vault_worker_ready(t,sub,jk,worker,ref_value,config_hash)
  THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN NULL;
 END;
 RETURN next_gen;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.claim_preapproved_a13(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.claim_preapproved_a13(text,text,text,text,text,text,text) TO role_attempt_runtime;
COMMIT;
