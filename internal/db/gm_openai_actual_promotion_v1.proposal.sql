-- REVIEW ONLY actual GM canonical queue promotion, exact same response
-- terminal transaction. Six actual backlinks; no final A15 acceptance,
-- settlement, execution or publication.
BEGIN;
DO $p$ BEGIN
 IF (SELECT count(*) FROM (VALUES
 ('gm_openai_actual_response_v1.finalize(text,text,text,bigint,text,text,text)','8abb25d2220d5706466d197e657169d6293caa588d63b4d60f77371c2353a4e2'),
 ('snapshot_v1.promote_gm_draft(text,text,text,text,bigint,text)','338210fb5688d3197ebef026461f4b93dc53bc31654bc5ee604a1ccec8e0b8ea')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner')<>2
 THEN RAISE EXCEPTION 'actual GM canonical promotion prerequisites differ';END IF;
END $p$;
CREATE SCHEMA gm_openai_actual_promotion_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_actual_promotion_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_actual_promotion_v1.promoted(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_response_v1.finalized(scope_sha),tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 worker text NOT NULL,previous_revision bigint NOT NULL,lease_until bigint NOT NULL,digest text NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),
 seal text NOT NULL CHECK(seal~'^[a-f0-9]{64}$'),source_tuple text NOT NULL CHECK(source_tuple~'^[a-f0-9]{64}$'),sources jsonb NOT NULL CHECK(jsonb_array_length(sources)=6),
 source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),promoted_at timestamptz NOT NULL DEFAULT clock_timestamp());
ALTER TABLE gm_openai_actual_promotion_v1.promoted ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_actual_promotion_v1.promoted FORCE ROW LEVEL SECURITY;
REVOKE ALL ON gm_openai_actual_promotion_v1.promoted FROM PUBLIC;
CREATE POLICY marker_read ON gm_openai_actual_promotion_v1.promoted FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_promotion_scope',true));
CREATE POLICY marker_insert ON gm_openai_actual_promotion_v1.promoted FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_promotion_scope',true) AND source_xid=pg_current_xact_id());
CREATE POLICY gm_actual_promotion_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.finalized f JOIN gm_openai_actual_response_v1.binding b USING(scope_sha)
 WHERE f.source_xid=pg_current_xact_id() AND (b.tenant,b.subject,b.job,b.generation)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key,queue_job.generation)));
CREATE POLICY gm_actual_promotion_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.finalized f JOIN gm_openai_actual_response_v1.binding b USING(scope_sha)
 WHERE f.source_xid=pg_current_xact_id() AND (b.tenant,b.subject,b.job,b.generation)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key,queue_job.generation))) WITH CHECK(false);
CREATE POLICY gm_actual_promotion_queue_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(
 session_user='gm_hold_writer' AND state='RUNNING' AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.generation,x.previous_revision,x.worker,to_timestamp(x.lease_until))=
 (queue_job.tenant_id,queue_job.subject,queue_job.request_key,queue_job.generation,queue_job.revision,queue_job.lease_owner,queue_job.lease_until)))
 WITH CHECK(session_user='gm_hold_writer' AND state='REVIEW_PENDING' AND lease_owner IS NULL AND lease_until IS NULL AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.generation,x.previous_revision+1,x.worker,x.digest)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key,queue_job.generation,queue_job.revision,queue_job.producer,queue_job.draft_sha256)));
CREATE POLICY gm_actual_promotion_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND state='REVIEW_PENDING' AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.previous_revision+1)=(queue_event.tenant_id,queue_event.subject,queue_event.request_key,queue_event.revision)));
CREATE POLICY gm_actual_promotion_receipt_insert ON snapshot_v1.artifact_receipt FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND kind='GM_strategy' AND provenance='AGENT_ARTIFACT' AND actor_role='GM'
 AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.generation,x.worker,x.digest,'draft-'||x.digest)=(artifact_receipt.tenant_id,artifact_receipt.job_subject,artifact_receipt.job_key,artifact_receipt.generation,artifact_receipt.actor_id,artifact_receipt.digest,artifact_receipt.receipt_id)));
CREATE POLICY gm_actual_promotion_backlinks_insert ON snapshot_v1.gm_output_source FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x CROSS JOIN LATERAL jsonb_array_elements(x.sources) z WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.generation,'draft-'||x.digest,x.seal,x.source_tuple,z->>0,z->>1,z->>2)=
 (gm_output_source.tenant_id,gm_output_source.subject,gm_output_source.job_id,gm_output_source.generation,gm_output_source.artifact_receipt_id,gm_output_source.seal_sha256,gm_output_source.source_tuple_sha256,gm_output_source.source_kind,gm_output_source.source_id,gm_output_source.source_sha256)));
CREATE POLICY gm_actual_promotion_backlinks_read ON snapshot_v1.gm_output_source FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.generation)=(gm_output_source.tenant_id,gm_output_source.subject,gm_output_source.job_id,gm_output_source.generation)));
CREATE POLICY gm_actual_promotion_stop_scope ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_promotion_writer','queue_runtime','queue_reviewer','artifact_writer','role_attempt_runtime') AND (tenant_id,subject,request_key)=
 (current_setting('smarton.gm_actual_promotion_tenant',true),current_setting('smarton.gm_actual_promotion_subject',true),current_setting('smarton.gm_actual_promotion_job',true)));
CREATE FUNCTION snapshot_v1.gm_actual_promotion_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF OLD.state<>'RUNNING' OR NEW.state<>'REVIEW_PENDING' THEN RETURN NEW;END IF;
 IF session_user='gm_hold_writer' THEN
 IF EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted x WHERE x.source_xid=pg_current_xact_id()
 AND (x.tenant,x.subject,x.job,x.generation,x.previous_revision,x.worker,to_timestamp(x.lease_until))=(OLD.tenant_id,OLD.subject,OLD.request_key,OLD.generation,OLD.revision,OLD.lease_owner,OLD.lease_until)
 AND (x.previous_revision+1,x.worker,x.digest)=(NEW.revision,NEW.producer,NEW.draft_sha256) AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL) THEN RETURN NEW;END IF;
 RAISE EXCEPTION 'managed OpenAI GM promotion separately disabled' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.gm_actual_promotion_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.gm_actual_promotion_subject',NEW.subject,true);PERFORM set_config('smarton.gm_actual_promotion_job',NEW.request_key,true);
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.request_key)
 AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(m.tenant_id,m.subject,m.request_key))
 THEN RAISE EXCEPTION 'managed OpenAI GM promotion separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER zz_gm_actual_promotion_fence BEFORE UPDATE OF state ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_actual_promotion_fence();
CREATE FUNCTION gm_openai_actual_promotion_v1.promote_locked(t text,s text,j text,g bigint,h text,expected text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE f gm_openai_actual_response_v1.finalized%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;e gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE;o gm_openai_claim_only_v1.opened%ROWTYPE;a snapshot_v1.role_attempt%ROWTYPE;src jsonb;rev bigint;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_promotion_scope',h,true);
 SELECT * INTO f FROM gm_openai_actual_response_v1.finalized x WHERE x.scope_sha=h AND x.source_xid=pg_current_xact_id() AND x.confirmation_sha=expected;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE (x.scope_sha,x.tenant,x.subject,x.job,x.generation)=(h,t,s,j,g);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND OR (e.tenant,e.subject,e.job,e.generation,e.source_tuple,e.seal,e.authority_sha) IS DISTINCT FROM(t,s,j,g,c.source_tuple_sha,c.seal_sha,c.authority_sha) THEN RETURN false;END IF;
 IF gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'RUNNING') IS DISTINCT FROM true OR c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR UPDATE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO o FROM gm_openai_claim_only_v1.opened x WHERE x.scope_sha=h AND x.claimed;IF NOT FOUND THEN RETURN false;END IF;
 IF (q.state,q.kind,q.generation,q.revision,q.lease_owner,q.lease_until) IS DISTINCT FROM('RUNNING','strategy_draft',g,o.previous_revision+1,c.worker,to_timestamp(c.expiry)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,g);IF NOT FOUND OR (a.state,a.attempt_id,a.output_sha256,a.authority_sha256,a.worker_actor) IS DISTINCT FROM('REVIEW_PENDING',f.attempt_id,f.normalized_sha,c.authority_sha,c.worker) OR a.finished_at IS NULL THEN RETURN false;END IF;
 SELECT jsonb_agg(jsonb_build_array(z->>0,z->>1,z->>2) ORDER BY (z->>0) COLLATE "C") INTO src FROM jsonb_array_elements(e.sources) z;
 IF jsonb_array_length(src)<>6 OR encode(sha256(convert_to(src::text,'UTF8')),'hex')<>c.source_tuple_sha OR
 (SELECT array_agg(z->>0 ORDER BY (z->>0) COLLATE "C") FROM jsonb_array_elements(src) z) IS DISTINCT FROM ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report','approved_goals_caps','versioned_brand_facts'] THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_promotion_v1.promoted(scope_sha,tenant,subject,job,generation,worker,previous_revision,lease_until,digest,seal,source_tuple,sources)
 VALUES(h,t,s,j,g,c.worker,q.revision,c.expiry,f.normalized_sha,c.seal_sha,c.source_tuple_sha,src);
 UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',revision=revision+1,producer=c.worker,draft_sha256=f.normalized_sha,lease_owner=NULL,lease_until=NULL
 WHERE (tenant_id,subject,request_key,generation,state)=(t,s,j,g,'RUNNING') RETURNING revision INTO rev;
 IF NOT FOUND OR rev<>q.revision+1 THEN RAISE EXCEPTION 'GM actual promotion unavailable';END IF;
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,j,rev,'REVIEW_PENDING');
 INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
 VALUES(t,'draft-'||f.normalized_sha,s,j,g,'GM_strategy',f.normalized_sha,'AGENT_ARTIFACT',c.worker,'GM');
 INSERT INTO snapshot_v1.gm_output_source(tenant_id,subject,job_id,generation,artifact_receipt_id,source_kind,source_id,source_sha256,seal_sha256,source_tuple_sha256)
 SELECT t,s,j,g,'draft-'||f.normalized_sha,z->>0,z->>1,z->>2,c.seal_sha,c.source_tuple_sha FROM jsonb_array_elements(src) z;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>6 OR (SELECT count(*) FROM snapshot_v1.gm_output_source x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,g))<>6 THEN RAISE EXCEPTION 'GM actual promotion six sources unavailable';END IF;
 PERFORM snapshot_v1.artifact_log(t,c.worker,j,'draft-'||f.normalized_sha,'draft','registered');
 IF c.expiry<=extract(epoch FROM clock_timestamp()) OR NOT snapshot_v1.recovery_is_open() THEN RAISE EXCEPTION 'GM actual promotion no longer current';END IF;
 RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
CREATE OR REPLACE FUNCTION gm_openai_actual_response_v1.finalize(t text,s text,j text,g bigint,h text,expected text,proof text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a record;b gm_openai_actual_response_v1.binding%ROWTYPE;v gm_openai_actual_response_v1.confirmed%ROWTYPE;o gm_openai_actual_response_v1.observed%ROWTYPE;
 u gm_openai_actual_response_v1.usage_issued%ROWTYPE;r snapshot_v1.production_usage_receipt%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;
 e gm_raw_openai_purpose_v1.enrollment%ROWTYPE;hold gm_openai_hold_review_v1.binding%ROWTYPE;gr gm_openai_actual_grant_v1.binding%ROWTYPE;pr gm_openai_actual_provider_v1.binding%ROWTYPE;ar gm_openai_actual_attempt_v1.binding%ROWTYPE;lr gm_openai_actual_launch_v1.binding%ROWTYPE;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR coalesce(expected,'')!~'^[a-f0-9]{64}$' OR coalesce(proof,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-response:'||h,0)) OR EXISTS(SELECT FROM gm_openai_actual_response_v1.revoked x WHERE x.scope_sha=h)
 OR EXISTS(SELECT FROM gm_openai_actual_response_v1.finalized x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_actual_launch_v1.current_dispatch(t,s,j,g,h,'PRESEND');IF NOT FOUND OR NOT gm_openai_actual_launch_v1.approved(h,a.candidate_sha) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND OR (b.tenant,b.subject,b.job,b.generation,b.launch_sha,b.expiry) IS DISTINCT FROM(t,s,j,g,a.candidate_sha,a.lease_until) THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_actual_response_v1.confirmed x WHERE x.scope_sha=h;IF NOT FOUND OR v.confirmation_sha<>expected OR v.reviewer_login<>b.reviewer_login THEN RETURN false;END IF;
 SELECT * INTO o FROM gm_openai_actual_response_v1.observed x WHERE x.scope_sha=h;IF NOT FOUND OR (o.launch_sha,o.authority_sha) IS DISTINCT FROM(a.candidate_sha,a.authority_sha) THEN RETURN false;END IF;
 SELECT * INTO u FROM gm_openai_actual_response_v1.usage_issued x WHERE x.scope_sha=h;IF NOT FOUND OR u.confirmation_sha<>expected THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.production_usage_receipt x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR to_jsonb(r) IS DISTINCT FROM v.receipt_body OR u.receipt_sha<>encode(sha256(convert_to(v.receipt_body::text,'UTF8')),'hex')
 OR (r.request_sha256,r.payload_sha256,r.response_sha256,r.provider) IS DISTINCT FROM(a.request_sha,a.payload_sha,o.response_sha,'openai') THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO hold FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO gr FROM gm_openai_actual_grant_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO pr FROM gm_openai_actual_provider_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO ar FROM gm_openai_actual_attempt_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO lr FROM gm_openai_actual_launch_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF b.reviewer_actor IN (e.owner_actor,e.operator_actor,e.source_owner_actor,e.storage_owner_actor,e.config_reviewer,e.subject,e.worker,hold.reviewer_actor,cl.reviewer_actor,gr.reviewer_actor,pr.reviewer_actor,ar.reviewer_actor,lr.reviewer_actor)
 OR gm_openai_claim_only_v1.hmac32(cl.broker_key,convert_to('gm-actual-response-finalize-v1:'||h||':'||expected,'UTF8')) IS DISTINCT FROM proof OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_response_v1.finalized(scope_sha,confirmation_sha,receipt_sha,normalized_sha,attempt_id,request_sha,reply_sha,input_tokens,output_tokens,cost_microusd,issuer)
 VALUES(h,expected,u.receipt_sha,v.normalized_sha,a.attempt_id,a.request_sha,r.reply_sha256,r.input_tokens,r.output_tokens,r.cost_microusd,session_user);
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'PRECOMMIT','REVIEW_PENDING',a.request_sha,v.normalized_sha,expected);
 UPDATE snapshot_v1.role_attempt SET state='REVIEW_PENDING',finished_at=clock_timestamp(),output_sha256=v.normalized_sha,raw_reply_sha256=r.reply_sha256,input_tokens=r.input_tokens,output_tokens=r.output_tokens,cost_microusd=r.cost_microusd
 WHERE (tenant_id,subject,job_id,lease_generation,state)=(t,s,j,g,'PRESEND');
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>1 OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'GM actual terminal response no longer current';END IF;
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'FINISH','REVIEW_PENDING',a.request_sha,v.normalized_sha,expected);
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'FINAL','REVIEW_PENDING',a.request_sha,v.normalized_sha,expected);
 IF gm_openai_actual_promotion_v1.promote_locked(t,s,j,g,h,expected) IS DISTINCT FROM true THEN RAISE EXCEPTION 'GM actual terminal promotion unavailable';END IF;
 RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_promotion_fence() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_actual_promotion_v1 FROM PUBLIC;
-- Exact historical response/promotion marker is an additional final
-- current gate, not a replacement for canonical six-source/A15 receipts.
DO $p$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_final_receipts_current(text,text,text,bigint,text,text)')
 AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5f60159ab07d6c0e21c87b7561ec348c2770870b50591b45476fb71a1a0e0de5')
 THEN RAISE EXCEPTION 'GM actual final review prior proof differs';END IF;
END $p$;
CREATE POLICY gm_actual_final_promotion_read ON gm_openai_actual_promotion_v1.promoted FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND (tenant,subject,job)=(current_setting('smarton.gm_actual_final_tenant',true),current_setting('smarton.gm_actual_final_subject',true),current_setting('smarton.gm_actual_final_job',true)));
CREATE POLICY gm_actual_final_manifest_read ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND (tenant_id,subject,request_key)=(current_setting('smarton.gm_actual_final_tenant',true),current_setting('smarton.gm_actual_final_subject',true),current_setting('smarton.gm_actual_final_job',true)));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_hold_review_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_hold_review_v1.approved FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_hold_review_v1.revoked FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_claim_only_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_claim_only_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_grant_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_grant_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_provider_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_provider_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_attempt_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_attempt_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_launch_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_launch_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_response_v1.binding FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_response_v1.confirmed FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_response_v1.usage_issued FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_response_v1.finalized FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_scoped_read ON gm_openai_actual_response_v1.revoked FOR SELECT TO snapshot_owner USING(session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND scope_sha=current_setting('smarton.gm_actual_final_scope',true));
CREATE POLICY gm_actual_final_enrollment_read ON gm_raw_openai_purpose_v1.enrollment FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted p WHERE p.scope_sha=current_setting('smarton.gm_actual_final_scope',true)
 AND (p.tenant,p.subject,p.job,p.generation)=(enrollment.tenant,enrollment.subject,enrollment.job,enrollment.generation)));
CREATE POLICY gm_actual_final_membership_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=current_setting('smarton.gm_actual_final_tenant',true)
 AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted p WHERE p.scope_sha=current_setting('smarton.gm_actual_final_scope',true)));
CREATE POLICY gm_actual_final_membership_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=current_setting('smarton.gm_actual_final_tenant',true)
 AND EXISTS(SELECT FROM gm_openai_actual_promotion_v1.promoted p WHERE p.scope_sha=current_setting('smarton.gm_actual_final_scope',true))) WITH CHECK(false);
CREATE FUNCTION gm_openai_actual_promotion_v1.final_current(t text,s text,j text,g bigint,digest_value text,reviewer text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p gm_openai_actual_promotion_v1.promoted%ROWTYPE;e gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 b gm_openai_actual_response_v1.binding%ROWTYPE;v gm_openai_actual_response_v1.confirmed%ROWTYPE;u gm_openai_actual_response_v1.usage_issued%ROWTYPE;f gm_openai_actual_response_v1.finalized%ROWTYPE;
 ho gm_openai_hold_review_v1.binding%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;gr gm_openai_actual_grant_v1.binding%ROWTYPE;pr gm_openai_actual_provider_v1.binding%ROWTYPE;ar gm_openai_actual_attempt_v1.binding%ROWTYPE;lr gm_openai_actual_launch_v1.binding%ROWTYPE;h text;members text[];member_count integer;
BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_final_tenant',t,true);PERFORM set_config('smarton.gm_actual_final_subject',s,true);PERFORM set_config('smarton.gm_actual_final_job',j,true);
 SELECT * INTO p FROM gm_openai_actual_promotion_v1.promoted x WHERE (x.tenant,x.subject,x.job)=(t,s,j);
 IF NOT FOUND THEN
 RETURN NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(t,s,j)
 AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(t,s,j));
 END IF;
 IF (p.generation,p.digest) IS DISTINCT FROM(g,digest_value) THEN RETURN false;END IF;
 h:=p.scope_sha;PERFORM set_config('smarton.gm_actual_final_scope',h,true);
 -- Shared review-decision locks prevent concurrent revocation during the
 -- canonical final PASS transaction. Original execution lease is not renewed.
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm_final_approval:'||h,0))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-claim-only:'||h,0))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-grant:'||h,0))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-provider:'||h,0))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-attempt:'||h,0))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-launch:'||h,0))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-response:'||h,0)) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM gm_openai_hold_review_v1.approved x WHERE x.scope_sha=h) OR EXISTS(SELECT FROM gm_openai_hold_review_v1.revoked x WHERE x.scope_sha=h)
 OR NOT EXISTS(SELECT FROM gm_openai_claim_only_v1.decision x WHERE x.scope_sha=h AND x.action='approve') OR EXISTS(SELECT FROM gm_openai_claim_only_v1.decision x WHERE x.scope_sha=h AND x.action='revoke')
 OR NOT EXISTS(SELECT FROM gm_openai_actual_grant_v1.decision x WHERE x.scope_sha=h AND x.action='approve') OR EXISTS(SELECT FROM gm_openai_actual_grant_v1.decision x WHERE x.scope_sha=h AND x.action='revoke')
 OR NOT EXISTS(SELECT FROM gm_openai_actual_provider_v1.decision x WHERE x.scope_sha=h AND x.action='approve') OR EXISTS(SELECT FROM gm_openai_actual_provider_v1.decision x WHERE x.scope_sha=h AND x.action='revoke')
 OR NOT EXISTS(SELECT FROM gm_openai_actual_attempt_v1.decision x WHERE x.scope_sha=h AND x.action='approve') OR EXISTS(SELECT FROM gm_openai_actual_attempt_v1.decision x WHERE x.scope_sha=h AND x.action='revoke')
 OR NOT EXISTS(SELECT FROM gm_openai_actual_launch_v1.decision x WHERE x.scope_sha=h AND x.action='approve') OR EXISTS(SELECT FROM gm_openai_actual_launch_v1.decision x WHERE x.scope_sha=h AND x.action='revoke')
 OR EXISTS(SELECT FROM gm_openai_actual_response_v1.revoked x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_actual_response_v1.confirmed x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO u FROM gm_openai_actual_response_v1.usage_issued x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO f FROM gm_openai_actual_response_v1.finalized x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF (v.normalized_sha,f.normalized_sha,v.confirmation_sha,u.confirmation_sha,u.receipt_sha,f.receipt_sha,f.source_xid)
 IS DISTINCT FROM(digest_value,digest_value,f.confirmation_sha,f.confirmation_sha,encode(sha256(convert_to(v.receipt_body::text,'UTF8')),'hex'),encode(sha256(convert_to(v.receipt_body::text,'UTF8')),'hex'),p.source_xid) THEN RETURN false;END IF;
 SELECT * INTO ho FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO gr FROM gm_openai_actual_grant_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO pr FROM gm_openai_actual_provider_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO ar FROM gm_openai_actual_attempt_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO lr FROM gm_openai_actual_launch_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 members:=ARRAY[e.config_reviewer,ho.reviewer_actor,cl.reviewer_actor,gr.reviewer_actor,pr.reviewer_actor,ar.reviewer_actor,lr.reviewer_actor,b.reviewer_actor];
 SELECT count(*) INTO member_count FROM (SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=ANY(members) AND m.member_role='artifact_reviewer_A15' AND m.active FOR SHARE NOWAIT) z;
 IF member_count<>cardinality(members) THEN RETURN false;END IF;
 RETURN reviewer IS NOT NULL AND reviewer NOT IN(e.owner_actor,e.operator_actor,e.source_owner_actor,e.storage_owner_actor,e.config_reviewer,e.subject,e.worker,ho.reviewer_actor,cl.reviewer_actor,gr.reviewer_actor,pr.reviewer_actor,ar.reviewer_actor,lr.reviewer_actor,b.reviewer_actor);
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_receipts_current(t text,s text,j text,g bigint,digest_value text,reviewer text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE;proof snapshot_v1.artifact_receipt%ROWTYPE;verdict snapshot_v1.artifact_receipt%ROWTYPE;proof_sha text;n bigint;
 BEGIN
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.producer=reviewer OR reviewer=s OR (q.state='ACCEPTED' AND q.reviewer IS DISTINCT FROM reviewer)
 OR NOT snapshot_v1.artifact_actor_role(t,reviewer,'A15') THEN RETURN false; END IF;
 SELECT count(*),min(x.proof_base) INTO n,proof_sha FROM snapshot_v1.gm_final_source_rows(t,s,j,g,digest_value) x;
 IF n<>6 OR proof_sha IS NULL THEN RETURN false; END IF;
 SELECT * INTO verdict FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND target_id='draft-'||digest_value AND target_sha256=digest_value
 AND target_producer=q.producer AND actor_id=reviewer AND actor_role='A15' AND kind='A15_exact_artifact_verdict' AND provenance='INDEPENDENT_VERDICT' AND snapshot_v1.artifact_receipt.verdict='PASS';
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=verdict.evidence_id
 AND target_id='draft-'||digest_value AND target_sha256=digest_value AND target_producer=q.producer AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND kind='exact_test_evidence';
 IF NOT FOUND OR proof.actor_id IN (reviewer,q.producer,s) OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN false; END IF;
 IF gm_openai_actual_promotion_v1.final_current(t,s,j,g,digest_value,reviewer) IS DISTINCT FROM true THEN RETURN false;END IF;
 RETURN proof.digest=encode(sha256(convert_to('gm-final-content-pass-v1:'||proof_sha||':'||proof.actor_id,'UTF8')),'hex')
 AND verdict.digest=encode(sha256(convert_to('gm-final-independent-pass-v1:'||digest_value||':'||proof.digest||':'||reviewer,'UTF8')),'hex');
 END;$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_actual_promotion_v1 FROM PUBLIC;
COMMIT;
