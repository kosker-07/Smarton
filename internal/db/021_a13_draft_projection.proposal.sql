-- REVIEW-ONLY proposed 021. Do not add to canonical migration plan or deploy.
-- Roles a13_projection_writer and a13_customer_reader provisioned separately.
-- No raw normalized bytes are persisted; only exact digest-bound projection.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.a13_draft_projection(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation BETWEEN 1 AND 2),
 worker_actor snapshot_v1.label NOT NULL, output_sha256 text NOT NULL CHECK(output_sha256 ~ '^[a-f0-9]{64}$'),
 action_codes text[] NOT NULL CHECK(cardinality(action_codes)<=2 AND action_codes <@ ARRAY['draft_attribution_evidence','read_authorized_aggregate']::text[]),
 model_confidence numeric NOT NULL CHECK(model_confidence BETWEEN 0 AND 1),
 evidence_count integer NOT NULL CHECK(evidence_count=3),
 projected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.role_attempt(tenant_id,subject,job_id));
ALTER TABLE snapshot_v1.a13_draft_projection ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a13_draft_projection FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a13_draft_projection FROM PUBLIC;
CREATE POLICY a13_proj_read ON snapshot_v1.a13_draft_projection FOR SELECT TO snapshot_owner
 USING(session_user IN ('a13_projection_writer','a13_customer_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.draft_subject',true),''));
CREATE POLICY a13_proj_insert ON snapshot_v1.a13_draft_projection FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a13_projection_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.draft_subject',true),''));
CREATE POLICY a13_customer_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='a13_customer_reader' AND encode(token_digest,'hex')=current_setting('smarton.draft_digest',true));
CREATE POLICY a13_customer_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='a13_customer_reader' AND encode(token_digest,'hex')=current_setting('smarton.draft_digest',true)) WITH CHECK(false);
CREATE POLICY a13_projection_membership_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('a13_projection_writer','a13_customer_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.draft_subject',true),''),nullif(current_setting('smarton.draft_worker',true),'')));
CREATE POLICY a13_projection_membership_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('a13_projection_writer','a13_customer_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.draft_subject',true),''),nullif(current_setting('smarton.draft_worker',true),''))) WITH CHECK(false);
DO $pol$ DECLARE tab text; col text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','artifact_receipt'] LOOP
  col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
  EXECUTE format($q$CREATE POLICY a13_projection_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('a13_projection_writer','a13_customer_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND %I=nullif(current_setting('smarton.draft_subject',true),''))$q$,tab,col);
  IF tab IN ('queue_job','queue_grant','role_attempt_grant','production_provider_approval') THEN
   EXECUTE format($q$CREATE POLICY a13_projection_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user IN ('a13_projection_writer','a13_customer_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND %I=nullif(current_setting('smarton.draft_subject',true),'')) WITH CHECK(false)$q$,tab,col);
  END IF;
 END LOOP;
END $pol$;

-- Internal only, invoked by fixed owner-definer routines. No direct role grants.
CREATE FUNCTION snapshot_v1.a13_projection_lineage(t text,s text,j text,w text,generation_value bigint)
 RETURNS TABLE(output_digest text,input_count bigint,output_count bigint,cost_value bigint,review_state text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_grant%ROWTYPE; job snapshot_v1.queue_job%ROWTYPE; a snapshot_v1.role_attempt%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 approval snapshot_v1.production_provider_approval%ROWTYPE; draft snapshot_v1.artifact_receipt%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a13_projection_writer','a13_customer_reader')
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR generation_value NOT BETWEEN 1 AND 2 OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.draft_worker',w,true);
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
 IF q.expires_at<=clock_timestamp() THEN RETURN; END IF;
 RETURN QUERY SELECT a.output_sha256,a.input_tokens,a.output_tokens,a.cost_microusd,job.state;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_projection_lineage(text,text,text,text,bigint) FROM PUBLIC;

-- Private collector obtains ONLY the committed digest and usage binding.
CREATE FUNCTION snapshot_v1.a13_projection_binding(t text,s text,j text,w text,g bigint)
 RETURNS TABLE(output_digest text,input_count bigint,output_count bigint,cost_value bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a13_projection_writer' THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.draft_subject',s,true);
 RETURN QUERY SELECT l.output_digest,l.input_count,l.output_count,l.cost_value FROM snapshot_v1.a13_projection_lineage(t,s,j,w,g) l;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_projection_binding(text,text,text,text,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.publish_a13_projection(t text,s text,j text,w text,g bigint,raw bytea)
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
 RETURN FOUND AND (existing.lease_generation,existing.worker_actor,existing.output_sha256,existing.action_codes,existing.model_confidence,existing.evidence_count)
 IS NOT DISTINCT FROM (g,w,line.output_digest,codes,conf,3);
 EXCEPTION WHEN data_exception THEN RETURN false;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.publish_a13_projection(text,text,text,text,bigint,bytea) FROM PUBLIC;

-- Only the actual current authenticated customer digest. No job selector.
CREATE FUNCTION snapshot_v1.read_customer_a13_projection(d bytea)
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
 SELECT x.* INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 -- Latest admitted job only; no stale fallback if the latest is incomplete.
 SELECT x.* INTO job FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject
 AND x.kind='strategy_draft' ORDER BY x.created_at DESC,x.request_key DESC LIMIT 1 FOR SHARE;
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
 RETURN QUERY SELECT 200,jsonb_build_object('kind','A13_ANALYSIS_DRAFT','source','OPENAI_GPT',
 'actionCodes',to_jsonb(pr.action_codes),'modelConfidence',pr.model_confidence,'evidenceCount',pr.evidence_count,
 'reviewState',line.review_state,'finalStrategy',false);
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.read_customer_a13_projection(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a13_projection_writer,a13_customer_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a13_projection_binding(text,text,text,text,bigint) TO a13_projection_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.publish_a13_projection(text,text,text,text,bigint,bytea) TO a13_projection_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_a13_projection(bytea) TO a13_customer_reader;
RESET ROLE;
COMMIT;
