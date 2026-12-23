-- 044 additive GM worker; no shared attempt/dispatch functions replaced.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_hold_approval','gm_hold_binding','gm_evidence_seal'] LOOP
 EXECUTE format($q$CREATE POLICY gm_worker_bound_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
 USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY gm_worker_approval_lock ON snapshot_v1.gm_hold_approval FOR UPDATE TO snapshot_owner
 USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),'')) WITH CHECK(false);
DO $pol$ DECLARE tab text; col text; filt text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_evidence_bundle','gm_evidence_handoff','queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','a13_ga4_lineage','ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant'] LOOP
  col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
  filt:=CASE WHEN tab='connector_grant' THEN ' AND source=''ga4_firebase''' ELSE '' END;
  EXECUTE format($q$CREATE POLICY gm_worker_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND %I=nullif(current_setting('smarton.gm_subject',true),'')%s)$q$,tab,col,filt);
  IF tab IN ('gm_evidence_bundle','queue_job','queue_grant','role_attempt_grant','production_provider_approval','ga4_live_binding','connector_grant') THEN
   EXECUTE format($q$CREATE POLICY gm_worker_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND %I=nullif(current_setting('smarton.gm_subject',true),'')%s) WITH CHECK(false)$q$,tab,col,filt);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY gm_worker_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY gm_worker_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY gm_worker_owner_cap_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner USING(session_user IN ('role_attempt_runtime','gm_promotion_writer'));
CREATE POLICY gm_worker_owner_cap_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner USING(session_user IN ('role_attempt_runtime','gm_promotion_writer')) WITH CHECK(false);
CREATE POLICY gm_worker_alloc_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(session_user IN ('role_attempt_runtime','gm_promotion_writer'));
RESET ROLE;
SET LOCAL ROLE profile_owner;
DO $pr$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['profile','revocation','approval','approval_use'] LOOP
  EXECUTE format($q$CREATE POLICY gm_worker_profile_read ON profile_v1.%I FOR SELECT TO profile_owner
   USING(session_user IN ('role_attempt_runtime','gm_promotion_writer') AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''))$q$,tab);
 END LOOP;
END $pr$;

CREATE FUNCTION profile_v1.gm_worker_pinned_status(t text,k text,v bigint,h text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR k NOT IN ('brand','goal') OR v IS NULL OR h IS NULL OR h !~ '^[a-f0-9]{64}$' THEN RETURN 'MISSING'; END IF;
 PERFORM set_config('smarton.gm_profile_tenant',t,true);
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,54119019));
 SELECT * INTO p FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 IF NOT FOUND OR profile_v1._hash(p.payload)<>h OR NOT profile_v1._payload_ok(k,p.payload)
 OR NOT EXISTS(SELECT 1 FROM profile_v1.approval_use u JOIN profile_v1.approval a ON a.approval_digest=u.approval_digest
 WHERE u.tenant_id=t AND u.kind=k AND u.version=v AND u.operation='import' AND a.tenant_id=t AND a.kind=k AND a.operation='import'
 AND a.payload_sha256=h AND a.valid_until=p.valid_until AND a.source_key=p.source_key) THEN RETURN 'MISSING'; END IF;
 IF p.valid_until<=extract(epoch FROM clock_timestamp()) OR EXISTS(SELECT 1 FROM profile_v1.revocation r WHERE r.tenant_id=t AND r.kind=k AND r.version=v)
 OR v IS DISTINCT FROM (SELECT max(x.version) FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k) THEN RETURN 'EXPIRED'; END IF;
 RETURN 'READY';
 END; $fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_worker_pinned_status(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION profile_v1.gm_worker_pinned_status(text,text,bigint,text) TO snapshot_owner;
CREATE FUNCTION profile_v1.gm_worker_pinned_payload(t text,k text,v bigint,h text) RETURNS bytea
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') OR profile_v1.gm_worker_pinned_status(t,k,v,h)<>'READY' THEN RETURN NULL; END IF;
 SELECT * INTO p FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 IF NOT FOUND OR p.valid_until<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN convert_to(p.payload::text,'UTF8');
 END; $fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_worker_pinned_payload(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION profile_v1.gm_worker_pinned_payload(text,text,bigint,text) TO snapshot_owner;
CREATE FUNCTION profile_v1.gm_worker_pinned_expiry(t text,k text,v bigint,h text) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE until_value bigint;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') OR profile_v1.gm_worker_pinned_status(t,k,v,h)<>'READY' THEN RETURN NULL; END IF;
 SELECT valid_until INTO until_value FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 RETURN until_value;
 END; $fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_worker_pinned_expiry(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION profile_v1.gm_worker_pinned_expiry(text,text,bigint,text) TO snapshot_owner;

RESET ROLE;
SET LOCAL ROLE snapshot_owner;
CREATE FUNCTION snapshot_v1.gm_worker_a13_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer')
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
REVOKE ALL ON FUNCTION snapshot_v1.gm_worker_a13_lineage_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.gm_worker_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') THEN RETURN 'MISSING'; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=sub AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 role_value:=split_part(k,'_',1);
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation FOR SHARE;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation FOR SHARE;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=h.source_job FOR SHARE;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>h.source_generation OR j.draft_sha256 IS DISTINCT FROM h.output_sha256 THEN RETURN 'MISSING'; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=h.receipt_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role=role_value AND actor_id=j.producer AND kind=k AND provenance='AGENT_ARTIFACT' AND digest=h.output_sha256;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF g.fixture_only OR g.role<>role_value OR g.worker_actor<>d.actor_id OR NOT g.inputs_reviewed OR g.version<>'w10-v1' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
  OR NOT ((role_value='A01' AND g.skill='marketing-competitor-profiling' AND g.skill_sha256='29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2' AND g.envelope_sha256='e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853') OR
 (role_value='A02' AND g.skill='marketing-customer-research' AND g.skill_sha256='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0' AND g.envelope_sha256='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c') OR
 (role_value='A13' AND g.skill='marketing-attribution' AND g.skill_sha256='e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80' AND g.envelope_sha256='3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da') OR
 (role_value='A14' AND g.skill='marketing-analytics' AND g.skill_sha256='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7' AND g.envelope_sha256='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169')) THEN RETURN 'MISSING'; END IF;
 IF NOT g.active OR NOT g.kill_switch_clear OR d.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN 'EXPIRED'; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=h.source_job;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256 IS DISTINCT FROM d.digest OR a.worker_actor<>d.actor_id
 OR a.lease_generation<>g.lease_generation OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id THEN RETURN 'MISSING'; END IF;
 IF p.authority_sha256<>a.authority_sha256 OR p.request_sha256<>a.request_sha256 OR p.model<>g.model THEN RETURN 'MISSING'; END IF;
 IF NOT p.active OR NOT snapshot_v1.artifact_actor_role(t,d.actor_id,role_value) THEN RETURN 'EXPIRED'; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=h.source_job AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN 'MISSING'; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=h.source_job
 AND z.lease_generation=h.source_generation AND z.worker_actor=d.actor_id AND z.stage='PRECOMMIT' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=h.source_job
 AND z.lease_generation=h.source_generation AND z.worker_actor=d.actor_id AND z.stage='FINISH' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest) THEN RETURN 'MISSING'; END IF;
 SELECT r.* INTO verdict FROM snapshot_v1.artifact_receipt r WHERE r.tenant_id=t AND r.job_subject=sub AND r.job_key=h.source_job AND r.generation=h.source_generation
  AND r.actor_id=j.reviewer AND r.actor_role='A15' AND r.kind='A15_exact_artifact_verdict' AND r.provenance='INDEPENDENT_VERDICT'
  AND r.target_id=d.receipt_id AND r.target_sha256=d.digest AND r.target_producer=d.actor_id AND r.verdict='PASS';
 IF NOT FOUND OR verdict.actor_id=d.actor_id THEN RETURN 'MISSING'; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=verdict.evidence_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=d.receipt_id
  AND target_sha256=d.digest AND target_producer=d.actor_id AND actor_id NOT IN (d.actor_id,verdict.actor_id);
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN 'EXPIRED'; END IF;
 -- No derived A13 availability if GA4 lineage has been revoked or stale.
 IF role_value='A13' THEN
  PERFORM set_config('smarton.draft_subject',sub,true);PERFORM set_config('smarton.draft_worker',d.actor_id,true);
  IF NOT snapshot_v1.gm_worker_a13_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_worker_handoff_status(text,text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.gm_worker_bundle_digest(t text,sub text,jk text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; handoffs jsonb; n bigint;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
 SELECT count(*),jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind)
 INTO n,handoffs FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk;
 IF n<>4 THEN RETURN NULL; END IF;
 RETURN encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
 b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,
 extract(epoch FROM b.expires_at),handoffs)::text,'UTF8')),'hex');
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_worker_bundle_digest(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.gm_worker_input_proof(t text,sub text,jk text,w text,scope_id text,expected_generation bigint,phase text)
 RETURNS TABLE(seal_sha256 text,source_tuple_sha256 text,expires_at bigint,source_descriptors jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; m snapshot_v1.membership%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; alloc bigint; total numeric;
 g snapshot_v1.gm_evidence_handoff%ROWTYPE; a snapshot_v1.artifact_receipt%ROWTYPE; src text; brand bytea; goals bytea; cap_contents bytea; expiry bigint; brand_exp bigint; goal_exp bigint; source_exp bigint; ga4_exp bigint; sealed_sha text; refs jsonb; full_refs jsonb;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR phase IS NULL OR phase NOT IN ('PLANNED','RUNNING') OR expected_generation IS NULL OR expected_generation NOT BETWEEN 1 AND 2 OR w IS DISTINCT FROM nullif(current_setting('smarton.gm_worker',true),'') OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.gm_subject',sub,true);
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR b.worker_actor<>w OR b.scope_grant_id<>scope_id OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN; END IF;
 sealed_sha:=snapshot_v1.gm_worker_bundle_digest(t,sub,jk);
 IF sealed_sha IS NULL OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal s WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk AND s.bundle_sha256=sealed_sha) THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=b.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL OR b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_GM' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR SHARE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.deadline<=clock_timestamp()
 OR (phase='PLANNED' AND (j.state<>'PLANNED' OR j.generation+1<>expected_generation
  OR j.lease_owner IS NOT NULL OR j.lease_until IS NOT NULL OR (j.retry_at IS NOT NULL AND j.retry_at>clock_timestamp())))
 OR (phase='RUNNING' AND (j.state<>'RUNNING' OR j.generation<>expected_generation OR j.lease_owner IS DISTINCT FROM w OR j.lease_until IS NULL OR j.lease_until<=clock_timestamp())) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=sub AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>jk))) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS DISTINCT FROM b.customer_cap_minor THEN RETURN; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t) INTO total,alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=b.period_start;
 IF alloc IS DISTINCT FROM b.customer_cap_minor OR total+p.server_charge_minor>p.cap_minor THEN RETURN; END IF;
 -- Do not disclose even one payload until all four accepted source receipts
 -- and both current approved profile versions match the same bundle.
 FOREACH src IN ARRAY ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'] LOOP
  IF snapshot_v1.gm_worker_handoff_status(t,sub,jk,src)<>'READY' THEN RETURN; END IF;
 END LOOP;
 brand:=profile_v1.gm_worker_pinned_payload(t,'brand',b.brand_version,b.brand_sha256);
 goals:=profile_v1.gm_worker_pinned_payload(t,'goal',b.goal_version,b.goal_sha256);
 IF brand IS NULL OR goals IS NULL OR encode(sha256(brand),'hex')<>b.brand_sha256 OR encode(sha256(goals),'hex')<>b.goal_sha256 THEN RETURN; END IF;
 cap_contents:=convert_to(jsonb_build_object('goals',convert_from(goals,'UTF8')::jsonb,'currency','USD','owner_cap_minor',b.owner_cap_minor,
  'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',p.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),
  'goal_version',b.goal_version)::text,'UTF8');
 brand_exp:=profile_v1.gm_worker_pinned_expiry(t,'brand',b.brand_version,b.brand_sha256);
 goal_exp:=profile_v1.gm_worker_pinned_expiry(t,'goal',b.goal_version,b.goal_sha256);
 SELECT min(floor(extract(epoch FROM a0.issued_at+interval '24 hours'))::bigint) INTO source_exp
 FROM snapshot_v1.gm_evidence_handoff s JOIN snapshot_v1.artifact_receipt a0 ON a0.tenant_id=s.tenant_id AND a0.receipt_id=s.receipt_id
 WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk;
 SELECT least(floor(extract(epoch FROM gb.expires_at))::bigint,cg.expires_at,o.as_of+172800) INTO ga4_exp
 FROM snapshot_v1.gm_evidence_handoff s JOIN snapshot_v1.a13_ga4_lineage l ON l.tenant_id=s.tenant_id AND l.subject=s.subject AND l.job_id=s.source_job AND l.lease_generation=s.source_generation AND l.output_sha256=s.output_sha256
 JOIN snapshot_v1.ga4_live_binding gb ON gb.tenant_id=l.tenant_id AND gb.subject=l.subject AND gb.account=l.account AND gb.grant_generation=l.grant_generation AND gb.binding_generation=l.binding_generation AND gb.binding_sha256=l.binding_sha256
 JOIN snapshot_v1.connector_grant cg ON cg.tenant_id=l.tenant_id AND cg.subject=l.subject AND cg.account=l.account AND cg.source='ga4_firebase' AND cg.generation=l.grant_generation
 JOIN snapshot_v1.ga4_live_observation o ON o.tenant_id=l.tenant_id AND o.subject=l.subject AND o.account=l.account AND o.receipt_sha256=l.source_receipt_sha256
 WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk AND s.kind='A13_attribution_evidence';
 IF brand_exp IS NULL OR goal_exp IS NULL OR source_exp IS NULL OR ga4_exp IS NULL THEN RETURN; END IF;
 expiry:=least(floor(extract(epoch FROM least(b.expires_at,q.expires_at,j.deadline,CASE WHEN phase='RUNNING' THEN j.lease_until ELSE j.deadline END)))::bigint,brand_exp,goal_exp,source_exp,ga4_exp);
 IF expiry<=extract(epoch FROM clock_timestamp()) OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=sub AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>jk))) THEN RETURN; END IF;
 -- The two committed versioned-profile descriptors and four exact
 -- handoff descriptors are hashed in deterministic kind order. No payload
 -- or private receipt metadata is disclosed by this proof function.
 SELECT jsonb_agg(jsonb_build_array(x.kind,x.receipt_id,x.output_sha256) ORDER BY x.kind) INTO refs
 FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk;
 IF refs IS NULL OR jsonb_array_length(refs)<>4 THEN RETURN; END IF;
 SELECT jsonb_agg(z.val ORDER BY (z.val->>0) COLLATE "C") INTO full_refs FROM jsonb_array_elements(
 refs||jsonb_build_array(jsonb_build_array('versioned_brand_facts','brand-v'||b.brand_version||'-'||b.brand_sha256,b.brand_sha256),
 jsonb_build_array('approved_goals_caps','goals-v'||b.goal_version||'-'||encode(sha256(cap_contents),'hex'),encode(sha256(cap_contents),'hex')))) AS z(val);
 IF jsonb_array_length(full_refs)<>6 THEN RETURN; END IF;
 RETURN QUERY SELECT sealed_sha,encode(sha256(convert_to(full_refs::text,'UTF8')),'hex'),expiry,full_refs;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_worker_input_proof(text,text,text,text,text,bigint,text) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.gm_bound_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,authority_sha text,phase text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.gm_hold_approval%ROWTYPE; proof record;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR phase NOT IN ('PLANNED','RUNNING') THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.gm_worker',w,true);PERFORM set_config('smarton.gm_subject',s,true);
 SELECT x.* INTO a FROM snapshot_v1.gm_hold_approval x JOIN snapshot_v1.gm_hold_binding y USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g FOR SHARE OF x;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.authority_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,authority_sha) THEN RETURN NULL; END IF;
 SELECT * INTO proof FROM snapshot_v1.gm_worker_input_proof(t,s,j,w,scope_id,g,phase);
 IF NOT FOUND OR (proof.seal_sha256,proof.source_tuple_sha256) IS DISTINCT FROM (a.seal_sha,a.source_tuple_sha) OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,proof.expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN least(a.grant_expiry,a.reservation_expiry,a.lease_until,proof.expires_at);
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_bound_sources_current(text,text,text,text,bigint,text,bigint,text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.customer_vault_gm_ready(t text,sub text,jk text,worker text,ref_value text,config_hash text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 PERFORM set_config('smarton.gm_subject',sub,true);PERFORM set_config('smarton.gm_worker',worker,true);
 IF session_user<>'role_attempt_runtime' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
  OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
  OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.owner_model_cap_current(t) THEN RETURN false; END IF;
 RETURN EXISTS(
   SELECT 1 FROM snapshot_v1.customer_api_vault v
   JOIN snapshot_v1.production_provider_approval p ON p.tenant_id=v.tenant_id AND p.credential_ref=v.key_ref
   JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(p.tenant_id,p.subject,p.job_id,p.lease_generation)
   JOIN snapshot_v1.budget b ON b.tenant_id=v.tenant_id AND b.kind='operating' AND b.currency='USD'
      AND b.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
   JOIN snapshot_v1.reservation r ON r.tenant_id=b.tenant_id AND (r.kind,r.period_start,r.currency)=(b.kind,b.period_start,b.currency) AND r.request_key=g.reservation_id
   JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(r.tenant_id,r.request_key)
   JOIN snapshot_v1.queue_grant q ON q.tenant_id=g.tenant_id AND q.subject=g.subject
   JOIN snapshot_v1.queue_job j ON j.tenant_id=g.tenant_id AND j.subject=g.subject AND j.request_key=g.job_id
   JOIN snapshot_v1.membership m ON m.tenant_id=g.tenant_id AND m.subject=g.subject
   JOIN snapshot_v1.membership w ON w.tenant_id=g.tenant_id AND w.subject=g.worker_actor
   WHERE v.tenant_id=t AND v.active AND v.monthly_cap_minor IS NOT NULL AND v.key_ref=ref_value
    AND p.subject=sub AND p.job_id=jk AND p.active AND p.configuration_sha256=config_hash AND p.expires_at>clock_timestamp()
    AND g.worker_actor=worker AND g.active AND g.kill_switch_clear AND NOT g.fixture_only AND g.authority_sha256=p.authority_sha256 AND g.model=p.model
    AND m.active AND w.active AND w.member_role='artifact_producer_GM' AND g.role='GM'
    AND j.deadline>clock_timestamp()
    AND ((j.state ='PLANNED' AND g.lease_generation=j.generation+1)
         OR (j.state='RUNNING' AND g.lease_generation=j.generation AND j.lease_owner=worker AND j.lease_until>clock_timestamp()))
    AND q.active AND q.expires_at>clock_timestamp() AND least(g.deadline,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
    AND b.cap<=v.monthly_cap_minor AND p.owner_cap_microusd::numeric<=v.monthly_cap_minor::numeric*10000
    AND o.state='HELD' AND r.amount::numeric*10000=g.reserved_microusd::numeric AND b.held>=r.amount
    AND EXISTS(SELECT 1 FROM snapshot_v1.gm_hold_approval ha JOIN snapshot_v1.gm_hold_binding hb USING(tenant_id,subject,job_id,generation,reservation_id)
       WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=g.lease_generation
       AND (ha.worker_actor,ha.scope_id,ha.scope_generation,ha.job_sha,ha.authority_sha,ha.reservation_id,ha.amount*10000,ha.model,ha.config_sha,ha.credential_ref)
       =(worker,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,p.configuration_sha256,p.credential_ref) AND ha.provider_owner_ceiling_microusd=p.owner_cap_microusd)
    AND snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,g.lease_generation,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,CASE WHEN j.state='RUNNING' THEN 'RUNNING' ELSE 'PLANNED' END) IS NOT NULL
 );
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_vault_gm_ready(text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.customer_vault_gm_ready(text,text,text,text,text,text) TO role_attempt_runtime;
CREATE FUNCTION snapshot_v1.claim_preapproved_a14(t text,sub text,jk text,worker text,scope_id text,ref_value text,config_hash text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 next_gen bigint; next_rev bigint; instant timestamptz; expiry timestamptz; source_expiry bigint;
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
 IF NOT snapshot_v1.customer_vault_gm_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
 IF NOT FOUND OR j.state <>'PLANNED' OR j.generation>=2 THEN RETURN NULL; END IF;
 next_gen:=j.generation+1;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'GM' OR g.scope_grant_id<>scope_id OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-marketing-plan' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30'
 OR g.envelope_sha256<>'50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca'
 OR g.policy_version<>'gm-strategy-v2' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN NULL; END IF;
 source_expiry:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,next_gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'PLANNED');
 IF source_expiry IS NULL THEN RETURN NULL; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model
 OR p.configuration_sha256<>config_hash OR p.credential_ref<>ref_value OR p.approved_input_tokens>g.max_input_tokens THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_GM' THEN RETURN NULL; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR UPDATE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.state <>'PLANNED' OR j.generation+1<>next_gen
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
 IF NOT snapshot_v1.customer_vault_gm_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 instant:=clock_timestamp(); expiry:=to_timestamp(g.lease_until);
 -- A fixed whole-second value already present in signed authority. Never
 -- extend it, claim stale plans, or reduce required checks to a time tolerance.
 IF expiry<=instant+interval '15 seconds' OR expiry>instant+interval '60 seconds' OR expiry>j.deadline
 OR expiry>least(p.expires_at,q.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry)) THEN RETURN NULL; END IF;
 BEGIN
  UPDATE snapshot_v1.queue_job SET state='RUNNING',revision=revision+1,generation=next_gen,lease_owner=worker,
   lease_until=expiry,retry_at=NULL WHERE tenant_id=t AND subject=sub AND request_key=jk AND generation=next_gen-1
   AND state ='PLANNED' RETURNING revision INTO next_rev;
  IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,sub,jk,next_rev,'RUNNING');
  IF NOT snapshot_v1.recovery_is_open() OR expiry<=clock_timestamp()+interval '15 seconds'
  OR NOT snapshot_v1.customer_vault_gm_ready(t,sub,jk,worker,ref_value,config_hash)
  OR snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,next_gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING') IS NULL
  THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN NULL;
 END;
 RETURN next_gen;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.claim_preapproved_gm(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.claim_preapproved_gm(text,text,text,text,text,text,text) TO role_attempt_runtime;
CREATE POLICY gm_promotion_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),'')));
CREATE POLICY gm_promotion_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),''))) WITH CHECK(false);
DO $pol$ DECLARE tab text; col text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt'] LOOP
  EXECUTE format($q$CREATE POLICY gm_promotion_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND subject=nullif(current_setting('smarton.promotion_subject',true),''))$q$,tab);
  IF tab IN ('queue_grant','role_attempt_grant','production_provider_approval') THEN
   EXECUTE format($q$CREATE POLICY gm_promotion_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.promotion_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY gm_promotion_job_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='RUNNING'
 AND lease_owner=nullif(current_setting('smarton.attempt_worker',true),''))
 WITH CHECK(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING'
 AND producer=nullif(current_setting('smarton.attempt_worker',true),''));
CREATE POLICY gm_promotion_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING');
CREATE POLICY gm_promotion_receipt_insert ON snapshot_v1.artifact_receipt FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),'') AND actor_id=nullif(current_setting('smarton.attempt_worker',true),'')
 AND actor_role='GM' AND provenance='AGENT_ARTIFACT' AND kind='GM_strategy');
CREATE POLICY gm_promotion_receipt_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
 USING(session_user='gm_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),''));

CREATE TABLE snapshot_v1.gm_output_source(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,generation bigint NOT NULL,
 artifact_receipt_id text NOT NULL,source_kind text NOT NULL CHECK(source_kind IN ('versioned_brand_facts','approved_goals_caps','A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report')),
 source_id text NOT NULL,source_sha256 text NOT NULL CHECK(source_sha256 ~ '^[a-f0-9]{64}$'),
 seal_sha256 text NOT NULL CHECK(seal_sha256 ~ '^[a-f0-9]{64}$'),source_tuple_sha256 text NOT NULL CHECK(source_tuple_sha256 ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(tenant_id,subject,job_id,generation,source_kind),UNIQUE(tenant_id,subject,job_id,generation,source_id),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.gm_hold_binding(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,artifact_receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id));
ALTER TABLE snapshot_v1.gm_output_source ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.gm_output_source FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.gm_output_source FROM PUBLIC;
CREATE POLICY gm_output_source_read ON snapshot_v1.gm_output_source FOR SELECT TO snapshot_owner
 USING(session_user='gm_promotion_writer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.promotion_subject',true));
CREATE POLICY gm_output_source_insert ON snapshot_v1.gm_output_source FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='gm_promotion_writer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.promotion_subject',true));
CREATE FUNCTION snapshot_v1.promote_gm_draft(t text,sub text,jk text,worker text,gen bigint,digest_value text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 source_expiry bigint; source_proof record;
 instant timestamptz; next_revision bigint; receipt_id_value text;
 BEGIN
 IF session_user<>'gm_promotion_writer' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR worker !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest_value IS NULL OR digest_value !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.promotion_subject',sub,true);
 -- Same attempt advisory lock, then lock mutable authority and queue. No external call.
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'GM' OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-marketing-plan' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30'
 OR g.envelope_sha256<>'50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca'
 OR g.policy_version<>'gm-strategy-v2' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model THEN RETURN false; END IF;
 source_expiry:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
 IF source_expiry IS NULL OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_hold_approval ha JOIN snapshot_v1.gm_hold_binding hb USING(tenant_id,subject,job_id,generation,reservation_id) WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.reservation_id=g.reservation_id AND ha.authority_sha=g.authority_sha256) THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_GM' THEN RETURN false; END IF;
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
 IF instant>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry)) THEN RETURN false; END IF;
 SELECT * INTO source_proof FROM snapshot_v1.gm_worker_input_proof(t,sub,jk,worker,g.scope_grant_id,gen,'RUNNING');
 IF NOT FOUND OR jsonb_array_length(source_proof.source_descriptors)<>6 THEN RETURN false; END IF;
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
   VALUES(t,receipt_id_value,sub,jk,gen,'GM_strategy',digest_value,'AGENT_ARTIFACT',worker,'GM');
  INSERT INTO snapshot_v1.gm_output_source(tenant_id,subject,job_id,generation,artifact_receipt_id,source_kind,source_id,source_sha256,seal_sha256,source_tuple_sha256)
  SELECT t,sub,jk,gen,receipt_id_value,z.val->>0,z.val->>1,z.val->>2,source_proof.seal_sha256,source_proof.source_tuple_sha256
  FROM jsonb_array_elements(source_proof.source_descriptors) z(val);
  IF (SELECT count(*) FROM snapshot_v1.gm_output_source x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.generation=gen)<>6 THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
  PERFORM snapshot_v1.artifact_log(t,worker,jk,receipt_id_value,'draft','registered');
  IF NOT snapshot_v1.recovery_is_open() OR clock_timestamp()>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry))
  THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN false;
 END;
 RETURN true;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.promote_gm_draft(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO gm_promotion_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.promote_gm_draft(text,text,text,text,bigint,text) TO gm_promotion_writer;
COMMIT;
