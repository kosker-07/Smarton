-- Review-only; requires 024 exact A13 current-lineage gate. No provider,
-- reservation, queue mutation or customer credential access by caller.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.gm_evidence_bundle(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,scope_grant_id text NOT NULL CHECK(scope_grant_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 brand_version bigint NOT NULL CHECK(brand_version>0),brand_sha256 text NOT NULL CHECK(brand_sha256 ~ '^[a-f0-9]{64}$'),
 goal_version bigint NOT NULL CHECK(goal_version>0),goal_sha256 text NOT NULL CHECK(goal_sha256 ~ '^[a-f0-9]{64}$'),
 period_start date NOT NULL CHECK(extract(day FROM period_start)=1),
 owner_cap_minor bigint NOT NULL CHECK(owner_cap_minor BETWEEN 1 AND 9007199254740991),
 server_receipt_sha256 text NOT NULL CHECK(server_receipt_sha256 ~ '^[a-f0-9]{64}$'),
 customer_cap_minor bigint NOT NULL CHECK(customer_cap_minor BETWEEN 1 AND 9007199254740991),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 active boolean NOT NULL DEFAULT true,model_input_authorized boolean NOT NULL CHECK(model_input_authorized),
 CHECK(expires_at>approved_at AND expires_at<=approved_at+interval '24 hours'),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.gm_evidence_handoff(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 kind text NOT NULL CHECK(kind IN ('A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report')),
 source_job snapshot_v1.label NOT NULL,source_generation bigint NOT NULL CHECK(source_generation BETWEEN 1 AND 2),
 receipt_id text NOT NULL,output_sha256 text NOT NULL CHECK(output_sha256 ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(tenant_id,subject,job_id,kind),UNIQUE(tenant_id,subject,job_id,source_job),
 UNIQUE(tenant_id,subject,job_id,receipt_id),UNIQUE(tenant_id,subject,job_id,output_sha256),
 CHECK(source_job<>job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.gm_evidence_bundle(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,source_job) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_evidence_bundle','gm_evidence_handoff'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  EXECUTE format($q$CREATE POLICY gm_approved_insert ON snapshot_v1.%I FOR INSERT TO gm_evidence_approver
    WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab);
  EXECUTE format($q$CREATE POLICY gm_approved_read ON snapshot_v1.%I FOR SELECT TO gm_evidence_approver
    USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab);
  EXECUTE format($q$CREATE POLICY gm_readiness_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
    USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY gm_bundle_revoke ON snapshot_v1.gm_evidence_bundle FOR UPDATE TO gm_evidence_approver
 USING(active AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))
 WITH CHECK(NOT active AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''));
CREATE POLICY gm_bundle_active_insert ON snapshot_v1.gm_evidence_bundle AS RESTRICTIVE FOR INSERT TO gm_evidence_approver WITH CHECK(active AND model_input_authorized);
GRANT USAGE ON SCHEMA snapshot_v1 TO gm_evidence_approver,gm_readiness_reader;
GRANT SELECT ON snapshot_v1.gm_evidence_bundle,snapshot_v1.gm_evidence_handoff TO gm_evidence_approver;
GRANT INSERT(tenant_id,subject,job_id,worker_actor,scope_grant_id,brand_version,brand_sha256,goal_version,goal_sha256,period_start,owner_cap_minor,server_receipt_sha256,customer_cap_minor,expires_at,model_input_authorized) ON snapshot_v1.gm_evidence_bundle TO gm_evidence_approver;
GRANT INSERT ON snapshot_v1.gm_evidence_handoff TO gm_evidence_approver;
CREATE POLICY gm_bundle_read_lock ON snapshot_v1.gm_evidence_bundle FOR UPDATE TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),'')) WITH CHECK(false);
GRANT UPDATE(active) ON snapshot_v1.gm_evidence_bundle TO gm_evidence_approver;
-- No direct read for customer role. Scope derived only from exact session digest.
CREATE POLICY gm_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND encode(token_digest,'hex')=current_setting('smarton.gm_digest',true));
CREATE POLICY gm_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND encode(token_digest,'hex')=current_setting('smarton.gm_digest',true)) WITH CHECK(false);
CREATE POLICY gm_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY gm_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
DO $read$ DECLARE tab text; col text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt'] LOOP
  col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
  EXECUTE format($q$CREATE POLICY gm_readiness_source ON snapshot_v1.%I FOR SELECT TO snapshot_owner
    USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND %I=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab,col);
 END LOOP;
END $read$;
CREATE POLICY gm_queue_read_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),'')) WITH CHECK(false);
CREATE POLICY gm_owner_cap_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner USING(session_user='gm_readiness_reader');
CREATE POLICY gm_alloc_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(session_user='gm_readiness_reader');
-- A fixed owner-only lookup produces a status but never returns profile
-- payload, cap amount, credential ref, ciphertext or customer record.
RESET ROLE;
SET LOCAL ROLE profile_owner;
CREATE POLICY gm_profile_read ON profile_v1.profile FOR SELECT TO profile_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''));
CREATE POLICY gm_profile_revoke_read ON profile_v1.revocation FOR SELECT TO profile_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''));
CREATE POLICY gm_profile_approval_read ON profile_v1.approval FOR SELECT TO profile_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''));
CREATE POLICY gm_profile_use_read ON profile_v1.approval_use FOR SELECT TO profile_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''));
CREATE FUNCTION profile_v1.gm_pinned_status(t text,k text,v bigint,h text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user<>'gm_readiness_reader' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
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
REVOKE ALL ON FUNCTION profile_v1.gm_pinned_status(text,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA profile_v1 TO snapshot_owner;
GRANT EXECUTE ON FUNCTION profile_v1.gm_pinned_status(text,text,bigint,text) TO snapshot_owner;
RESET ROLE;
SET LOCAL ROLE snapshot_owner;
-- Exact 024 function reused for the new bounded status-only reader; no direct EXEC.
CREATE POLICY gm_a13_lineage_read ON snapshot_v1.a13_ga4_lineage FOR SELECT TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.gm_subject',true),'') AND worker_actor=nullif(current_setting('smarton.draft_worker',true),''));
DO $ga$ DECLARE tab text; filt text; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant'] LOOP
  filt:=CASE WHEN tab='connector_grant' THEN ' AND source=''ga4_firebase''' ELSE '' END;
  EXECUTE format($q$CREATE POLICY gm_a13_ga4_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND subject=nullif(current_setting('smarton.gm_subject',true),'')%s)$q$,tab,filt);
  IF tab IN ('ga4_live_binding','connector_grant') THEN
   EXECUTE format($q$CREATE POLICY gm_a13_ga4_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.gm_subject',true),'')%s) WITH CHECK(false)$q$,tab,filt);
  END IF;
 END LOOP;
END $ga$;
CREATE OR REPLACE FUNCTION snapshot_v1.a13_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('a13_projection_writer','a13_customer_reader','gm_readiness_reader')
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
-- Verify exact source attempt and independent accepted evidence rather than
-- queue status alone. A13 additionally requires current 024 source lineage.
CREATE FUNCTION snapshot_v1.gm_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user<>'gm_readiness_reader' THEN RETURN 'MISSING'; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=sub AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 role_value:=split_part(k,'_',1);
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=h.source_job;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>h.source_generation OR j.draft_sha256 IS DISTINCT FROM h.output_sha256 THEN RETURN 'MISSING'; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=h.receipt_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role=role_value AND actor_id=j.producer AND kind=k AND provenance='AGENT_ARTIFACT' AND digest=h.output_sha256;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation;
 IF NOT FOUND OR g.fixture_only OR g.role<>role_value OR g.worker_actor<>d.actor_id OR NOT g.inputs_reviewed OR g.version<>'w10-v1' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
  OR NOT ((role_value='A01' AND g.skill='marketing-competitor-profiling' AND g.skill_sha256='29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2' AND g.envelope_sha256='e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853') OR
 (role_value='A02' AND g.skill='marketing-customer-research' AND g.skill_sha256='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0' AND g.envelope_sha256='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c') OR
 (role_value='A13' AND g.skill='marketing-attribution' AND g.skill_sha256='e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80' AND g.envelope_sha256='3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da') OR
 (role_value='A14' AND g.skill='marketing-analytics' AND g.skill_sha256='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7' AND g.envelope_sha256='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169')) THEN RETURN 'MISSING'; END IF;
 IF NOT g.active OR NOT g.kill_switch_clear OR d.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN 'EXPIRED'; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=h.source_job;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256 IS DISTINCT FROM d.digest OR a.worker_actor<>d.actor_id
 OR a.lease_generation<>g.lease_generation OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id THEN RETURN 'MISSING'; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation;
 IF NOT FOUND OR p.authority_sha256<>a.authority_sha256 OR p.request_sha256<>a.request_sha256 OR p.model<>g.model THEN RETURN 'MISSING'; END IF;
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
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=verdict.evidence_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=d.receipt_id
  AND target_sha256=d.digest AND target_producer=d.actor_id AND actor_id NOT IN (d.actor_id,verdict.actor_id);
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN 'EXPIRED'; END IF;
 -- No derived A13 availability if GA4 lineage has been revoked or stale.
 IF role_value='A13' THEN
  PERFORM set_config('smarton.draft_subject',sub,true);PERFORM set_config('smarton.draft_worker',d.actor_id,true);
  IF NOT snapshot_v1.a13_source_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_handoff_status(text,text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.read_gm_evidence_readiness(digest_value bytea) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE ss snapshot_v1.customer_session%ROWTYPE; m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 j snapshot_v1.queue_job%ROWTYPE; b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; total numeric; allocated bigint;
 values_obj jsonb:='{}'; k text; value text; ready boolean;
 keys text[]:=ARRAY['versioned_brand_facts','approved_goals_caps','A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'];
 BEGIN
 IF session_user<>'gm_readiness_reader' OR digest_value IS NULL OR octet_length(digest_value)<>32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 PERFORM set_config('smarton.gm_digest',encode(digest_value,'hex'),true);
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.gm_subject','',true);
 -- Digest-only discovery first. The existing restrictive session UPDATE
 -- policy requires tenant GUC for a subsequent row lock; never lock first.
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=digest_value;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.gm_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=digest_value FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
 -- Latest requested strategy only; no stale fallback to an older bundle.
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=ss.tenant_id AND subject=ss.subject ORDER BY created_at DESC,request_key DESC LIMIT 1;
 IF FOUND AND NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.created_at=j.created_at AND x.request_key<>j.request_key)
 THEN SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND job_id=j.request_key FOR SHARE; END IF;
 FOREACH k IN ARRAY keys LOOP
   value:='MISSING';
   IF b.job_id IS NOT NULL THEN
    IF NOT b.active OR b.expires_at<=clock_timestamp() OR NOT b.model_input_authorized OR NOT snapshot_v1.artifact_actor_role(ss.tenant_id,b.worker_actor,'GM') THEN value:='EXPIRED';
    ELSIF k='versioned_brand_facts' THEN value:=profile_v1.gm_pinned_status(ss.tenant_id,'brand',b.brand_version,b.brand_sha256);
    ELSIF k='approved_goals_caps' THEN
      value:=profile_v1.gm_pinned_status(ss.tenant_id,'goal',b.goal_version,b.goal_sha256);
      IF value='READY' THEN
       SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=b.period_start;
       IF NOT FOUND OR p.server_charge_minor IS NULL THEN value:='MISSING';
       ELSIF b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN value:='EXPIRED';
       ELSE
        SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=ss.tenant_id;
        IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS NULL THEN value:='MISSING';
        ELSIF v.monthly_cap_minor<>b.customer_cap_minor THEN value:='EXPIRED';
        ELSE
         SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=ss.tenant_id) INTO total,allocated
          FROM snapshot_v1.tenant_model_allocation WHERE period_start=b.period_start;
         IF allocated IS NULL OR allocated<=0 OR allocated<b.customer_cap_minor OR total+p.server_charge_minor>p.cap_minor THEN value:='MISSING'; END IF;
        END IF;
       END IF;
      END IF;
    ELSE value:=snapshot_v1.gm_handoff_status(ss.tenant_id,ss.subject,j.request_key,k); END IF;
   END IF;
   values_obj:=values_obj||jsonb_build_object(k,value);
 END LOOP;
 ready:=NOT EXISTS(SELECT 1 FROM jsonb_each_text(values_obj) x WHERE x.value<>'READY');
 IF j.request_key IS NOT NULL AND EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject
   AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>j.request_key))) THEN
  values_obj:='{}';FOREACH k IN ARRAY keys LOOP values_obj:=values_obj||jsonb_build_object(k,'MISSING');END LOOP;ready:=false;
 END IF;
 IF b.job_id IS NOT NULL AND b.expires_at<=clock_timestamp() THEN
  values_obj:='{}';FOREACH k IN ARRAY keys LOOP values_obj:=values_obj||jsonb_build_object(k,'EXPIRED');END LOOP;ready:=false;
 END IF;
 IF ss.expires_at<=clock_timestamp() OR q.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('kind','GM_EVIDENCE_READINESS','inputs',values_obj,'allEvidenceReady',ready,'generationAuthorized',false);
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.read_gm_evidence_readiness(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_evidence_readiness(bytea) TO gm_readiness_reader;
COMMIT;
