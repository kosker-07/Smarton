-- 029 review overlay; apply only after exact 025+028. No reservation/dispatch authority.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','role_attempt_grant','production_provider_approval'] LOOP
  EXECUTE format($q$CREATE POLICY gm_readiness_source_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
 USING(session_user='gm_readiness_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),'')) WITH CHECK(false)$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY gm_readiness_owner_cap_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner
 USING(session_user='gm_readiness_reader') WITH CHECK(false);
CREATE OR REPLACE FUNCTION snapshot_v1.gm_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','gm_input_reader') THEN RETURN 'MISSING'; END IF;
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
  IF NOT snapshot_v1.a13_derived_source_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.read_gm_evidence_readiness(digest_value bytea) RETURNS TABLE(status integer,body jsonb)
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
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND kind='strategy_draft' ORDER BY created_at DESC,request_key DESC LIMIT 1;
 IF FOUND AND NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.kind='strategy_draft' AND x.created_at=j.created_at AND x.request_key<>j.request_key)
 THEN SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND job_id=j.request_key FOR SHARE; END IF;
 FOREACH k IN ARRAY keys LOOP
   value:='MISSING';
   IF b.job_id IS NOT NULL THEN
    IF NOT b.active OR b.expires_at<=clock_timestamp() OR NOT b.model_input_authorized OR NOT snapshot_v1.artifact_actor_role(ss.tenant_id,b.worker_actor,'GM') THEN value:='EXPIRED';
    ELSIF k='versioned_brand_facts' THEN value:=profile_v1.gm_pinned_status(ss.tenant_id,'brand',b.brand_version,b.brand_sha256);
    ELSIF k='approved_goals_caps' THEN
      value:=profile_v1.gm_pinned_status(ss.tenant_id,'goal',b.goal_version,b.goal_sha256);
      IF value='READY' THEN
       SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=b.period_start FOR SHARE;
       IF NOT FOUND OR p.server_charge_minor IS NULL THEN value:='MISSING';
       ELSIF b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN value:='EXPIRED';
       ELSE
        SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=ss.tenant_id FOR SHARE;
        IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS NULL THEN value:='MISSING';
        ELSIF v.monthly_cap_minor<>b.customer_cap_minor THEN value:='EXPIRED';
        ELSE
         SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=ss.tenant_id) INTO total,allocated
          FROM snapshot_v1.tenant_model_allocation WHERE period_start=b.period_start;
         IF allocated IS NULL OR allocated<=0 OR allocated<>b.customer_cap_minor OR total+p.server_charge_minor>p.cap_minor THEN value:='MISSING'; END IF;
        END IF;
       END IF;
      END IF;
    ELSE value:=snapshot_v1.gm_handoff_status(ss.tenant_id,ss.subject,j.request_key,k); END IF;
   END IF;
   values_obj:=values_obj||jsonb_build_object(k,value);
 END LOOP;
 ready:=NOT EXISTS(SELECT 1 FROM jsonb_each_text(values_obj) x WHERE x.value<>'READY');
 IF j.request_key IS NOT NULL AND EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject
   AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>j.request_key))) THEN
  values_obj:='{}';FOREACH k IN ARRAY keys LOOP values_obj:=values_obj||jsonb_build_object(k,'MISSING');END LOOP;ready:=false;
 END IF;
 IF b.job_id IS NOT NULL AND b.expires_at<=clock_timestamp() THEN
  values_obj:='{}';FOREACH k IN ARRAY keys LOOP values_obj:=values_obj||jsonb_build_object(k,'EXPIRED');END LOOP;ready:=false;
 END IF;
 IF ss.expires_at<=clock_timestamp() OR q.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('kind','GM_EVIDENCE_READINESS','inputs',values_obj,'allEvidenceReady',ready,'generationAuthorized',false);
 END; $fn$;

CREATE TABLE snapshot_v1.gm_evidence_seal(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 bundle_sha256 text NOT NULL CHECK(bundle_sha256 ~ '^[a-f0-9]{64}$'),
 sealed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.gm_evidence_bundle(tenant_id,subject,job_id));
ALTER TABLE snapshot_v1.gm_evidence_seal ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.gm_evidence_seal FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.gm_evidence_seal FROM PUBLIC;
CREATE POLICY gm_seal_read ON snapshot_v1.gm_evidence_seal FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_input_reader','gm_evidence_approver') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''));
CREATE POLICY gm_seal_insert ON snapshot_v1.gm_evidence_seal FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='gm_evidence_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''));
-- SECURITY DEFINER seal authority requires its own explicit hash confirmation.
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_evidence_bundle','gm_evidence_handoff'] LOOP
 EXECUTE format($q$CREATE POLICY gm_seal_source ON snapshot_v1.%I FOR SELECT TO snapshot_owner
 USING(session_user='gm_evidence_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY gm_seal_bundle_lock ON snapshot_v1.gm_evidence_bundle FOR UPDATE TO snapshot_owner
 USING(session_user='gm_evidence_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),'')) WITH CHECK(false);
-- Bundle immutability and four distinct constrained kinds imply exactly one each.
CREATE FUNCTION snapshot_v1.gm_bundle_digest(t text,sub text,jk text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; handoffs jsonb; n bigint;
 BEGIN
 IF session_user NOT IN ('gm_input_reader','gm_evidence_approver') THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
 SELECT count(*),jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind)
 INTO n,handoffs FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk;
 IF n<>4 THEN RETURN NULL; END IF;
 RETURN encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
 b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,
 extract(epoch FROM b.expires_at),handoffs)::text,'UTF8')),'hex');
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_bundle_digest(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.seal_gm_evidence(t text,sub text,jk text,approved_sha256 text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE actual text;
 BEGIN
 IF session_user<>'gm_evidence_approver' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'') OR approved_sha256 !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
 actual:=snapshot_v1.gm_bundle_digest(t,sub,jk);
 IF actual IS NULL OR actual IS DISTINCT FROM approved_sha256 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.gm_evidence_seal(tenant_id,subject,job_id,bundle_sha256) VALUES(t,sub,jk,actual)
 ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal s WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk AND s.bundle_sha256=actual);
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.seal_gm_evidence(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seal_gm_evidence(text,text,text,text) TO gm_evidence_approver;

RESET ROLE;
SET LOCAL ROLE profile_owner;
CREATE FUNCTION profile_v1.gm_pinned_expiry(t text,k text,v bigint,h text) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE until_value bigint;
 BEGIN
 IF session_user<>'gm_input_reader' OR profile_v1.gm_pinned_status(t,k,v,h)<>'READY' THEN RETURN NULL; END IF;
 SELECT valid_until INTO until_value FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 RETURN until_value;
 END; $fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_pinned_expiry(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION profile_v1.gm_pinned_expiry(text,text,bigint,text) TO snapshot_owner;
RESET ROLE;
SET LOCAL ROLE snapshot_owner;

DROP FUNCTION snapshot_v1.resolve_gm_inputs(text,text,text,text,text);
CREATE FUNCTION snapshot_v1.resolve_gm_inputs(t text,sub text,jk text,w text,scope_id text,expected_generation bigint)
 RETURNS TABLE(kind text,input_id text,digest text,source_job text,source_generation bigint,producer text,content bytea,expires_at bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; m snapshot_v1.membership%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; alloc bigint; total numeric;
 g snapshot_v1.gm_evidence_handoff%ROWTYPE; a snapshot_v1.artifact_receipt%ROWTYPE; src text; brand bytea; goals bytea; cap_contents bytea; expiry bigint; brand_exp bigint; goal_exp bigint; source_exp bigint; ga4_exp bigint; sealed_sha text;
 BEGIN
 IF session_user<>'gm_input_reader' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR expected_generation IS NULL OR expected_generation NOT BETWEEN 1 AND 2 OR w IS DISTINCT FROM nullif(current_setting('smarton.gm_worker',true),'') OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.gm_subject',sub,true);
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR b.worker_actor<>w OR b.scope_grant_id<>scope_id OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN; END IF;
 sealed_sha:=snapshot_v1.gm_bundle_digest(t,sub,jk);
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
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.state<>'RUNNING' OR j.generation<>expected_generation OR j.deadline<=clock_timestamp()
 OR (j.lease_owner IS DISTINCT FROM w OR j.lease_until IS NULL OR j.lease_until<=clock_timestamp()) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=sub AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>jk))) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS DISTINCT FROM b.customer_cap_minor THEN RETURN; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t) INTO total,alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=b.period_start;
 IF alloc IS DISTINCT FROM b.customer_cap_minor OR total+p.server_charge_minor>p.cap_minor THEN RETURN; END IF;
 -- Do not disclose even one payload until all four accepted source receipts
 -- and both current approved profile versions match the same bundle.
 FOREACH src IN ARRAY ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'] LOOP
  IF snapshot_v1.gm_handoff_status(t,sub,jk,src)<>'READY' THEN RETURN; END IF;
 END LOOP;
 brand:=profile_v1.gm_pinned_payload(t,'brand',b.brand_version,b.brand_sha256);
 goals:=profile_v1.gm_pinned_payload(t,'goal',b.goal_version,b.goal_sha256);
 IF brand IS NULL OR goals IS NULL OR encode(sha256(brand),'hex')<>b.brand_sha256 OR encode(sha256(goals),'hex')<>b.goal_sha256 THEN RETURN; END IF;
 cap_contents:=convert_to(jsonb_build_object('goals',convert_from(goals,'UTF8')::jsonb,'currency','USD','owner_cap_minor',b.owner_cap_minor,
  'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',p.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),
  'goal_version',b.goal_version)::text,'UTF8');
 brand_exp:=profile_v1.gm_pinned_expiry(t,'brand',b.brand_version,b.brand_sha256);
 goal_exp:=profile_v1.gm_pinned_expiry(t,'goal',b.goal_version,b.goal_sha256);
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
 expiry:=least(floor(extract(epoch FROM least(b.expires_at,q.expires_at,j.deadline,j.lease_until)))::bigint,brand_exp,goal_exp,source_exp,ga4_exp);
 IF expiry<=extract(epoch FROM clock_timestamp()) OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=sub AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>jk))) THEN RETURN; END IF;
 RETURN QUERY SELECT 'versioned_brand_facts','brand-v'||b.brand_version||'-'||b.brand_sha256,b.brand_sha256,NULL::text,NULL::bigint,NULL::text,brand,expiry;
 RETURN QUERY SELECT 'approved_goals_caps','goals-v'||b.goal_version||'-'||encode(sha256(cap_contents),'hex'),encode(sha256(cap_contents),'hex'),NULL::text,NULL::bigint,NULL::text,cap_contents,expiry;
 FOR g IN SELECT x.* FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk ORDER BY x.kind LOOP
  SELECT * INTO a FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=g.receipt_id AND job_subject=sub AND job_key=g.source_job AND generation=g.source_generation;
  IF NOT FOUND THEN RAISE EXCEPTION 'GM input fence changed'; END IF;
  RETURN QUERY SELECT g.kind,g.receipt_id,g.output_sha256,g.source_job::text,g.source_generation,a.actor_id::text,NULL::bytea,expiry;
 END LOOP;
 -- This is input materialization only. Caller re-resolves before dispatch
 -- and must bind these exact bytes in the reviewed authority and request.
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.resolve_gm_inputs(text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_gm_inputs(text,text,text,text,text,bigint) TO gm_input_reader;
COMMIT;
