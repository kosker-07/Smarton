-- 039 review-only atomic GM hold after strict 036 + 035 + 032. No claim or dispatch.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.gm_hold_approval(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope_id text NOT NULL CHECK(scope_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),scope_generation bigint NOT NULL CHECK(scope_generation>0),
 seal_sha text NOT NULL CHECK(seal_sha ~ '^[a-f0-9]{64}$'),source_tuple_sha text NOT NULL CHECK(source_tuple_sha ~ '^[a-f0-9]{64}$'),
 job_sha text NOT NULL CHECK(job_sha ~ '^[a-f0-9]{64}$'),authority_sha text NOT NULL CHECK(authority_sha ~ '^[a-f0-9]{64}$'),
 reservation_id text NOT NULL CHECK(reservation_id ~ '^[A-Za-z0-9_-]{1,96}$'),amount bigint NOT NULL CHECK(amount BETWEEN 1 AND 100000000),
 period_start date NOT NULL CHECK(extract(day FROM period_start)=1),
 model text NOT NULL CHECK(model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'),
 config_sha text NOT NULL CHECK(config_sha ~ '^[a-f0-9]{64}$'),credential_ref text NOT NULL CHECK(credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$'),
 grant_expiry bigint NOT NULL,reservation_expiry bigint NOT NULL,lease_until bigint NOT NULL,
 provider_owner_ceiling_microusd bigint NOT NULL CHECK(provider_owner_ceiling_microusd BETWEEN 1 AND amount*10000),
 CHECK(grant_expiry>0 AND reservation_expiry>0 AND lease_until>0),
 PRIMARY KEY(tenant_id,subject,job_id,generation), UNIQUE(tenant_id,reservation_id),UNIQUE(tenant_id,scope_id,scope_generation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.gm_hold_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,generation bigint NOT NULL,
 reservation_id text NOT NULL, PRIMARY KEY(tenant_id,subject,job_id,generation),UNIQUE(tenant_id,reservation_id),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.gm_hold_approval(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,reservation_id) REFERENCES snapshot_v1.reservation(tenant_id,request_key));

DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_hold_approval','gm_hold_binding'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY gm_hold_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_hold_writer','production_grant_issuer','production_provider_approver') AND tenant_id=nullif(current_setting('smarton.tenant',true),''))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY gm_hold_approval_lock ON snapshot_v1.gm_hold_approval FOR UPDATE TO snapshot_owner
 USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY gm_hold_approval_insert ON snapshot_v1.gm_hold_approval FOR INSERT TO production_grant_issuer
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
GRANT INSERT ON snapshot_v1.gm_hold_approval TO production_grant_issuer;
CREATE POLICY gm_hold_binding_insert ON snapshot_v1.gm_hold_binding FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY gm_hold_seal_read ON snapshot_v1.gm_evidence_seal FOR SELECT TO snapshot_owner
 USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''));
DO $pol$ DECLARE tab text; col text; filt text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_evidence_bundle','gm_evidence_handoff','queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','a13_ga4_lineage','ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant'] LOOP
  col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
  filt:=CASE WHEN tab='connector_grant' THEN ' AND source=''ga4_firebase''' ELSE '' END;
  EXECUTE format($q$CREATE POLICY gm_hold_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND %I=nullif(current_setting('smarton.gm_subject',true),'')%s)$q$,tab,col,filt);
  IF tab IN ('gm_evidence_bundle','queue_job','queue_grant','role_attempt_grant','production_provider_approval','ga4_live_binding','connector_grant') THEN
   EXECUTE format($q$CREATE POLICY gm_hold_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND %I=nullif(current_setting('smarton.gm_subject',true),'')%s) WITH CHECK(false)$q$,tab,col,filt);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY gm_hold_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY gm_hold_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY gm_hold_owner_cap_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer');
CREATE POLICY gm_hold_owner_cap_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner USING(session_user='gm_hold_writer') WITH CHECK(false);
CREATE POLICY gm_hold_alloc_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer');
RESET ROLE;
SET LOCAL ROLE profile_owner;
DO $pr$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['profile','revocation','approval','approval_use'] LOOP
  EXECUTE format($q$CREATE POLICY gm_hold_profile_read ON profile_v1.%I FOR SELECT TO profile_owner
   USING(session_user='gm_hold_writer' AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''))$q$,tab);
 END LOOP;
END $pr$;

CREATE OR REPLACE FUNCTION profile_v1.gm_pinned_status(t text,k text,v bigint,h text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','gm_input_reader','gm_hold_writer') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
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
CREATE OR REPLACE FUNCTION profile_v1.gm_pinned_payload(t text,k text,v bigint,h text) RETURNS bytea
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_input_reader','gm_hold_writer') OR profile_v1.gm_pinned_status(t,k,v,h)<>'READY' THEN RETURN NULL; END IF;
 SELECT * INTO p FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 IF NOT FOUND OR p.valid_until<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN convert_to(p.payload::text,'UTF8');
 END; $fn$;
CREATE OR REPLACE FUNCTION profile_v1.gm_pinned_expiry(t text,k text,v bigint,h text) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE until_value bigint;
 BEGIN
 IF session_user NOT IN ('gm_input_reader','gm_hold_writer') OR profile_v1.gm_pinned_status(t,k,v,h)<>'READY' THEN RETURN NULL; END IF;
 SELECT valid_until INTO until_value FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 RETURN until_value;
 END; $fn$;
RESET ROLE;
SET LOCAL ROLE snapshot_owner;
CREATE OR REPLACE FUNCTION snapshot_v1.a13_derived_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','a14_aggregate_approver','a14_aggregate_reader','gm_input_reader','gm_hold_writer')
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
CREATE OR REPLACE FUNCTION snapshot_v1.gm_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','gm_input_reader','gm_hold_writer') THEN RETURN 'MISSING'; END IF;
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
CREATE OR REPLACE FUNCTION snapshot_v1.gm_bundle_digest(t text,sub text,jk text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; handoffs jsonb; n bigint;
 BEGIN
 IF session_user NOT IN ('gm_input_reader','gm_hold_writer','gm_evidence_approver') THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
 SELECT count(*),jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind)
 INTO n,handoffs FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk;
 IF n<>4 THEN RETURN NULL; END IF;
 RETURN encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
 b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,
 extract(epoch FROM b.expires_at),handoffs)::text,'UTF8')),'hex');
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_scoped_input_proof(t text,sub text,jk text,w text,scope_id text,expected_generation bigint,phase text)
 RETURNS TABLE(seal_sha256 text,source_tuple_sha256 text,expires_at bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; m snapshot_v1.membership%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; alloc bigint; total numeric;
 g snapshot_v1.gm_evidence_handoff%ROWTYPE; a snapshot_v1.artifact_receipt%ROWTYPE; src text; brand bytea; goals bytea; cap_contents bytea; expiry bigint; brand_exp bigint; goal_exp bigint; source_exp bigint; ga4_exp bigint; sealed_sha text; refs jsonb; full_refs jsonb;
 BEGIN
 IF session_user NOT IN ('gm_input_reader','gm_hold_writer') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR phase IS NULL OR phase NOT IN ('PLANNED','RUNNING') OR expected_generation IS NULL OR expected_generation NOT BETWEEN 1 AND 2 OR w IS DISTINCT FROM nullif(current_setting('smarton.gm_worker',true),'') OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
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
 RETURN QUERY SELECT sealed_sha,encode(sha256(convert_to(full_refs::text,'UTF8')),'hex'),expiry;
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.budget_apply(t text,subject_value text,k text,kind_value text,period_value date,currency_value text,
 amount_value bigint,op text,enabled boolean,digest bytea,actual_value bigint)
 RETURNS TABLE(decision text,reservation_state text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE b snapshot_v1.budget%ROWTYPE;
 r snapshot_v1.reservation%ROWTYPE;
 evidence_row snapshot_v1.budget_receipt%ROWTYPE;
 s text;
 d text;
 BEGIN
   IF NOT ((session_user='budget_runtime' AND op IN ('reserve','unknown'))
      OR (session_user IN ('a01_hold_writer','gm_hold_writer') AND op='reserve' AND kind_value='operating' AND currency_value='USD')
      OR (session_user='budget_receipt_issuer' AND op='receipt')
      OR (session_user='budget_reconciler' AND op='settle'))
      OR t IS NULL OR length(t)>256 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
      OR subject_value IS NULL OR length(subject_value)>256 OR subject_value IS DISTINCT FROM nullif(current_setting('smarton.budget_subject',true),'')
      OR k IS NULL OR k !~ '^[A-Za-z0-9_-]{1,96}$' OR kind_value IS NULL OR kind_value NOT IN ('operating','ads')
      OR period_value IS NULL OR currency_value IS NULL OR currency_value !~ '^[A-Z]{3}$'
      OR amount_value IS NULL OR amount_value<=0 OR op IS NULL
      OR (op='receipt' AND (digest IS NULL OR octet_length(digest)<>32 OR actual_value IS NULL OR actual_value<0))
      OR (op<>'receipt' AND (digest IS NOT NULL OR actual_value IS NOT NULL))
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN; END IF;
   IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=subject_value AND m.active)
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN; END IF;
   -- Serialize same request across budgets, then serialize the budget row.
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,289547));
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=kind_value
       AND period_start=period_value AND currency=currency_value FOR UPDATE;
   IF NOT FOUND THEN d:='missing_budget';
   -- Membership may change while waiting for a competing budget transaction.
   ELSIF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=subject_value AND m.active)
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN;
   ELSE
     SELECT * INTO r FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=k;
     IF FOUND THEN
       SELECT state INTO s FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=k;
       IF s IS NULL THEN RAISE EXCEPTION 'budget state integrity'; END IF;
       IF (r.kind,r.period_start,r.currency,r.amount) IS DISTINCT FROM (kind_value,period_value,currency_value,amount_value)
       THEN d:='conflict';s:=NULL;
       ELSIF op='reserve' THEN
         IF enabled IS DISTINCT FROM true THEN d:='stopped';s:=NULL;
         ELSIF kind_value='ads' THEN d:='approval_required';s:=NULL;
         ELSE d:='replay'; END IF;
       ELSIF op='unknown' THEN
         IF s='HELD' THEN
           UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' WHERE tenant_id=t AND request_key=k;
           d:='marked';s:='UNKNOWN_EXTERNAL';
         ELSIF s='UNKNOWN_EXTERNAL' THEN d:='replay';
         ELSE d:='conflict';s:=NULL; END IF;
       ELSIF op='receipt' THEN
         IF s='UNKNOWN_EXTERNAL' THEN d:='unknown_blocked';s:=NULL;
         ELSIF kind_value<>'operating' THEN d:='approval_required';s:=NULL;
         ELSIF actual_value>r.amount THEN d:='over_quote';s:=NULL;
         ELSE
           SELECT * INTO evidence_row FROM snapshot_v1.budget_receipt WHERE tenant_id=t AND request_key=k;
           IF FOUND THEN
             IF (evidence_row.receipt_digest,evidence_row.actual)=(digest,actual_value) THEN d:='replay';
             ELSE d:='receipt_conflict';s:=NULL; END IF;
           ELSIF s<>'HELD' THEN d:='conflict';s:=NULL;
           ELSE
             INSERT INTO snapshot_v1.budget_receipt(tenant_id,request_key,receipt_digest,actual)
                 VALUES(t,k,digest,actual_value) ON CONFLICT DO NOTHING;
             IF FOUND THEN d:='receipt_recorded'; ELSE d:='receipt_conflict';s:=NULL; END IF;
           END IF;
         END IF;
       ELSIF op='settle' THEN
         IF s='SETTLED' THEN d:='replay';
         ELSIF s='UNKNOWN_EXTERNAL' THEN d:='unknown_blocked';s:=NULL;
         ELSIF kind_value<>'operating' THEN d:='approval_required';s:=NULL;
         ELSE
           SELECT * INTO evidence_row FROM snapshot_v1.budget_receipt WHERE tenant_id=t AND request_key=k;
           IF NOT FOUND THEN d:='receipt_required';s:=NULL;
           ELSIF evidence_row.actual>r.amount OR b.held<r.amount THEN RAISE EXCEPTION 'budget evidence integrity';
           ELSE
             UPDATE snapshot_v1.budget SET settled=settled+evidence_row.actual,held=held-r.amount
                WHERE tenant_id=t AND kind=kind_value AND period_start=period_value AND currency=currency_value;
             UPDATE snapshot_v1.outbox SET state='SETTLED' WHERE tenant_id=t AND request_key=k;
             d:='settled';s:='SETTLED';
           END IF;
         END IF;
       END IF;
     ELSIF op<>'reserve' THEN d:='missing_hold';
     ELSIF enabled IS DISTINCT FROM true THEN d:='stopped';
     ELSIF amount_value>b.cap-b.settled-b.held THEN d:='limit';
     ELSIF kind_value='ads' THEN d:='approval_required';
     ELSE
       UPDATE snapshot_v1.budget SET held=held+amount_value WHERE tenant_id=t AND kind=kind_value
            AND period_start=period_value AND currency=currency_value;
       INSERT INTO snapshot_v1.reservation(tenant_id,request_key,kind,period_start,currency,amount)
          VALUES(t,k,kind_value,period_value,currency_value,amount_value);
       INSERT INTO snapshot_v1.outbox(tenant_id,request_key) VALUES(t,k);
       d:='reserved';s:='HELD';
     END IF;
   END IF;
   INSERT INTO snapshot_v1.budget_audit(tenant_id,actor_digest,request_digest,operation,decision)
      VALUES(t,sha256(convert_to(subject_value,'UTF8')),sha256(convert_to(k,'UTF8')),op,d);
   RETURN QUERY SELECT d,s;
 END;
 $fn$;

CREATE FUNCTION snapshot_v1.reserve_gm_operating(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,seal_value text,source_value text,authority_value text)
 RETURNS TABLE(decision text,reservation_state text) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.gm_hold_approval%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;x snapshot_v1.queue_grant%ROWTYPE;
 v snapshot_v1.customer_api_vault%ROWTYPE; b snapshot_v1.budget%ROWTYPE; allocated bigint; seen boolean; result record; proof record; latest record;
 BEGIN
 IF session_user<>'gm_hold_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS NULL OR scope_id IS NULL OR scope_gen IS NULL
 OR job_sha IS NULL OR seal_value IS NULL OR source_value IS NULL OR authority_value IS NULL OR NOT snapshot_v1.recovery_is_open()
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true); PERFORM set_config('smarton.gm_worker',w,true); PERFORM set_config('smarton.gm_subject',s,true);
 -- Match 017 vault tenant advisory lock before proof takes owner/vault locks.
 PERFORM pg_advisory_xact_lock(hashtextextended(t,172017));
 SELECT * INTO a FROM snapshot_v1.gm_hold_approval h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g FOR SHARE;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.seal_sha,a.source_tuple_sha,a.authority_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,seal_value,source_value,authority_value)
 OR a.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO proof FROM snapshot_v1.gm_scoped_input_proof(t,s,j,w,scope_id,g,'PLANNED');
 IF NOT FOUND OR (proof.seal_sha256,proof.source_tuple_sha256) IS DISTINCT FROM (seal_value,source_value)
 OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,proof.expires_at)<=extract(epoch FROM clock_timestamp())
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job h WHERE h.tenant_id=t AND h.subject=s AND h.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'PLANNED' OR q.generation+1<>g OR to_timestamp(a.lease_until)>q.deadline THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant h WHERE h.tenant_id=t AND h.subject=s FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT max(allocation_minor) FILTER(WHERE tenant_id=t) INTO allocated FROM snapshot_v1.tenant_model_allocation WHERE period_start=a.period_start;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||a.reservation_id,289547));
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind='operating' AND period_start=a.period_start AND currency='USD' FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'missing_budget'::text,NULL::text; RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.key_ref IS DISTINCT FROM a.credential_ref OR v.monthly_cap_minor IS NULL OR allocated IS DISTINCT FROM v.monthly_cap_minor
 OR b.cap>v.monthly_cap_minor OR a.amount>v.monthly_cap_minor OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,proof.expires_at)<=extract(epoch FROM clock_timestamp())
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT EXISTS (SELECT 1 FROM snapshot_v1.gm_hold_binding h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g AND h.reservation_id=a.reservation_id) INTO seen;
 IF NOT seen AND EXISTS(SELECT 1 FROM snapshot_v1.reservation h WHERE h.tenant_id=t AND h.request_key=a.reservation_id)
 THEN RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN; END IF;
 PERFORM set_config('smarton.budget_subject',s,true);
 SELECT * INTO result FROM snapshot_v1.budget_apply(t,s,a.reservation_id,'operating',a.period_start,'USD',a.amount,'reserve',true,NULL,NULL);
 IF result.reservation_state='HELD' AND result.decision='reserved' AND NOT seen THEN
  INSERT INTO snapshot_v1.gm_hold_binding VALUES(t,s,j,g,a.reservation_id);
 ELSIF result.decision='replay' AND (NOT seen OR result.reservation_state<>'HELD') THEN
  RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN;
 END IF;
 SELECT * INTO latest FROM snapshot_v1.gm_scoped_input_proof(t,s,j,w,scope_id,g,'PLANNED');
 IF NOT FOUND OR (latest.seal_sha256,latest.source_tuple_sha256) IS DISTINCT FROM (seal_value,source_value)
 OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,latest.expires_at)<=extract(epoch FROM clock_timestamp())
 THEN RAISE EXCEPTION 'atomic GM hold authority expired'; END IF;
 RETURN QUERY SELECT result.decision,result.reservation_state;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.reserve_gm_operating(text,text,text,text,bigint,text,bigint,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO gm_hold_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.reserve_gm_operating(text,text,text,text,bigint,text,bigint,text,text,text,text) TO gm_hold_writer;
CREATE FUNCTION snapshot_v1.gm_require_bound_hold() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.gm_hold_approval%ROWTYPE;
 BEGIN
 IF NEW.role<>'GM' OR NEW.fixture_only THEN RETURN NEW; END IF;
 SELECT h.* INTO a FROM snapshot_v1.gm_hold_approval h JOIN snapshot_v1.gm_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE h.tenant_id=NEW.tenant_id AND h.subject=NEW.subject AND h.job_id=NEW.job_id AND h.generation=NEW.lease_generation;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.authority_sha,a.reservation_id,a.amount*10000,a.model,a.grant_expiry,a.reservation_expiry,a.lease_until)
 IS DISTINCT FROM (NEW.worker_actor,NEW.scope_grant_id,NEW.scope_generation,NEW.role_job_sha256,NEW.authority_sha256,NEW.reservation_id,NEW.reserved_microusd,NEW.model,NEW.grant_expires_at,NEW.reservation_expires_at,NEW.lease_until)
 OR NEW.route<>'gpt-primary' OR NEW.policy_version<>'gm-strategy-v2' OR NEW.version<>'w10-v1' OR NEW.skill<>'marketing-marketing-plan' OR NEW.skill_sha256<>'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30' OR NEW.envelope_sha256<>'50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca'
 THEN RAISE EXCEPTION 'GM bound hold required' USING ERRCODE='42501'; END IF;
 RETURN NEW;
 END;$fn$;
CREATE TRIGGER gm_require_bound_hold BEFORE INSERT ON snapshot_v1.role_attempt_grant FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_require_bound_hold();
CREATE FUNCTION snapshot_v1.gm_require_bound_provider() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.gm_hold_approval%ROWTYPE;
 BEGIN
 -- Only grants generated under this additive proposal have a binding;
 -- pre-035 historical grants are not silently rewritten.
 SELECT h.* INTO a FROM snapshot_v1.gm_hold_approval h JOIN snapshot_v1.gm_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE h.tenant_id=NEW.tenant_id AND h.subject=NEW.subject AND h.job_id=NEW.job_id AND h.generation=NEW.lease_generation;
 IF FOUND AND (a.authority_sha,a.model,a.config_sha,a.credential_ref,a.provider_owner_ceiling_microusd) IS DISTINCT FROM (NEW.authority_sha256,NEW.model,NEW.configuration_sha256,NEW.credential_ref,NEW.owner_cap_microusd)
 THEN RAISE EXCEPTION 'GM provider approval mismatch' USING ERRCODE='42501'; END IF;
 RETURN NEW;
 END;$fn$;
CREATE TRIGGER gm_require_bound_provider BEFORE INSERT ON snapshot_v1.production_provider_approval FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_require_bound_provider();
REVOKE ALL ON FUNCTION snapshot_v1.gm_require_bound_hold(),snapshot_v1.gm_require_bound_provider() FROM PUBLIC;

RESET ROLE;
COMMIT;
