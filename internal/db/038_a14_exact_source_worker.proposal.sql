-- Review-only 038 exact A14 worker: requires 026,034 and exact 030+035 guard baseline.
-- Additive helper names deliberately leave original 026/034 source files and functions untouched.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pol$ DECLARE tab text;col text;f text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a14_history_approval','a14_history_snapshot','a14_history_revocation','a13_validated_aggregate','a14_aggregate_handoff'] LOOP
  EXECUTE format($q$CREATE POLICY a14_worker_sources_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''))$q$,tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','a13_ga4_lineage','ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant','membership'] LOOP
 col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
 f:=CASE WHEN tab='membership' THEN '' ELSE format(' AND %I=current_setting(''smarton.aggregate_subject'',true)',col) END;
 IF tab='connector_grant' THEN f:=f||' AND source=''ga4_firebase'''; END IF;
 EXECUTE format($q$CREATE POLICY a14_worker_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime') AND tenant_id=current_setting('smarton.tenant',true)%s)$q$,tab,f);
 IF tab IN ('queue_job','queue_grant','role_attempt_grant','production_provider_approval','ga4_live_binding','connector_grant','membership') THEN
 EXECUTE format($q$CREATE POLICY a14_worker_source_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime') AND tenant_id=current_setting('smarton.tenant',true)%s) WITH CHECK(false)$q$,tab,f);
 END IF;
 END LOOP;
END $pol$;
-- This dedicated helper follows the exact accepted 026 verification contract.
-- Only new A14 worker roles can call it internally, with fixed scoped GUCs;
-- existing A13/GM/026 helper definitions remain untouched.
CREATE FUNCTION snapshot_v1.a14_worker_ga4_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime')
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
REVOKE ALL ON FUNCTION snapshot_v1.a14_worker_ga4_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_worker_aggregate_source(t text,sub text,jk text,gen bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text:='A13'; l snapshot_v1.a13_ga4_lineage%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR sub IS DISTINCT FROM nullif(current_setting('smarton.aggregate_subject',true),'') THEN RETURN NULL; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.draft_subject',sub,true); PERFORM set_config('smarton.draft_worker',l.worker_actor,true);
 IF NOT snapshot_v1.a14_worker_ga4_current(t,sub,jk,l.worker_actor,gen,l.output_sha256) THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>gen OR j.draft_sha256 IS DISTINCT FROM l.output_sha256 THEN RETURN NULL; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=l.artifact_receipt_id AND job_subject=sub AND job_key=jk
  AND generation=gen AND actor_role=role_value AND actor_id=j.producer AND kind='A13_attribution_evidence' AND provenance='AGENT_ARTIFACT' AND digest=l.output_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR g.fixture_only OR g.role<>role_value OR g.worker_actor<>d.actor_id OR NOT g.inputs_reviewed OR g.version<>'w10-v1' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR g.skill<>'marketing-attribution' OR g.skill_sha256<>'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
 OR g.envelope_sha256<>'3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da' THEN RETURN NULL; END IF;
 IF NOT g.active OR NOT g.kill_switch_clear OR d.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN NULL; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=jk;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256 IS DISTINCT FROM d.digest OR a.worker_actor<>d.actor_id
 OR a.lease_generation<>g.lease_generation OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id THEN RETURN NULL; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR p.authority_sha256<>a.authority_sha256 OR p.request_sha256<>a.request_sha256 OR p.model<>g.model THEN RETURN NULL; END IF;
 IF NOT p.active OR NOT snapshot_v1.artifact_actor_role(t,d.actor_id,role_value) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=jk
 AND z.lease_generation=gen AND z.worker_actor=d.actor_id AND z.stage='PRECOMMIT' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=jk
 AND z.lease_generation=gen AND z.worker_actor=d.actor_id AND z.stage='FINISH' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest) THEN RETURN NULL; END IF;
 SELECT r.* INTO verdict FROM snapshot_v1.artifact_receipt r WHERE r.tenant_id=t AND r.job_subject=sub AND r.job_key=jk AND r.generation=gen
  AND r.actor_id=j.reviewer AND r.actor_role='A15' AND r.kind='A15_exact_artifact_verdict' AND r.provenance='INDEPENDENT_VERDICT'
  AND r.target_id=d.receipt_id AND r.target_sha256=d.digest AND r.target_producer=d.actor_id AND r.verdict='PASS';
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=verdict.evidence_id AND job_subject=sub AND job_key=jk
  AND generation=gen AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=d.receipt_id
  AND target_sha256=d.digest AND target_producer=d.actor_id AND actor_id NOT IN (d.actor_id,verdict.actor_id);
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN NULL; END IF;
 -- No derived A13 availability if GA4 lineage has been revoked or stale.
 IF role_value='A13' THEN
  PERFORM set_config('smarton.draft_subject',sub,true);PERFORM set_config('smarton.draft_worker',d.actor_id,true);
  IF NOT snapshot_v1.a14_worker_ga4_current(t,sub,jk,d.actor_id,gen,d.digest) THEN RETURN NULL; END IF;
 END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('schemaVersion',1,'kind','A13_validated_aggregates','metric','sessions','total',o.total,
 'propertyLocalDate',to_char(o.day,'YYYY-MM-DD'),'observedAtEpoch',o.as_of,'sourceReceiptSHA256',encode(l.source_receipt_sha256,'hex'),
 'sourceArtifactSHA256',d.digest,'independentVerdictSHA256',verdict.digest,'verifiedTestSHA256',proof.digest);

 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_worker_aggregate_source(text,text,text,bigint) FROM PUBLIC;

CREATE TABLE snapshot_v1.a14_source_seal(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 worker_actor snapshot_v1.label NOT NULL,scope_id text NOT NULL,scope_generation bigint NOT NULL CHECK(scope_generation>0),job_sha text NOT NULL CHECK(job_sha ~ '^[a-f0-9]{64}$'),
 aggregate_digest text NOT NULL CHECK(aggregate_digest ~ '^[a-f0-9]{64}$'),aggregate_producer snapshot_v1.label NOT NULL,
 campaign_id text NOT NULL,campaign_sha text NOT NULL CHECK(campaign_sha ~ '^[a-f0-9]{64}$'),
 experiment_id text NOT NULL,experiment_sha text NOT NULL CHECK(experiment_sha ~ '^[a-f0-9]{64}$'),
 sealed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.a14_aggregate_handoff(tenant_id,subject,target_job),
 FOREIGN KEY(tenant_id,subject,campaign_id) REFERENCES snapshot_v1.a14_history_snapshot(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,experiment_id) REFERENCES snapshot_v1.a14_history_snapshot(tenant_id,subject,receipt_id),
 CHECK(campaign_id<>experiment_id AND campaign_sha<>experiment_sha AND aggregate_digest<>campaign_sha AND aggregate_digest<>experiment_sha)
);
ALTER TABLE snapshot_v1.a14_source_seal ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a14_source_seal FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a14_source_seal FROM PUBLIC;
CREATE POLICY a14_seal_read ON snapshot_v1.a14_source_seal FOR SELECT TO snapshot_owner
 USING(session_user IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime')
 AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.a14_history_subject',true));
CREATE POLICY a14_seal_insert ON snapshot_v1.a14_source_seal FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_plan_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.a14_history_subject',true));

-- Complete three-source materialization is an INTERNAL helper, not an
-- independently executable entrypoint. Subject lock is identical to 034.
CREATE FUNCTION snapshot_v1.a14_worker_source_rows(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE;v snapshot_v1.a14_history_snapshot%ROWTYPE; x snapshot_v1.a14_history_approval%ROWTYPE;
 v2 snapshot_v1.a14_history_snapshot%ROWTYPE; h snapshot_v1.a14_aggregate_handoff%ROWTYPE; d snapshot_v1.a13_validated_aggregate%ROWTYPE;
 l snapshot_v1.a13_ga4_lineage%ROWTYPE; m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE;
 qq snapshot_v1.queue_grant%ROWTYPE; sr snapshot_v1.artifact_receipt%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 cg snapshot_v1.connector_grant%ROWTYPE; obs snapshot_v1.ga4_live_observation%ROWTYPE;
 p jsonb; n bigint; expiry bigint;
 BEGIN
 IF session_user NOT IN ('a14_plan_approver','a14_plan_reader','a14_worker_reader','a14_promotion_writer','a14_hold_writer','role_attempt_runtime')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open()
 OR (session_user IN ('role_attempt_runtime','a14_promotion_writer') AND
  (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))) THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a14_history_subject',s,true);PERFORM set_config('smarton.aggregate_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership z WHERE z.tenant_id=t AND z.subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership z WHERE z.tenant_id=t AND z.subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A14' THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s,340101));
 SELECT * INTO a FROM snapshot_v1.a14_history_approval z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.generation=g AND z.kind='campaign_receipts';
 IF NOT FOUND OR (a.worker_actor,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,'openai'::text) THEN RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.a14_history_approval z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.generation=g AND z.kind='experiment_definitions';
 IF NOT FOUND OR (x.worker_actor,x.scope_grant_id,x.scope_generation,x.job_sha256,x.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,'openai'::text) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id IN (a.receipt_id,x.receipt_id)) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.a14_history_snapshot z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id=a.receipt_id;
 IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 THEN RETURN; END IF;
 SELECT * INTO v2 FROM snapshot_v1.a14_history_snapshot z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id=x.receipt_id;
 IF NOT FOUND OR v2.kind<>x.kind OR v2.normalized_sha256<>x.normalized_sha256 OR encode(sha256(v2.content),'hex')<>x.normalized_sha256 THEN RETURN; END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));
 IF least(a.consent_until,x.consent_until)<=n OR NOT snapshot_v1.a14_history_linked(v.content,v2.content,n) THEN RETURN; END IF;
 SELECT * INTO h FROM snapshot_v1.a14_aggregate_handoff z WHERE z.tenant_id=t AND z.subject=s AND z.target_job=j AND z.worker_actor=w;
 IF NOT FOUND OR h.expires_at<=clock_timestamp() THEN RETURN; END IF;
 p:=snapshot_v1.a14_worker_aggregate_source(t,s,h.source_job,h.source_generation);
 IF p IS NULL THEN RETURN; END IF;
 SELECT * INTO d FROM snapshot_v1.a13_validated_aggregate z WHERE z.tenant_id=t AND z.subject=s AND z.source_job=h.source_job AND z.source_generation=h.source_generation AND z.digest=h.digest;
 IF NOT FOUND OR d.payload IS DISTINCT FROM p OR encode(sha256(convert_to(d.payload::text,'UTF8')),'hex')<>h.digest THEN RETURN; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=h.source_job AND z.lease_generation=h.source_generation;
 IF NOT FOUND OR l.output_sha256 IS DISTINCT FROM p->>'sourceArtifactSHA256' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=s AND z.request_key=h.source_job FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>h.source_generation OR q.producer<>l.worker_actor THEN RETURN; END IF;
 SELECT * INTO qq FROM snapshot_v1.queue_grant z WHERE z.tenant_id=t AND z.subject=s FOR SHARE;
 IF NOT FOUND OR NOT qq.active THEN RETURN; END IF;
 SELECT * INTO sr FROM snapshot_v1.artifact_receipt z WHERE z.tenant_id=t AND z.receipt_id=l.artifact_receipt_id AND z.job_subject=s AND z.job_key=h.source_job AND z.generation=h.source_generation;
 IF NOT FOUND OR sr.digest<>l.output_sha256 OR sr.actor_id<>l.worker_actor THEN RETURN; END IF;
 -- The nested actual 026 lineage helper already took the exact GA4 advisory
 -- and row locks; compute the earliest material freshness/consent deadline.
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding z WHERE z.tenant_id=t AND z.subject=s AND z.account=l.account AND z.grant_generation=l.grant_generation AND z.binding_generation=l.binding_generation AND z.binding_sha256=l.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT b.active THEN RETURN; END IF;
 SELECT * INTO cg FROM snapshot_v1.connector_grant z WHERE z.tenant_id=t AND z.subject=s AND z.source='ga4_firebase' AND z.account=l.account AND z.generation=l.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT cg.active THEN RETURN; END IF;
 SELECT * INTO obs FROM snapshot_v1.ga4_live_observation z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=s AND z.request_key=j AND z.predecessor=h.source_job FOR SHARE) THEN RETURN; END IF;
 expiry:=least(a.consent_until,x.consent_until,floor(extract(epoch FROM h.expires_at))::bigint,
 floor(extract(epoch FROM q.deadline))::bigint,floor(extract(epoch FROM qq.expires_at))::bigint,
 floor(extract(epoch FROM sr.issued_at+interval '24 hours'))::bigint,
 floor(extract(epoch FROM b.expires_at))::bigint,cg.expires_at,obs.as_of+172800);
 IF expiry<=extract(epoch FROM clock_timestamp()) OR h.digest IN (a.normalized_sha256,x.normalized_sha256) OR a.normalized_sha256=x.normalized_sha256 THEN RETURN; END IF;
 RETURN QUERY SELECT a.kind,a.receipt_id,a.normalized_sha256,NULL::text,v.content,expiry
 UNION ALL SELECT x.kind,x.receipt_id,x.normalized_sha256,NULL::text,v2.content,expiry
 UNION ALL SELECT 'A13_validated_aggregates'::text,'a13-aggregate-'||h.digest,h.digest,l.worker_actor::text,convert_to(p::text,'UTF8'),expiry;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_worker_source_rows(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
-- Independent immutable source-set seal. Approver compares exact expected
-- separately approved receipt identities, byte hashes and aggregate producer;
-- no raw data is returned here and no reservation/claim is authorized.
CREATE FUNCTION snapshot_v1.a14_seal_sources(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,
 aggregate_sha text,aggregate_actor text,cid text,csha text,eid text,esha text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE actual record; seen integer:=0; q snapshot_v1.queue_job%ROWTYPE; x snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user<>'a14_plan_approver' THEN RETURN false; END IF;
 FOR actual IN SELECT * FROM snapshot_v1.a14_worker_source_rows(t,s,j,w,g,scope_id,scope_gen,job_sha) LOOP
 IF (actual.source_kind='campaign_receipts' AND (actual.receipt_id,actual.digest) IS DISTINCT FROM (cid,csha))
 OR (actual.source_kind='experiment_definitions' AND (actual.receipt_id,actual.digest) IS DISTINCT FROM (eid,esha))
 OR (actual.source_kind='A13_validated_aggregates' AND (actual.digest,actual.producer_id) IS DISTINCT FROM (aggregate_sha,aggregate_actor)) THEN RETURN false; END IF;
 seen:=seen+1; END LOOP;
 IF seen<>3 THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=s AND z.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state NOT IN ('PLANNED','RETRY_WAIT') OR q.generation+1<>g OR q.deadline<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant z WHERE z.tenant_id=t AND z.subject=s FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a14_source_seal(tenant_id,subject,job_id,generation,worker_actor,scope_id,scope_generation,job_sha,aggregate_digest,aggregate_producer,campaign_id,campaign_sha,experiment_id,experiment_sha)
 VALUES(t,s,j,g,w,scope_id,scope_gen,job_sha,aggregate_sha,aggregate_actor,cid,csha,eid,esha) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_seal_sources(text,text,text,text,bigint,text,bigint,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a14_plan_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_seal_sources(text,text,text,text,bigint,text,bigint,text,text,text,text,text,text,text) TO a14_plan_approver;
CREATE FUNCTION snapshot_v1.a14_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE z snapshot_v1.a14_source_seal%ROWTYPE;actual record;seen integer:=0;expiry bigint:=253402300799;
 BEGIN
 -- Materialization verifies exact caller/GUC and acquires all current source
 -- locks before checking sealed metadata; no source can be replaced under it.
 FOR actual IN SELECT * FROM snapshot_v1.a14_worker_source_rows(t,s,j,w,g,scope_id,scope_gen,job_sha) LOOP
 IF seen=0 THEN
  SELECT * INTO z FROM snapshot_v1.a14_source_seal k WHERE k.tenant_id=t AND k.subject=s AND k.job_id=j AND k.generation=g;
  IF NOT FOUND OR (z.worker_actor,z.scope_id,z.scope_generation,z.job_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha) THEN RETURN NULL; END IF;
 END IF;
 IF (actual.source_kind='campaign_receipts' AND (actual.receipt_id,actual.digest) IS DISTINCT FROM (z.campaign_id,z.campaign_sha))
 OR (actual.source_kind='experiment_definitions' AND (actual.receipt_id,actual.digest) IS DISTINCT FROM (z.experiment_id,z.experiment_sha))
 OR (actual.source_kind='A13_validated_aggregates' AND (actual.digest,actual.producer_id) IS DISTINCT FROM (z.aggregate_digest,z.aggregate_producer)) THEN RETURN NULL; END IF;
 expiry:=least(expiry,actual.valid_until);seen:=seen+1;END LOOP;
 IF seen<>3 OR expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expiry;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_sources_current(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_worker_phase(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,phase text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; x snapshot_v1.queue_grant%ROWTYPE; r snapshot_v1.role_attempt_grant%ROWTYPE;
 BEGIN
 IF snapshot_v1.a14_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha) IS NULL THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=s AND z.request_key=j FOR SHARE;
 IF NOT FOUND OR q.deadline<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant z WHERE z.tenant_id=t AND z.subject=s FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 IF phase='planned' THEN RETURN q.state IN ('PLANNED','RETRY_WAIT') AND q.generation+1=g; END IF;
 IF phase IS DISTINCT FROM 'running' OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner IS DISTINCT FROM w OR q.lease_until<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.lease_generation=g FOR SHARE;
 RETURN FOUND AND r.worker_actor=w AND r.role='A14' AND r.skill='marketing-analytics' AND r.version='w10-v1' AND r.policy_version='role-artifact-v2'
 AND r.manifest_sha256='a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 AND r.skill_sha256='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'
 AND r.envelope_sha256='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
 AND r.scope_grant_id=scope_id AND r.scope_generation=scope_gen AND r.role_job_sha256=job_sha AND r.route='gpt-primary'
 AND r.active AND r.kill_switch_clear AND r.inputs_reviewed AND NOT r.fixture_only
 AND floor(extract(epoch FROM q.deadline))=r.deadline AND floor(extract(epoch FROM q.lease_until))=r.lease_until
 AND least(r.deadline,r.lease_until,r.grant_expires_at,r.reservation_expires_at)>extract(epoch FROM clock_timestamp());
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_worker_phase(text,text,text,text,bigint,text,bigint,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_read_planned_sources(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a14_plan_reader' OR NOT snapshot_v1.a14_worker_phase(t,s,j,w,g,scope_id,scope_gen,job_sha,'planned') THEN RETURN; END IF;
 RETURN QUERY SELECT z.source_kind,z.receipt_id,z.digest,z.producer_id,z.content FROM snapshot_v1.a14_worker_source_rows(t,s,j,w,g,scope_id,scope_gen,job_sha) z;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a14_read_running_sources(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a14_worker_reader' OR NOT snapshot_v1.a14_worker_phase(t,s,j,w,g,scope_id,scope_gen,job_sha,'running') THEN RETURN; END IF;
 RETURN QUERY SELECT z.source_kind,z.receipt_id,z.digest,z.producer_id,z.content FROM snapshot_v1.a14_worker_source_rows(t,s,j,w,g,scope_id,scope_gen,job_sha) z;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_read_planned_sources(text,text,text,text,bigint,text,bigint,text),snapshot_v1.a14_read_running_sources(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a14_plan_reader,a14_worker_reader,a14_promotion_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_read_planned_sources(text,text,text,text,bigint,text,bigint,text) TO a14_plan_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_read_running_sources(text,text,text,text,bigint,text,bigint,text) TO a14_worker_reader;

-- 035-based atomic hold (shared budget_apply preserves A01 and adds A14).
-- In a combined future A02/GM candidate, merge the exact role clauses; never
-- overwrite independently accepted guard branches with a stale definition.
CREATE TABLE snapshot_v1.a14_hold_approval(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope_id text NOT NULL CHECK(scope_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),scope_generation bigint NOT NULL CHECK(scope_generation>0),
 job_sha text NOT NULL CHECK(job_sha ~ '^[a-f0-9]{64}$'),authority_sha text NOT NULL CHECK(authority_sha ~ '^[a-f0-9]{64}$'),
 reservation_id text NOT NULL CHECK(reservation_id ~ '^[A-Za-z0-9_-]{1,96}$'),amount bigint NOT NULL CHECK(amount BETWEEN 1 AND 100000000),
 period_start date NOT NULL CHECK(extract(day FROM period_start)=1),
 model text NOT NULL CHECK(model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'),
 config_sha text NOT NULL CHECK(config_sha ~ '^[a-f0-9]{64}$'),credential_ref text NOT NULL CHECK(credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$'),
 grant_expiry bigint NOT NULL,reservation_expiry bigint NOT NULL,lease_until bigint NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,generation), UNIQUE(tenant_id,reservation_id),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a14_source_seal(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.a14_hold_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,generation bigint NOT NULL,
 reservation_id text NOT NULL, PRIMARY KEY(tenant_id,subject,job_id,generation),UNIQUE(tenant_id,reservation_id),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a14_hold_approval(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,reservation_id) REFERENCES snapshot_v1.reservation(tenant_id,request_key));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a14_hold_approval','a14_hold_binding'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY hold_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('a14_hold_writer','role_attempt_runtime','a14_promotion_writer','production_grant_issuer','production_provider_approver') AND tenant_id=current_setting('smarton.tenant',true))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY hold_approve_insert ON snapshot_v1.a14_hold_approval FOR INSERT TO production_grant_issuer WITH CHECK(tenant_id=current_setting('smarton.tenant',true));
GRANT INSERT ON snapshot_v1.a14_hold_approval TO production_grant_issuer;
CREATE POLICY hold_binding_insert ON snapshot_v1.a14_hold_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='a14_hold_writer' AND tenant_id=current_setting('smarton.tenant',true));
CREATE POLICY a14_hold_owner_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner USING(session_user='a14_hold_writer');
CREATE POLICY a14_hold_owner_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner USING(session_user='a14_hold_writer') WITH CHECK(false);
CREATE POLICY a14_hold_allocation_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(session_user='a14_hold_writer');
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
      OR (session_user IN ('a01_hold_writer','a14_hold_writer') AND op='reserve' AND kind_value='operating' AND currency_value='USD')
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
REVOKE ALL ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.reserve_a14_operating(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(decision text,reservation_state text) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_hold_approval%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE; x snapshot_v1.queue_grant%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; b snapshot_v1.budget%ROWTYPE;
 total numeric; allocated bigint; source_expiry bigint; seen boolean; result record;
 BEGIN
 IF session_user<>'a14_hold_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS NULL OR scope_id IS NULL OR scope_gen IS NULL OR job_sha IS NULL OR NOT snapshot_v1.recovery_is_open()
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 source_expiry:=snapshot_v1.a14_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha);
 IF source_expiry IS NULL THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO a FROM snapshot_v1.a14_hold_approval h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha)
 OR a.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job h WHERE h.tenant_id=t AND h.subject=s AND h.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state NOT IN ('PLANNED','RETRY_WAIT') OR q.generation+1<>g OR q.deadline<=clock_timestamp()
 OR to_timestamp(a.lease_until)>q.deadline THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant h WHERE h.tenant_id=t AND h.subject=s FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 -- Match existing vault allocation lock order; budget_apply remains sole budget mutation.
 PERFORM pg_advisory_xact_lock(hashtextextended(t,172017));
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=a.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t) INTO total,allocated
 FROM snapshot_v1.tenant_model_allocation WHERE period_start=a.period_start;
 IF allocated IS NULL OR allocated<=0 OR total+p.server_charge_minor>p.cap_minor THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||a.reservation_id,289547));
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind='operating' AND period_start=a.period_start AND currency='USD' FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'missing_budget'::text,NULL::text; RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.key_ref<>a.credential_ref OR v.monthly_cap_minor IS NULL OR v.monthly_cap_minor<>allocated OR b.cap>v.monthly_cap_minor OR b.cap>allocated
 OR a.amount>v.monthly_cap_minor OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,source_expiry)<=extract(epoch FROM clock_timestamp())
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.a14_hold_binding h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g AND h.reservation_id=a.reservation_id) INTO seen;
 IF NOT seen AND EXISTS(SELECT 1 FROM snapshot_v1.reservation h WHERE h.tenant_id=t AND h.request_key=a.reservation_id)
 THEN RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN; END IF;
 PERFORM set_config('smarton.budget_subject',s,true);
 SELECT * INTO result FROM snapshot_v1.budget_apply(t,s,a.reservation_id,'operating',a.period_start,'USD',a.amount,'reserve',true,NULL,NULL);
 IF result.reservation_state='HELD' AND result.decision='reserved' AND NOT seen THEN
 INSERT INTO snapshot_v1.a14_hold_binding VALUES(t,s,j,g,a.reservation_id);
 ELSIF result.decision='replay' AND (NOT seen OR result.reservation_state<>'HELD') THEN
 RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN;
 END IF;
 IF least(a.grant_expiry,a.reservation_expiry,a.lease_until,source_expiry)<=extract(epoch FROM clock_timestamp())
 OR q.deadline<=clock_timestamp() OR x.expires_at<=clock_timestamp()
 OR snapshot_v1.a14_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha) IS NULL THEN RAISE EXCEPTION 'atomic hold authority expired'; END IF;
 RETURN QUERY SELECT result.decision,result.reservation_state;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.reserve_a14_operating(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a14_hold_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.reserve_a14_operating(text,text,text,text,bigint,text,bigint,text) TO a14_hold_writer;

-- The existing generic operating hold remains available for other roles, but
-- cannot be adopted by a NEW production A14 grant without this bound receipt.
CREATE FUNCTION snapshot_v1.a14_require_bound_hold() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_hold_approval%ROWTYPE;
 BEGIN
 IF NEW.role<>'A14' OR NEW.fixture_only THEN RETURN NEW; END IF;
 SELECT h.* INTO a FROM snapshot_v1.a14_hold_approval h JOIN snapshot_v1.a14_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE h.tenant_id=NEW.tenant_id AND h.subject=NEW.subject AND h.job_id=NEW.job_id AND h.generation=NEW.lease_generation;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.authority_sha,a.reservation_id,a.amount*10000,a.model,a.grant_expiry,a.reservation_expiry,a.lease_until)
 IS DISTINCT FROM (NEW.worker_actor,NEW.scope_grant_id,NEW.scope_generation,NEW.role_job_sha256,NEW.authority_sha256,NEW.reservation_id,NEW.reserved_microusd,NEW.model,NEW.grant_expires_at,NEW.reservation_expires_at,NEW.lease_until)
 OR NEW.route<>'gpt-primary' OR NEW.policy_version<>'role-artifact-v2'
 THEN RAISE EXCEPTION 'A14 bound hold required' USING ERRCODE='42501'; END IF;
 RETURN NEW;
 END;$fn$;
CREATE TRIGGER a14_require_bound_hold BEFORE INSERT ON snapshot_v1.role_attempt_grant FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a14_require_bound_hold();
CREATE FUNCTION snapshot_v1.a14_require_bound_provider() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_hold_approval%ROWTYPE;
 BEGIN
 -- Only grants generated under this additive proposal have a binding;
 -- pre-035 historical grants are not silently rewritten.
 SELECT h.* INTO a FROM snapshot_v1.a14_hold_approval h JOIN snapshot_v1.a14_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE h.tenant_id=NEW.tenant_id AND h.subject=NEW.subject AND h.job_id=NEW.job_id AND h.generation=NEW.lease_generation;
 IF FOUND AND (a.authority_sha,a.model,a.config_sha,a.credential_ref) IS DISTINCT FROM (NEW.authority_sha256,NEW.model,NEW.configuration_sha256,NEW.credential_ref)
 THEN RAISE EXCEPTION 'A14 provider approval mismatch' USING ERRCODE='42501'; END IF;
 RETURN NEW;
 END;$fn$;
CREATE TRIGGER a14_require_bound_provider BEFORE INSERT ON snapshot_v1.production_provider_approval FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a14_require_bound_provider();
REVOKE ALL ON FUNCTION snapshot_v1.a14_require_bound_hold(),snapshot_v1.a14_require_bound_provider() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.customer_vault_a14_ready(t text,sub text,jk text,worker text,ref_value text,config_hash text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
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
    AND m.active AND w.active AND w.member_role='artifact_producer_A14' AND g.role='A14'
    AND j.deadline>clock_timestamp()
    AND ((j.state IN ('PLANNED','RETRY_WAIT') AND g.lease_generation=j.generation+1)
         OR (j.state='RUNNING' AND g.lease_generation=j.generation AND j.lease_owner=worker AND j.lease_until>clock_timestamp()))
    AND q.active AND q.expires_at>clock_timestamp() AND least(g.deadline,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
    AND b.cap<=v.monthly_cap_minor AND p.owner_cap_microusd::numeric<=v.monthly_cap_minor::numeric*10000
    AND o.state='HELD' AND r.amount::numeric*10000=g.reserved_microusd::numeric AND b.held>=r.amount
    AND EXISTS(SELECT 1 FROM snapshot_v1.a14_hold_approval ha JOIN snapshot_v1.a14_hold_binding hb USING(tenant_id,subject,job_id,generation,reservation_id)
       WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=g.lease_generation
       AND (ha.worker_actor,ha.scope_id,ha.scope_generation,ha.job_sha,ha.authority_sha,ha.reservation_id,ha.amount*10000,ha.model,ha.config_sha,ha.credential_ref)
       =(worker,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,p.configuration_sha256,p.credential_ref))
    AND snapshot_v1.a14_sources_current(t,sub,jk,worker,g.lease_generation,g.scope_grant_id,g.scope_generation,g.role_job_sha256) IS NOT NULL
 );
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_vault_a14_ready(text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.customer_vault_a14_ready(text,text,text,text,text,text) TO role_attempt_runtime;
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
 IF NOT snapshot_v1.customer_vault_a14_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
 IF NOT FOUND OR j.state NOT IN ('PLANNED','RETRY_WAIT') OR j.generation>=2 THEN RETURN NULL; END IF;
 next_gen:=j.generation+1;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'A14' OR g.scope_grant_id<>scope_id OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-analytics' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'
 OR g.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
 OR g.policy_version<>'role-artifact-v2' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN NULL; END IF;
 source_expiry:=snapshot_v1.a14_sources_current(t,sub,jk,worker,next_gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF source_expiry IS NULL THEN RETURN NULL; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model
 OR p.configuration_sha256<>config_hash OR p.credential_ref<>ref_value OR p.approved_input_tokens>g.max_input_tokens THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A14' THEN RETURN NULL; END IF;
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
 IF NOT snapshot_v1.customer_vault_a14_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 instant:=clock_timestamp(); expiry:=to_timestamp(g.lease_until);
 -- A fixed whole-second value already present in signed authority. Never
 -- extend it, claim stale plans, or reduce required checks to a time tolerance.
 IF expiry<=instant+interval '15 seconds' OR expiry>instant+interval '60 seconds' OR expiry>j.deadline
 OR expiry>least(p.expires_at,q.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry)) THEN RETURN NULL; END IF;
 BEGIN
  UPDATE snapshot_v1.queue_job SET state='RUNNING',revision=revision+1,generation=next_gen,lease_owner=worker,
   lease_until=expiry,retry_at=NULL WHERE tenant_id=t AND subject=sub AND request_key=jk AND generation=next_gen-1
   AND state IN ('PLANNED','RETRY_WAIT') RETURNING revision INTO next_rev;
  IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,sub,jk,next_rev,'RUNNING');
  IF NOT snapshot_v1.recovery_is_open() OR expiry<=clock_timestamp()+interval '15 seconds'
  OR NOT snapshot_v1.customer_vault_a14_ready(t,sub,jk,worker,ref_value,config_hash)
  OR snapshot_v1.a14_sources_current(t,sub,jk,worker,next_gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) IS NULL
  THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN NULL;
 END;
 RETURN next_gen;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.claim_preapproved_a14(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.claim_preapproved_a14(text,text,text,text,text,text,text) TO role_attempt_runtime;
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
   v snapshot_v1.customer_api_vault%ROWTYPE;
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
   IF NOT r.fixture_only AND NOT snapshot_v1.owner_model_cap_current(t) THEN RETURN; END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD'
    OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
   IF NOT FOUND OR b.held<h.amount THEN RETURN; END IF;
   IF NOT r.fixture_only THEN
      SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
      IF NOT FOUND OR NOT v.active OR v.key_ref<>p.credential_ref OR v.monthly_cap_minor IS NULL
        OR h.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
        OR b.cap>v.monthly_cap_minor OR p.owner_cap_microusd::numeric>v.monthly_cap_minor::numeric*10000
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.tenant_model_allocation a WHERE a.tenant_id=t AND a.period_start=h.period_start AND a.allocation_minor=v.monthly_cap_minor)
        THEN RETURN; END IF;
   END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR o.state<>'HELD' THEN RETURN; END IF;
   instant:=extract(epoch FROM clock_timestamp());
   IF instant>=least(r.deadline,r.lease_until,r.grant_expires_at,r.reservation_expires_at,extract(epoch FROM q.expires_at))
     THEN RETURN; END IF;
   IF NOT r.fixture_only AND p.expires_at<=clock_timestamp() THEN RETURN; END IF;
   IF r.role='A01' AND NOT r.fixture_only AND
     (r.skill<>'marketing-competitor-profiling' OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2'
       OR r.skill_sha256<>'29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2'
       OR r.envelope_sha256<>'e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853'
       OR snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,r.scope_grant_id,r.scope_generation,r.role_job_sha256) IS NULL)
     THEN RETURN; END IF;
   IF r.role='A14' AND NOT r.fixture_only AND
     (r.skill<>'marketing-analytics' OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2'
       OR r.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'
       OR r.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
       OR snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,r.scope_grant_id,r.scope_generation,r.role_job_sha256) IS NULL
       OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_hold_approval ha JOIN snapshot_v1.a14_hold_binding hb USING(tenant_id,subject,job_id,generation,reservation_id) WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.reservation_id=r.reservation_id AND ha.authority_sha=r.authority_sha256))
     THEN RETURN; END IF;
   RETURN NEXT r;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.consume_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 IF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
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
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint,source_deadline),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.reverify_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 IF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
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
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint,source_deadline),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE POLICY a14_promotion_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),'')));
CREATE POLICY a14_promotion_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),''))) WITH CHECK(false);
DO $pol$ DECLARE tab text; col text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt'] LOOP
  EXECUTE format($q$CREATE POLICY a14_promotion_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND subject=nullif(current_setting('smarton.promotion_subject',true),''))$q$,tab);
  IF tab IN ('queue_grant','role_attempt_grant','production_provider_approval') THEN
   EXECUTE format($q$CREATE POLICY a14_promotion_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.promotion_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY a14_promotion_job_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='RUNNING'
 AND lease_owner=nullif(current_setting('smarton.attempt_worker',true),''))
 WITH CHECK(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING'
 AND producer=nullif(current_setting('smarton.attempt_worker',true),''));
CREATE POLICY a14_promotion_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING');
CREATE POLICY a14_promotion_receipt_insert ON snapshot_v1.artifact_receipt FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),'') AND actor_id=nullif(current_setting('smarton.attempt_worker',true),'')
 AND actor_role='A14' AND provenance='AGENT_ARTIFACT' AND kind='A14_performance_report');
CREATE POLICY a14_promotion_receipt_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
 USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),''));
CREATE TABLE snapshot_v1.a14_output_source(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL,
 artifact_receipt_id text NOT NULL,source_receipt_id text NOT NULL,source_sha256 text NOT NULL CHECK(source_sha256 ~ '^[a-f0-9]{64}$'),
 source_kind text NOT NULL CHECK(source_kind IN ('campaign_receipts','experiment_definitions','A13_validated_aggregates')),
 source_producer snapshot_v1.label,history_receipt_id text,aggregate_source_job snapshot_v1.label,aggregate_source_generation bigint,
 PRIMARY KEY(tenant_id,subject,job_id,generation,source_kind),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a14_source_seal(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,history_receipt_id) REFERENCES snapshot_v1.a14_history_snapshot(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,aggregate_source_job,aggregate_source_generation,source_sha256) REFERENCES snapshot_v1.a13_validated_aggregate(tenant_id,subject,source_job,source_generation,digest),
 FOREIGN KEY(tenant_id,artifact_receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 CHECK((source_kind='A13_validated_aggregates' AND source_producer IS NOT NULL AND history_receipt_id IS NULL AND aggregate_source_job IS NOT NULL AND aggregate_source_generation IS NOT NULL AND source_receipt_id='a13-aggregate-'||source_sha256)
  OR (source_kind IN ('campaign_receipts','experiment_definitions') AND source_producer IS NULL AND history_receipt_id IS NOT NULL AND source_receipt_id=history_receipt_id AND aggregate_source_job IS NULL AND aggregate_source_generation IS NULL))
);
ALTER TABLE snapshot_v1.a14_output_source ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a14_output_source FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a14_output_source FROM PUBLIC;
CREATE POLICY a14_output_lineage_read ON snapshot_v1.a14_output_source FOR SELECT TO snapshot_owner
 USING(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''));
CREATE POLICY a14_output_lineage_insert ON snapshot_v1.a14_output_source FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''));
CREATE FUNCTION snapshot_v1.promote_a14_draft(t text,sub text,jk text,worker text,gen bigint,digest_value text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 source_expiry bigint;
 instant timestamptz; next_revision bigint; receipt_id_value text;
 BEGIN
 IF session_user<>'a14_promotion_writer' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR worker !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest_value IS NULL OR digest_value !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.promotion_subject',sub,true);
 -- Same attempt advisory lock, then lock mutable authority and queue. No external call.
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'A14' OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-analytics' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'
 OR g.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
 OR g.policy_version<>'role-artifact-v2' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model THEN RETURN false; END IF;
 source_expiry:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF source_expiry IS NULL OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_hold_approval ha JOIN snapshot_v1.a14_hold_binding hb USING(tenant_id,subject,job_id,generation,reservation_id) WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.reservation_id=g.reservation_id AND ha.authority_sha=g.authority_sha256) THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A14' THEN RETURN false; END IF;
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
   VALUES(t,receipt_id_value,sub,jk,gen,'A14_performance_report',digest_value,'AGENT_ARTIFACT',worker,'A14');
  INSERT INTO snapshot_v1.a14_output_source(tenant_id,subject,job_id,generation,artifact_receipt_id,source_receipt_id,source_sha256,source_kind,source_producer,history_receipt_id,aggregate_source_job,aggregate_source_generation)
  SELECT t,sub,jk,gen,receipt_id_value,z.receipt_id,z.digest,z.source_kind,z.producer_id,
    CASE WHEN z.source_kind='A13_validated_aggregates' THEN NULL ELSE z.receipt_id END,
    CASE WHEN z.source_kind='A13_validated_aggregates' THEN hh.source_job ELSE NULL END,
    CASE WHEN z.source_kind='A13_validated_aggregates' THEN hh.source_generation ELSE NULL END
  FROM snapshot_v1.a14_worker_source_rows(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) z
  JOIN snapshot_v1.a14_aggregate_handoff hh ON hh.tenant_id=t AND hh.subject=sub AND hh.target_job=jk;
  IF (SELECT count(*) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.generation=gen)<>3
    THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
  PERFORM snapshot_v1.artifact_log(t,worker,jk,receipt_id_value,'draft','registered');
  IF NOT snapshot_v1.recovery_is_open() OR snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) IS NULL OR clock_timestamp()>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry))
  THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN false;
 END;
 RETURN true;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.promote_a14_draft(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.promote_a14_draft(text,text,text,text,bigint,text) TO a14_promotion_writer;
RESET ROLE;
COMMIT;
