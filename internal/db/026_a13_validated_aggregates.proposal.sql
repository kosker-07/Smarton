-- Review-only 026; requires exact reviewed 024 + 025.
-- Distinct derived immutable receipt, never second artifact_receipt / no model use.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.a13_validated_aggregate(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,source_job snapshot_v1.label NOT NULL,
 source_generation bigint NOT NULL CHECK(source_generation BETWEEN 1 AND 2),
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'), payload jsonb NOT NULL,
 PRIMARY KEY(tenant_id,subject,source_job,source_generation), UNIQUE(tenant_id,subject,source_job,source_generation,digest),
 FOREIGN KEY(tenant_id,subject,source_job,source_generation) REFERENCES snapshot_v1.a13_ga4_lineage(tenant_id,subject,job_id,lease_generation),
 CHECK(digest=encode(sha256(convert_to(payload::text,'UTF8')),'hex')));
CREATE TABLE snapshot_v1.a14_aggregate_handoff(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,target_job snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,source_job snapshot_v1.label NOT NULL,source_generation bigint NOT NULL,
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'), expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,subject,target_job), CHECK(source_job<>target_job),
 FOREIGN KEY(tenant_id,subject,target_job) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,subject,source_job,source_generation,digest) REFERENCES snapshot_v1.a13_validated_aggregate(tenant_id,subject,source_job,source_generation,digest));
DO $acl$ DECLARE tab text; col text; f text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a13_validated_aggregate','a14_aggregate_handoff'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY validated_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('a14_aggregate_approver','a14_aggregate_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.aggregate_subject',true))$q$,tab);
 EXECUTE format($q$CREATE POLICY validated_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user='a14_aggregate_approver' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.aggregate_subject',true))$q$,tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','a13_ga4_lineage','ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant','membership'] LOOP
 col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
 f:=CASE WHEN tab='membership' THEN '' ELSE format(' AND %I=current_setting(''smarton.aggregate_subject'',true)',col) END;
 IF tab='connector_grant' THEN f:=f||' AND source=''ga4_firebase'''; END IF;
 EXECUTE format($q$CREATE POLICY validated_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('a14_aggregate_approver','a14_aggregate_reader') AND tenant_id=current_setting('smarton.tenant',true)%s)$q$,tab,f);
 IF tab IN ('queue_job','queue_grant','role_attempt_grant','production_provider_approval','ga4_live_binding','connector_grant','membership') THEN
 EXECUTE format($q$CREATE POLICY validated_source_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN ('a14_aggregate_approver','a14_aggregate_reader') AND tenant_id=current_setting('smarton.tenant',true)%s) WITH CHECK(false)$q$,tab,f);
 END IF;
 END LOOP;
END $acl$;
CREATE OR REPLACE FUNCTION snapshot_v1.a13_derived_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','a14_aggregate_approver','a14_aggregate_reader')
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
REVOKE ALL ON FUNCTION snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_aggregate_source(t text,sub text,jk text,gen bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text:='A13'; l snapshot_v1.a13_ga4_lineage%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a14_aggregate_approver','a14_aggregate_reader') THEN RETURN NULL; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.draft_subject',sub,true); PERFORM set_config('smarton.draft_worker',l.worker_actor,true);
 IF NOT snapshot_v1.a13_derived_source_lineage_current(t,sub,jk,l.worker_actor,gen,l.output_sha256) THEN RETURN NULL; END IF;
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
  IF NOT snapshot_v1.a13_derived_source_lineage_current(t,sub,jk,d.actor_id,gen,d.digest) THEN RETURN NULL; END IF;
 END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('schemaVersion',1,'kind','A13_validated_aggregates','metric','sessions','total',o.total,
 'propertyLocalDate',to_char(o.day,'YYYY-MM-DD'),'observedAtEpoch',o.as_of,'sourceReceiptSHA256',encode(l.source_receipt_sha256,'hex'),
 'sourceArtifactSHA256',d.digest,'independentVerdictSHA256',verdict.digest,'verifiedTestSHA256',proof.digest);

 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_aggregate_source(text,text,text,bigint) FROM PUBLIC;

-- Explicit approval is a trusted operator action, not a customer/API call.
-- No target assignment, budget reservation or worker dispatch here.
CREATE FUNCTION snapshot_v1.a14_aggregate_approve(t text,sub text,target text,worker text,source text,gen bigint,expires timestamptz)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE p jsonb; hash text; existing snapshot_v1.a14_aggregate_handoff%ROWTYPE;
BEGIN
 IF session_user<>'a14_aggregate_approver' OR NOT snapshot_v1.recovery_is_open()
 OR t IS NULL OR sub IS NULL OR source IS NULL OR target IS NULL OR worker IS NULL OR source=target OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR expires IS NULL OR expires<=clock_timestamp() OR expires>clock_timestamp()+interval '24 hours' THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.aggregate_subject',sub,true);
 p:=snapshot_v1.a14_aggregate_source(t,sub,source,gen);IF p IS NULL THEN RETURN NULL;END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,worker,'A14') OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=target AND predecessor=source AND state='PLANNED' AND deadline>clock_timestamp() FOR SHARE) THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.a13_derived_source_lineage_current(t,sub,source,(SELECT l.worker_actor FROM snapshot_v1.a13_ga4_lineage l WHERE l.tenant_id=t AND l.subject=sub AND l.job_id=source AND l.lease_generation=gen),gen,p->>'sourceArtifactSHA256') THEN RETURN NULL; END IF;
 hash:=encode(sha256(convert_to(p::text,'UTF8')),'hex');
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('a14-aggregate',t,sub,target)::text,0));
 IF expires<=clock_timestamp() THEN RETURN NULL; END IF;
 SELECT * INTO existing FROM snapshot_v1.a14_aggregate_handoff WHERE tenant_id=t AND subject=sub AND target_job=target;
 IF FOUND THEN
 IF existing.worker_actor=worker AND existing.source_job=source AND existing.source_generation=gen AND existing.digest=hash AND existing.expires_at=expires THEN RETURN hash; END IF;
 RETURN NULL; END IF;
 INSERT INTO snapshot_v1.a13_validated_aggregate VALUES(t,sub,source,gen,hash,p) ON CONFLICT DO NOTHING;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_validated_aggregate WHERE tenant_id=t AND subject=sub AND source_job=source AND source_generation=gen AND digest=hash AND payload=p) THEN RETURN NULL; END IF;
 INSERT INTO snapshot_v1.a14_aggregate_handoff VALUES(t,sub,target,worker,source,gen,hash,expires);
 RETURN hash;
END;$fn$;
CREATE FUNCTION snapshot_v1.a14_aggregate_read(t text,sub text,target text,worker text)
RETURNS TABLE(digest text,content bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE handoff snapshot_v1.a14_aggregate_handoff%ROWTYPE; p jsonb;
BEGIN
 IF session_user<>'a14_aggregate_reader' OR NOT snapshot_v1.recovery_is_open() OR t IS NULL OR sub IS NULL OR target IS NULL OR worker IS NULL THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.aggregate_subject',sub,true);
 SELECT * INTO handoff FROM snapshot_v1.a14_aggregate_handoff h WHERE h.tenant_id=t AND h.subject=sub AND h.target_job=target AND h.worker_actor=worker;
 IF NOT FOUND OR handoff.expires_at<=clock_timestamp() THEN RETURN; END IF;
 p:=snapshot_v1.a14_aggregate_source(t,sub,handoff.source_job,handoff.source_generation); IF p IS NULL THEN RETURN; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,worker,'A14') OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=target AND predecessor=handoff.source_job AND (state='PLANNED' OR (state='RUNNING' AND lease_owner=worker AND lease_until>clock_timestamp())) AND deadline>clock_timestamp() FOR SHARE) THEN RETURN; END IF;
 IF NOT snapshot_v1.a13_derived_source_lineage_current(t,sub,handoff.source_job,current_setting('smarton.draft_worker',true),handoff.source_generation,p->>'sourceArtifactSHA256') THEN RETURN; END IF;
 RETURN QUERY SELECT a.digest,convert_to(a.payload::text,'UTF8') FROM snapshot_v1.a13_validated_aggregate a WHERE a.tenant_id=t AND a.subject=sub AND a.source_job=handoff.source_job AND a.source_generation=handoff.source_generation AND a.digest=handoff.digest AND a.payload=p AND handoff.expires_at>clock_timestamp();
END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_aggregate_approve(text,text,text,text,text,bigint,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.a14_aggregate_read(text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a14_aggregate_approver,a14_aggregate_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_aggregate_approve(text,text,text,text,text,bigint,timestamptz) TO a14_aggregate_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_aggregate_read(text,text,text,text) TO a14_aggregate_reader;
RESET ROLE;
COMMIT;
