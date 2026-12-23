-- Review-only role-specific helper installer; use exact matching prior role worker.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.a14_review_ga4_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader')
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

CREATE FUNCTION snapshot_v1.a14_review_aggregate_source(t text,sub text,jk text,gen bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text:='A13'; l snapshot_v1.a13_ga4_lineage%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR sub IS DISTINCT FROM nullif(current_setting('smarton.aggregate_subject',true),'') THEN RETURN NULL; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.draft_subject',sub,true); PERFORM set_config('smarton.draft_worker',l.worker_actor,true);
 IF NOT snapshot_v1.a14_review_ga4_current(t,sub,jk,l.worker_actor,gen,l.output_sha256) THEN RETURN NULL; END IF;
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
  IF NOT snapshot_v1.a14_review_ga4_current(t,sub,jk,d.actor_id,gen,d.digest) THEN RETURN NULL; END IF;
 END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('schemaVersion',1,'kind','A13_validated_aggregates','metric','sessions','total',o.total,
 'propertyLocalDate',to_char(o.day,'YYYY-MM-DD'),'observedAtEpoch',o.as_of,'sourceReceiptSHA256',encode(l.source_receipt_sha256,'hex'),
 'sourceArtifactSHA256',d.digest,'independentVerdictSHA256',verdict.digest,'verifiedTestSHA256',proof.digest);

 END; $fn$;

CREATE FUNCTION snapshot_v1.a14_review_source_rows(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE;v snapshot_v1.a14_history_snapshot%ROWTYPE; x snapshot_v1.a14_history_approval%ROWTYPE;
 v2 snapshot_v1.a14_history_snapshot%ROWTYPE; h snapshot_v1.a14_aggregate_handoff%ROWTYPE; d snapshot_v1.a13_validated_aggregate%ROWTYPE;
 l snapshot_v1.a13_ga4_lineage%ROWTYPE; m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE;
 qq snapshot_v1.queue_grant%ROWTYPE; sr snapshot_v1.artifact_receipt%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 cg snapshot_v1.connector_grant%ROWTYPE; obs snapshot_v1.ga4_live_observation%ROWTYPE;
 p jsonb; n bigint; expiry bigint;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open()
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.review_subject',true),'') THEN RETURN; END IF;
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
 p:=snapshot_v1.a14_review_aggregate_source(t,s,h.source_job,h.source_generation);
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

CREATE FUNCTION snapshot_v1.a14_review_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE z snapshot_v1.a14_source_seal%ROWTYPE;actual record;seen integer:=0;expiry bigint:=253402300799;
 BEGIN
 -- Materialization verifies exact caller/GUC and acquires all current source
 -- locks before checking sealed metadata; no source can be replaced under it.
 FOR actual IN SELECT * FROM snapshot_v1.a14_review_source_rows(t,s,j,w,g,scope_id,scope_gen,job_sha) LOOP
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
REVOKE ALL ON FUNCTION snapshot_v1.a14_review_ga4_current(text,text,text,text,bigint,text),snapshot_v1.a14_review_aggregate_source(text,text,text,bigint),snapshot_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text),snapshot_v1.a14_review_sources_current(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
RESET ROLE;
COMMIT;
