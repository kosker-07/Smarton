-- Review-only 031. Distinct A02-safe A01 derived artifact, after actual A15 acceptance.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.a01_public_derived(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,derived_id text NOT NULL,
 source_job text NOT NULL,source_generation bigint NOT NULL,source_artifact_id text NOT NULL,source_artifact_sha256 text NOT NULL,
 source_producer text NOT NULL,review_receipt_id text NOT NULL,review_sha256 text NOT NULL,reviewer text NOT NULL,
 proof_receipt_id text NOT NULL,proof_sha256 text NOT NULL,
 content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 8192),
 digest text NOT NULL CHECK(digest=encode(sha256(content),'hex')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,derived_id),UNIQUE(tenant_id,subject,source_job,source_generation),UNIQUE(tenant_id,digest),
 CHECK(derived_id='a01-public-'||digest AND digest<>source_artifact_sha256),
 FOREIGN KEY(tenant_id,source_artifact_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,review_receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,proof_receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id)
);
CREATE TABLE snapshot_v1.a01_public_derived_consent(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,derived_id text NOT NULL,
 target_job text NOT NULL,target_worker text NOT NULL,target_generation bigint NOT NULL CHECK(target_generation BETWEEN 1 AND 2),
 scope_id text NOT NULL,scope_generation bigint NOT NULL CHECK(scope_generation>=1),role_job_sha256 text NOT NULL CHECK(role_job_sha256 ~ '^[a-f0-9]{64}$'),
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'),provider text NOT NULL CHECK(provider='openai'),expires_epoch bigint NOT NULL,
 PRIMARY KEY(tenant_id,subject,derived_id,target_job,target_generation),
 FOREIGN KEY(tenant_id,subject,derived_id) REFERENCES snapshot_v1.a01_public_derived(tenant_id,subject,derived_id)
);
CREATE TABLE snapshot_v1.a01_public_derived_revoke(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,derived_id text NOT NULL,target_job text NOT NULL,target_generation bigint NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,derived_id,target_job,target_generation),
 FOREIGN KEY(tenant_id,subject,derived_id,target_job,target_generation) REFERENCES snapshot_v1.a01_public_derived_consent(tenant_id,subject,derived_id,target_job,target_generation)
);
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a01_public_derived','a01_public_derived_consent','a01_public_derived_revoke'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a01_public_derived','a01_public_derived_consent','a01_public_derived_revoke','a01_output_source','a01_public_approval','a01_public_snapshot','a01_public_revocation','queue_job','queue_grant'] LOOP
  EXECUTE format($q$CREATE POLICY a01_derived_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''))$q$,tab);
  IF tab IN ('queue_job','queue_grant') THEN
   EXECUTE format($q$CREATE POLICY a01_derived_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
   USING(session_user IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY a01_derived_project_insert ON snapshot_v1.a01_public_derived FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_derived_projector' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_derived_consent_insert ON snapshot_v1.a01_public_derived_consent FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_derived_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_derived_revocation_insert ON snapshot_v1.a01_public_derived_revoke FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_derived_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_derived_artifact_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
 USING(session_user IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND job_subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_derived_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a01_derived_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);

CREATE FUNCTION snapshot_v1.a01_derived_bind(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND q.active AND q.expires_at>clock_timestamp();
 END;$fn$;

-- Exact original accepted A01, actual EVIDENCE and distinct A15 proof,
-- source backlinks and both live source consents. No inference or raw model
-- text is copied; summary is deterministic typed public observations.
CREATE FUNCTION snapshot_v1.a01_accepted_public_source(t text,s text,j text,g bigint,parent_id text)
 RETURNS TABLE(summary bytea,expiry bigint,producer text,review_id text,review_sha text,review_actor text,proof_id text,proof_sha text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; verdict snapshot_v1.artifact_receipt%ROWTYPE;
 proof snapshot_v1.artifact_receipt%ROWTYPE; m snapshot_v1.membership%ROWTYPE; link snapshot_v1.a01_output_source%ROWTYPE;
 a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE; n bigint; captured bigint; rid text;
 ids text[]; shas text[]:=ARRAY[]::text[]; kinds text[]:=ARRAY[]::text[]; observations jsonb:='[]'::jsonb; expires bigint:=253402300799;
 expected_proof text; expected_verdict text; doc jsonb;
 BEGIN
 IF NOT snapshot_v1.a01_derived_bind(t,s) OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR parent_id IS NULL OR parent_id !~ '^draft-[a-f0-9]{64}$' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>g OR q.producer IS NULL OR q.reviewer IS NULL OR q.producer=q.reviewer THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=parent_id;
 IF NOT FOUND OR p.provenance<>'AGENT_ARTIFACT' OR p.actor_role<>'A01' OR p.kind<>'A01_competitor_profile'
 OR p.digest IS DISTINCT FROM q.draft_sha256 OR p.actor_id IS DISTINCT FROM q.producer THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=p.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN; END IF;
 SELECT * INTO verdict FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g
 AND target_id=p.receipt_id AND provenance='INDEPENDENT_VERDICT' AND kind='A15_exact_artifact_verdict' AND actor_role='A15'
 AND target_sha256=p.digest AND target_producer=p.actor_id AND actor_id=q.reviewer AND snapshot_v1.artifact_receipt.verdict='PASS';
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=verdict.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_reviewer_A15' OR verdict.actor_id=p.actor_id THEN RETURN; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g
 AND receipt_id=verdict.evidence_id AND provenance='VERIFIED_TEST_EVIDENCE' AND kind='exact_test_evidence'
 AND actor_role='EVIDENCE' AND target_id=p.receipt_id AND target_sha256=p.digest AND target_producer=p.actor_id;
 IF NOT FOUND OR proof.actor_id=verdict.actor_id OR proof.actor_id=p.actor_id THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=proof.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_evidence' THEN RETURN; END IF;
 SELECT array_agg(x.source_receipt_id ORDER BY x.source_receipt_id) INTO ids FROM snapshot_v1.a01_output_source x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
   SELECT * INTO link FROM snapshot_v1.a01_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND x.artifact_receipt_id=parent_id AND x.source_receipt_id=rid;
   IF NOT FOUND OR link.source_kind=ANY(kinds) THEN RETURN; END IF;
   SELECT * INTO a FROM snapshot_v1.a01_public_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.kind,a.normalized_sha256) IS DISTINCT FROM
      (j,p.actor_id::text,g,link.source_kind,link.source_sha256)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid) THEN RETURN; END IF;
   SELECT * INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 THEN RETURN; END IF;
   doc:=convert_from(v.content,'UTF8')::jsonb;
   captured:=(doc->>'capturedAtUtcEpoch')::bigint;n:=floor(extract(epoch FROM clock_timestamp()));
   IF captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN; END IF;
   expires:=least(expires,a.consent_until,captured+604800);
   kinds:=array_append(kinds,v.kind);shas:=array_append(shas,v.normalized_sha256);
   -- Only approved typed source records, never the model's free text.
   observations:=observations||jsonb_build_array(jsonb_build_object('kind',v.kind,'sourceReceiptId',rid,'sourceSha256',v.normalized_sha256,
      'sourceUrl',doc->>'sourceUrl','capturedAtUtcEpoch',captured,'observation',doc->>'observation','channel',doc->>'channel'));
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(kinds) AND 'lawful_ad_library_observations'=ANY(kinds)) THEN RETURN; END IF;
 expected_proof:=encode(sha256(convert_to('a01-public-content-v1:'||p.digest||':'||shas[1]||':'||shas[2],'UTF8')),'hex');
 expected_verdict:=encode(sha256(convert_to('a01-public-review-pass-v1:'||p.digest||':'||proof.digest||':'||verdict.actor_id,'UTF8')),'hex');
 IF proof.digest<>expected_proof OR verdict.digest<>expected_verdict OR expires<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT convert_to(jsonb_build_object('schema',1,'kind','A01_public_competitor_profile','parentArtifactSha256',p.digest,
   'independentReviewSha256',verdict.digest,'sourceObservations',observations,'audience','adult_general_only',
   'classification','public_observations_only','executionAuthorized',false)::text,'UTF8'),
   expires,p.actor_id::text,verdict.receipt_id,verdict.digest,verdict.actor_id::text,proof.receipt_id,proof.digest;
 END;$fn$;

-- Dedicated projection verifies exact private parent bytes and source-kind
-- coverage. The actual A15 PASS is mandatory, not inferred from a queue flag.
CREATE FUNCTION snapshot_v1.a01_project_public(t text,s text,j text,g bigint,parent_id text,raw bytea)
 RETURNS TABLE(derived_id text,digest text) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE src record; d jsonb; item jsonb; ids jsonb; classification text; wanted text; found_kinds text[]:=ARRAY[]::text[];
 derived text; dig text; old snapshot_v1.a01_public_derived%ROWTYPE; parent_sha text;
 BEGIN
 IF session_user<>'a01_derived_projector' OR current_setting('log_parameter_max_length',true) IS DISTINCT FROM '0'
 OR current_setting('log_parameter_max_length_on_error',true) IS DISTINCT FROM '0'
 OR raw IS NULL OR octet_length(raw) NOT BETWEEN 1 AND 65536 THEN RETURN; END IF;
 SELECT * INTO src FROM snapshot_v1.a01_accepted_public_source(t,s,j,g,parent_id);
 IF NOT FOUND THEN RETURN; END IF;
 parent_sha:=substring(parent_id FROM 7);
 IF encode(sha256(raw),'hex')<>parent_sha THEN RETURN; END IF;
 d:=convert_from(raw,'UTF8')::jsonb;
 IF d->>'role' IS DISTINCT FROM 'A01' OR d->>'skill' IS DISTINCT FROM 'marketing-competitor-profiling'
 OR d->'result_schema_version' IS DISTINCT FROM '2'::jsonb OR d->>'status' IS DISTINCT FROM 'DRAFT'
 OR d->>'artifact_state' IS DISTINCT FROM 'DRAFT_REVIEW_REQUIRED' OR d->'execution_authorized' IS DISTINCT FROM 'false'::jsonb
 OR d->'artifact'->>'kind' IS DISTINCT FROM 'A01_competitor_profile' OR jsonb_typeof(d->'artifact'->'items') IS DISTINCT FROM 'array'
 OR jsonb_array_length(d->'artifact'->'items') NOT BETWEEN 1 AND 8 THEN RETURN; END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(d->'artifact'->'items') LOOP
   classification:=item->>'classification';ids:=item->'evidence_ids';
   wanted:=CASE WHEN classification IN ('public_content','public_offer','public_positioning') THEN 'dated_public_source_snapshot'
      WHEN classification='observed_ad' THEN 'lawful_ad_library_observations' ELSE NULL END;
   IF wanted IS NULL OR jsonb_typeof(ids) IS DISTINCT FROM 'array' OR jsonb_array_length(ids) NOT BETWEEN 1 AND 2
    OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a01_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
       AND x.source_kind=wanted AND ids ? x.source_receipt_id
       AND EXISTS(SELECT 1 FROM snapshot_v1.a01_public_snapshot v WHERE v.tenant_id=t AND v.subject=s AND v.receipt_id=x.source_receipt_id
          AND (CASE convert_from(v.content,'UTF8')::jsonb->>'observation'
             WHEN 'public_offer_visible' THEN 'public_offer' WHEN 'public_pricing_visible' THEN 'public_offer'
             WHEN 'public_business_positioning' THEN 'public_positioning' WHEN 'public_educational_content' THEN 'public_content'
             WHEN 'public_ad_observed' THEN 'observed_ad' WHEN 'public_ad_image_observed' THEN 'observed_ad'
             WHEN 'public_ad_video_observed' THEN 'observed_ad' ELSE NULL END)=classification))
    OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(ids) y(value) WHERE NOT EXISTS(SELECT 1 FROM snapshot_v1.a01_output_source x
       WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.source_receipt_id=y.value)) THEN RETURN; END IF;
   found_kinds:=array_append(found_kinds,wanted);
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(found_kinds) AND 'lawful_ad_library_observations'=ANY(found_kinds)) THEN RETURN; END IF;
 dig:=encode(sha256(src.summary),'hex');derived:='a01-public-'||dig;
 IF dig=parent_sha THEN RETURN; END IF;
 INSERT INTO snapshot_v1.a01_public_derived(tenant_id,subject,derived_id,source_job,source_generation,source_artifact_id,source_artifact_sha256,source_producer,
   review_receipt_id,review_sha256,reviewer,proof_receipt_id,proof_sha256,content,digest)
 VALUES(t,s,derived,j,g,parent_id,parent_sha,src.producer,src.review_id,src.review_sha,src.review_actor,src.proof_id,src.proof_sha,src.summary,dig) ON CONFLICT DO NOTHING;
 SELECT x.* INTO old FROM snapshot_v1.a01_public_derived x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=derived;
 IF NOT FOUND OR (old.source_job,old.source_generation,old.source_artifact_id,old.source_artifact_sha256,old.content,old.digest)
 IS DISTINCT FROM (j,g,parent_id,parent_sha,src.summary,dig) THEN RETURN; END IF;
 RETURN QUERY SELECT derived,dig;
 END;$fn$;

-- Independent reviewer/test service sees source records before verdict, no
-- provider scope, no model or queue mutation. No partial pair returned.
CREATE FUNCTION snapshot_v1.a01_review_public_sources(t text,s text,j text,g bigint,parent_id text,review_actor text)
 RETURNS TABLE(receipt_id text,normalized_sha256 text,content bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 link snapshot_v1.a01_output_source%ROWTYPE; a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE;
 ids text[]; rid text; n bigint; captured bigint; kinds text[]:=ARRAY[]::text[];
 BEGIN
 IF session_user<>'a01_review_source_reader' OR NOT snapshot_v1.a01_derived_bind(t,s) OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR parent_id IS NULL OR parent_id !~ '^draft-[a-f0-9]{64}$'
 OR review_actor IS NULL OR review_actor !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'REVIEW_PENDING' OR q.generation<>g OR q.producer IS NULL OR q.producer=review_actor THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=review_actor FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role NOT IN ('artifact_evidence','artifact_reviewer_A15') THEN RETURN; END IF;
 SELECT x.* INTO p FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.job_subject=s AND x.job_key=j AND x.generation=g AND x.receipt_id=parent_id;
 IF NOT FOUND OR p.kind<>'A01_competitor_profile' OR p.actor_role<>'A01' OR p.provenance<>'AGENT_ARTIFACT'
 OR p.digest<>q.draft_sha256 OR p.actor_id<>q.producer THEN RETURN; END IF;
 SELECT array_agg(x.source_receipt_id ORDER BY x.source_receipt_id) INTO ids FROM snapshot_v1.a01_output_source x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
   SELECT * INTO link FROM snapshot_v1.a01_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND x.artifact_receipt_id=parent_id AND x.source_receipt_id=rid;
   IF NOT FOUND OR link.source_kind=ANY(kinds) THEN RETURN; END IF;
   SELECT x.* INTO a FROM snapshot_v1.a01_public_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.kind,a.normalized_sha256) IS DISTINCT FROM
    (j,p.actor_id::text,g,link.source_kind,link.source_sha256)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid) THEN RETURN; END IF;
   SELECT x.* INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>v.normalized_sha256 THEN RETURN; END IF;
   captured:=(convert_from(v.content,'UTF8')::jsonb->>'capturedAtUtcEpoch')::bigint;n:=floor(extract(epoch FROM clock_timestamp()));
   IF captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN; END IF;
   kinds:=array_append(kinds,v.kind);
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(kinds) AND 'lawful_ad_library_observations'=ANY(kinds)) THEN RETURN; END IF;
 RETURN QUERY SELECT x.receipt_id,x.normalized_sha256,x.content FROM snapshot_v1.a01_public_snapshot x
  WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=ANY(ids) ORDER BY x.receipt_id;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a01_review_public_sources(text,text,text,bigint,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a01_review_source_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_review_public_sources(text,text,text,bigint,text,text) TO a01_review_source_reader;
CREATE FUNCTION snapshot_v1.a01_approve_derived(t text,s text,id_value text,target text,w text,g bigint,scope_value text,scope_gen bigint,job_sha text,digest_value text,until_epoch bigint,model_consent boolean)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE d snapshot_v1.a01_public_derived%ROWTYPE; src record; q snapshot_v1.queue_job%ROWTYPE; m snapshot_v1.membership%ROWTYPE; n bigint;
 BEGIN
 IF session_user<>'a01_derived_approver' OR model_consent IS DISTINCT FROM true OR NOT snapshot_v1.a01_derived_bind(t,s)
 OR id_value IS NULL OR id_value !~ '^a01-public-[a-f0-9]{64}$' OR target IS NULL OR target !~ '^[A-Za-z0-9_-]{1,64}$'
 OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR g IS NULL OR g NOT BETWEEN 1 AND 2
 OR scope_value IS NULL OR scope_value !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR scope_gen IS NULL OR scope_gen<1
 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$' OR digest_value IS NULL OR digest_value !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
 SELECT * INTO d FROM snapshot_v1.a01_public_derived WHERE tenant_id=t AND subject=s AND derived_id=id_value;
 IF NOT FOUND OR d.digest<>digest_value THEN RETURN false; END IF;
 SELECT * INTO src FROM snapshot_v1.a01_accepted_public_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||id_value||':'||target||':'||g,310101));
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' OR w=d.source_producer THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=target FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job OR q.state NOT IN ('PLANNED','RETRY_WAIT')
 OR q.generation+1<>g OR q.deadline<=clock_timestamp() THEN RETURN false; END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));
 IF until_epoch IS NULL OR until_epoch<=n OR until_epoch>least(n+86400,src.expiry) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a01_public_derived_consent(tenant_id,subject,derived_id,target_job,target_worker,target_generation,scope_id,scope_generation,role_job_sha256,digest,provider,expires_epoch)
 VALUES(t,s,id_value,target,w,g,scope_value,scope_gen,job_sha,digest_value,'openai',until_epoch) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_revoke_derived(t text,s text,id_value text,target text,g bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a01_derived_approver' OR NOT snapshot_v1.a01_derived_bind(t,s)
 OR id_value IS NULL OR id_value !~ '^a01-public-[a-f0-9]{64}$' OR target IS NULL OR target !~ '^[A-Za-z0-9_-]{1,64}$' OR g IS NULL OR g NOT BETWEEN 1 AND 2 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||id_value||':'||target||':'||g,310101));
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=id_value AND x.target_job=target AND x.target_generation=g) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a01_public_derived_revoke(tenant_id,subject,derived_id,target_job,target_generation)
 VALUES(t,s,id_value,target,g) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_read_derived(t text,s text,id_value text,target text,w text,g bigint,scope_value text,scope_gen bigint,job_sha text,digest_value text)
 RETURNS TABLE(kind text,normalized_sha256 text,content bytea,producer_id text) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE;
 src record; q snapshot_v1.queue_job%ROWTYPE; m snapshot_v1.membership%ROWTYPE; r snapshot_v1.role_attempt_grant%ROWTYPE; n bigint;
 BEGIN
 IF session_user<>'a01_derived_reader' OR NOT snapshot_v1.a01_derived_bind(t,s)
 OR id_value IS NULL OR id_value !~ '^a01-public-[a-f0-9]{64}$' THEN RETURN; END IF;
 SELECT x.* INTO d FROM snapshot_v1.a01_public_derived x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=id_value;
 IF NOT FOUND OR d.digest IS DISTINCT FROM digest_value THEN RETURN; END IF;
 SELECT * INTO src FROM snapshot_v1.a01_accepted_public_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content OR src.review_id<>d.review_receipt_id OR src.review_sha<>d.review_sha256
 OR src.proof_id<>d.proof_receipt_id OR src.proof_sha<>d.proof_sha256 OR src.producer<>d.source_producer THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||id_value||':'||target||':'||g,310101));
 SELECT x.* INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=id_value AND x.target_job=target AND x.target_generation=g;
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider)
 IS DISTINCT FROM (w,scope_value,scope_gen,job_sha,digest_value,'openai'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_revoke x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=id_value AND x.target_job=target AND x.target_generation=g) THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' OR w=d.source_producer THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=target FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner IS DISTINCT FROM w THEN RETURN; END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=s AND job_id=target AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR r.role<>'A02' OR r.skill<>'marketing-customer-research' OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2'
 OR r.skill_sha256<>'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0'
 OR r.envelope_sha256<>'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'
 OR r.worker_actor<>w OR r.scope_grant_id<>scope_value OR r.scope_generation<>scope_gen OR r.role_job_sha256<>job_sha
 OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.inputs_reviewed OR r.fixture_only THEN RETURN; END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));
 IF least(c.expires_epoch,src.expiry,r.deadline,r.lease_until,r.grant_expires_at,r.reservation_expires_at)<=n
 OR q.lease_until<=clock_timestamp() OR q.deadline<=clock_timestamp() OR encode(sha256(d.content),'hex')<>d.digest THEN RETURN; END IF;
 RETURN QUERY SELECT 'A01_public_competitor_profile'::text,d.digest,d.content,d.source_producer;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a01_derived_bind(text,text),snapshot_v1.a01_accepted_public_source(text,text,text,bigint,text),
 snapshot_v1.a01_project_public(text,text,text,bigint,text,bytea),
 snapshot_v1.a01_approve_derived(text,text,text,text,text,bigint,text,bigint,text,text,bigint,boolean),
 snapshot_v1.a01_revoke_derived(text,text,text,text,bigint),
 snapshot_v1.a01_read_derived(text,text,text,text,text,bigint,text,bigint,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a01_derived_projector,a01_derived_approver,a01_derived_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_project_public(text,text,text,bigint,text,bytea) TO a01_derived_projector;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_approve_derived(text,text,text,text,text,bigint,text,bigint,text,text,bigint,boolean),snapshot_v1.a01_revoke_derived(text,text,text,text,bigint) TO a01_derived_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_read_derived(text,text,text,text,text,bigint,text,bigint,text,text) TO a01_derived_reader;
RESET ROLE;
COMMIT;
