-- Review-only role-specific helper installer; use exact matching prior role worker.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.a02a14_review_a01_bind(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND q.active AND q.expires_at>clock_timestamp();
 END;$fn$;

CREATE FUNCTION snapshot_v1.a02a14_review_a01_source(t text,s text,j text,g bigint,parent_id text)
 RETURNS TABLE(summary bytea,expiry bigint,producer text,review_id text,review_sha text,review_actor text,proof_id text,proof_sha text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; verdict snapshot_v1.artifact_receipt%ROWTYPE;
 proof snapshot_v1.artifact_receipt%ROWTYPE; m snapshot_v1.membership%ROWTYPE; link snapshot_v1.a01_output_source%ROWTYPE;
 a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE; n bigint; captured bigint; rid text;
 ids text[]; shas text[]:=ARRAY[]::text[]; kinds text[]:=ARRAY[]::text[]; observations jsonb:='[]'::jsonb; expires bigint:=253402300799;
 expected_proof text; expected_verdict text; doc jsonb;
 BEGIN
 IF NOT snapshot_v1.a02a14_review_a01_bind(t,s) OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$'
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

CREATE FUNCTION snapshot_v1.a02_review_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE; src record;
 ids text[]; rid text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint; m snapshot_v1.membership%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; derived_ids text[];
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open()
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.review_subject',true),'') THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a02_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' THEN RETURN NULL; END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a02_source_approval x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,330202));
   SELECT * INTO a FROM snapshot_v1.a02_source_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
       IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,'openai'::text)
       OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=rid) THEN RETURN NULL; END IF;
   SELECT * INTO v FROM snapshot_v1.a02_source_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>v.normalized_sha256
       OR a.kind=ANY(seen) THEN RETURN NULL; END IF;
   n:=floor(extract(epoch FROM clock_timestamp()));
   IF a.kind='adult_audience_aggregate' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'periodEndUtcEpoch')::bigint;
     IF captured>n OR captured<n-2419200 OR v.period_start+604800<>captured THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2419200);
   ELSIF a.kind='approved_market_priorities' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'effectiveAtUtcEpoch')::bigint;
     IF captured>n OR captured<n-2592000 THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2592000);
   ELSE RETURN NULL; END IF;
   seen:=array_append(seen,a.kind);
 END LOOP;
 IF NOT ('adult_audience_aggregate'=ANY(seen) AND 'approved_market_priorities'=ANY(seen)) THEN RETURN NULL; END IF;
 SELECT array_agg(x.derived_id ORDER BY x.derived_id) INTO derived_ids FROM snapshot_v1.a01_public_derived_consent x
 WHERE x.tenant_id=t AND x.subject=s AND x.target_job=j AND x.target_generation=g;
 IF cardinality(derived_ids) IS DISTINCT FROM 1 THEN RETURN NULL; END IF;
 rid:=derived_ids[1];
 SELECT x.* INTO d FROM snapshot_v1.a01_public_derived x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid;
 IF NOT FOUND OR d.source_producer=w OR encode(sha256(d.content),'hex')<>d.digest THEN RETURN NULL; END IF;
 -- 031 exact independent A15 proof, current original public source consents and
 -- accepted A01 predecessor; same lineage helper and locks, not a copied alias.
 SELECT * INTO src FROM snapshot_v1.a02a14_review_a01_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content OR src.review_id<>d.review_receipt_id OR src.review_sha<>d.review_sha256
 OR src.proof_id<>d.proof_receipt_id OR src.proof_sha<>d.proof_sha256 OR src.producer<>d.source_producer THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid||':'||j||':'||g,310101));
 SELECT x.* INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g;
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider)
 IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,d.digest,'openai'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_revoke x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g) THEN RETURN NULL; END IF;
 SELECT x.* INTO q FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job THEN RETURN NULL; END IF;
 expires:=least(expires,c.expires_epoch,src.expiry);
 IF expires<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expires;
 END;$fn$;

REVOKE ALL ON FUNCTION snapshot_v1.a02a14_review_a01_bind(text,text),snapshot_v1.a02a14_review_a01_source(text,text,text,bigint,text),snapshot_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
RESET ROLE;
COMMIT;
