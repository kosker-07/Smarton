-- Review-only independent GM preclaim enrollment fence, NOT source access.
-- Existing canonical proof uses session_user-specific source checks; do not
-- extend its roles or grant profile/worker raw functions to this principal.
-- This executable component binds independent attestations and locks the
-- exact still-PLANNED sealed source descriptors. It returns metadata only,
-- explicitly source_access_authorized=false until canonical locked projection
-- and separately controlled storage custody are reviewed and installed.
-- No roles are created or logged in by this proposal.
BEGIN;
DO $pre$
DECLARE n text; r record;
BEGIN
 FOREACH n IN ARRAY ARRAY['gm_plan_projector','gm_plan_owner_approver','gm_plan_source_approver'] LOOP
  SELECT * INTO r FROM pg_catalog.pg_roles WHERE rolname=n;
  IF NOT FOUND OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb
   OR r.rolinherit OR r.rolreplication OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
   THEN RAISE EXCEPTION 'independent GM role missing or unsafe'; END IF;
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_namespace z WHERE z.nspname IN ('snapshot_v1','profile_v1')
      AND (has_schema_privilege(r.oid,z.oid,'USAGE') OR has_schema_privilege(r.oid,z.oid,'CREATE')))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace z ON z.oid=p.pronamespace
      WHERE z.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(r.oid,p.oid,'EXECUTE'))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace z ON z.oid=c.relnamespace
      WHERE z.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
      AND (has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE,TRIGGER')))
   THEN RAISE EXCEPTION 'independent GM role has existing data authority'; END IF;
 END LOOP;
 IF to_regprocedure('snapshot_v1.gm_scoped_input_proof(text,text,text,text,text,bigint,text)') IS NULL
  OR to_regclass('snapshot_v1.a13_result_consent') IS NULL THEN RAISE EXCEPTION 'reviewed GM schema required'; END IF;
END;$pre$;
CREATE SCHEMA gm_commitment_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_commitment_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
CREATE TABLE gm_commitment_v1.enrollment(
 -- A privileged offline provisioner inserts exactly one immutable scope for
 -- the dedicated principal. No public thing, API or planner can enroll itself.
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 tenant text NOT NULL CHECK(length(tenant) BETWEEN 1 AND 96),
 subject text NOT NULL CHECK(subject ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 job text NOT NULL CHECK(job ~ '^[A-Za-z0-9_-]{1,64}$'),
 worker text NOT NULL CHECK(worker ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope text NOT NULL CHECK(scope ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 provider text NOT NULL, model text NOT NULL,
 seal text NOT NULL CHECK(seal ~ '^[a-f0-9]{64}$'),
 source_tuple text NOT NULL CHECK(source_tuple ~ '^[a-f0-9]{64}$'),
 authority_sha text NOT NULL CHECK(authority_sha ~ '^[a-f0-9]{64}$'),
 expiry bigint NOT NULL,
 -- Six sorted [kind,receipt,digest,source_job,source_generation,producer].
 -- No content. Both profile descriptors have last 3 fields null.
 sources jsonb NOT NULL CHECK(jsonb_typeof(sources)='array' AND jsonb_array_length(sources)=6),
 CHECK((provider='deepseek' AND model='deepseek-flash') OR
   (provider='openai' AND model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'))
);
CREATE TABLE gm_commitment_v1.decision(
 enrollment_sha text NOT NULL CHECK(enrollment_sha ~ '^[a-f0-9]{64}$'),
 principal name NOT NULL CHECK(principal IN ('gm_plan_owner_approver','gm_plan_source_approver')),
 action text NOT NULL CHECK(action IN ('approve','revoke')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(enrollment_sha,principal,action)
);
REVOKE ALL ON ALL TABLES IN SCHEMA gm_commitment_v1 FROM PUBLIC;
-- No runtime UPDATE/DELETE. Offline installer is outside the runtime trust
-- boundary. Even if it replaces an unapproved enrollment, all attestations
-- are committed to the full original row hash and cannot carry over.
CREATE FUNCTION gm_commitment_v1.enrollment_sha(e gm_commitment_v1.enrollment) RETURNS text
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT encode(sha256(convert_to(to_jsonb(e)::text,'UTF8')),'hex');
 $fn$;
CREATE FUNCTION gm_commitment_v1.decide(expected_sha text, action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_plan_owner_approver','gm_plan_source_approver')
 OR expected_sha IS NULL OR expected_sha !~ '^[a-f0-9]{64}$'
 OR action_value IS NULL OR action_value NOT IN ('approve','revoke') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(726485108);
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR expected_sha<>gm_commitment_v1.enrollment_sha(e)
 OR (action_value='approve' AND e.expiry<=extract(epoch FROM clock_timestamp())) THEN RETURN false; END IF;
 INSERT INTO gm_commitment_v1.decision(enrollment_sha,principal,action) VALUES(expected_sha,session_user,action_value)
 ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION gm_commitment_v1.approved(e gm_commitment_v1.enrollment) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT (SELECT count(*) FROM gm_commitment_v1.decision d WHERE d.enrollment_sha=gm_commitment_v1.enrollment_sha(e) AND d.action='approve')=2
 AND NOT EXISTS(SELECT 1 FROM gm_commitment_v1.decision d WHERE d.enrollment_sha=gm_commitment_v1.enrollment_sha(e) AND d.action='revoke');
 $fn$;
-- These RLS read/lock fences belong exclusively to the dedicated principal.
-- They grant no direct table privilege and expose no profile/source bytes.
-- Existing policies/function ACLs remain unchanged.
CREATE POLICY gm_plan_exact_bundle_read ON snapshot_v1.gm_evidence_bundle FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.subject,e.job)=(gm_evidence_bundle.tenant_id,gm_evidence_bundle.subject,gm_evidence_bundle.job_id)));
CREATE POLICY gm_plan_exact_bundle_lock ON snapshot_v1.gm_evidence_bundle FOR UPDATE TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.subject,e.job)=(gm_evidence_bundle.tenant_id,gm_evidence_bundle.subject,gm_evidence_bundle.job_id))) WITH CHECK(false);
CREATE POLICY gm_plan_exact_seal_read ON snapshot_v1.gm_evidence_seal FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.subject,e.job)=(gm_evidence_seal.tenant_id,gm_evidence_seal.subject,gm_evidence_seal.job_id)));
CREATE POLICY gm_plan_exact_handoff_read ON snapshot_v1.gm_evidence_handoff FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.subject,e.job)=(gm_evidence_handoff.tenant_id,gm_evidence_handoff.subject,gm_evidence_handoff.job_id)));
-- Only the exact target and four enrolled jobs plus strategy_draft rows for
-- the SAME enrolled tenant/subject are visible to snapshot_owner internally.
-- This last case is required to reject a superseding strategy job using the
-- canonical newest-job predicate; no rows are returned to the projector and
-- it has no table/schema privilege. The lock policy covers only exact jobs.
CREATE POLICY gm_plan_exact_job_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=queue_job.tenant_id AND e.subject=queue_job.subject AND (e.job=request_key OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=request_key) OR kind='strategy_draft')));
CREATE POLICY gm_plan_exact_job_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=queue_job.tenant_id AND e.subject=queue_job.subject AND (e.job=request_key OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=request_key)))) WITH CHECK(false);
CREATE POLICY gm_plan_exact_receipt_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=artifact_receipt.tenant_id AND e.subject=artifact_receipt.job_subject AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>1=receipt_id AND x->>3=job_key)));
CREATE POLICY gm_plan_exact_provider_read ON snapshot_v1.production_provider_approval FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=production_provider_approval.tenant_id AND e.subject=production_provider_approval.subject AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=job_id AND (x->>4)::bigint=lease_generation)));
CREATE POLICY gm_plan_exact_provider_lock ON snapshot_v1.production_provider_approval FOR UPDATE TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=production_provider_approval.tenant_id AND e.subject=production_provider_approval.subject AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=job_id AND (x->>4)::bigint=lease_generation))) WITH CHECK(false);
CREATE FUNCTION gm_commitment_v1.locked_enrollment() RETURNS TABLE(
 enrollment_sha256 text,seal_sha256 text,source_tuple_sha256 text,expires_at bigint,source_access_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE; b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 j snapshot_v1.queue_job%ROWTYPE; h snapshot_v1.gm_evidence_handoff%ROWTYPE;
 a snapshot_v1.artifact_receipt%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 s jsonb; expected_kind text; refs jsonb; seal_value text; a13_source jsonb;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(726485108);
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR e.expiry<=extract(epoch FROM clock_timestamp()) OR NOT gm_commitment_v1.approved(e) THEN RETURN; END IF;
 -- Reject malformed enrollment before row access, including duplicate kinds,
 -- invalid identities and a source tuple hash not committed by the enrollment.
 IF (SELECT array_agg(x->>0 ORDER BY (x->>0) COLLATE "C") FROM jsonb_array_elements(e.sources) x)
 IS DISTINCT FROM ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report','approved_goals_caps','versioned_brand_facts'] THEN RETURN; END IF;
 FOR s IN SELECT x FROM jsonb_array_elements(e.sources) x LOOP
  IF jsonb_typeof(s)<>'array' OR jsonb_array_length(s)<>6 OR (s->>1) IS NULL OR (s->>1) !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR (s->>2) IS NULL OR (s->>2) !~ '^[a-f0-9]{64}$' THEN RETURN; END IF;
  IF s->>0 LIKE 'A%' THEN
   IF (s->>3) IS NULL OR (s->>3) !~ '^[A-Za-z0-9_-]{1,64}$' OR (s->>3)=e.job OR (s->>4) IS NULL OR (s->>4) NOT IN ('1','2') OR (s->>5) IS NULL OR (s->>5) !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' THEN RETURN; END IF;
  ELSIF s->>3 IS NOT NULL OR s->>4 IS NOT NULL OR s->>5 IS NOT NULL THEN RETURN; END IF;
 END LOOP;
 IF (SELECT count(DISTINCT x->>1) FROM jsonb_array_elements(e.sources) x)<>6
 OR (SELECT count(DISTINCT x->>2) FROM jsonb_array_elements(e.sources) x)<>6
 OR (SELECT count(DISTINCT x->>3) FROM jsonb_array_elements(e.sources) x)<>4 THEN RETURN; END IF;
 SELECT jsonb_agg(jsonb_build_array(x->>0,x->>1,x->>2) ORDER BY (x->>0) COLLATE "C") INTO refs FROM jsonb_array_elements(e.sources) x;
 IF encode(sha256(convert_to(refs::text,'UTF8')),'hex')<>e.source_tuple THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',e.tenant,true);
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle x WHERE (x.tenant_id,x.subject,x.job_id)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR (b.worker_actor,b.scope_grant_id) IS DISTINCT FROM (e.worker,e.scope)
 OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<to_timestamp(e.expiry) THEN RETURN; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.state<>'PLANNED' OR j.generation+1<>e.generation OR j.lease_owner IS NOT NULL OR j.lease_until IS NOT NULL OR j.deadline<to_timestamp(e.expiry)
 OR (j.retry_at IS NOT NULL AND j.retry_at>clock_timestamp()) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=e.tenant AND x.subject=e.subject AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>e.job))) THEN RETURN; END IF;
 SELECT encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
 b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,extract(epoch FROM b.expires_at),
 (SELECT jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind) FROM snapshot_v1.gm_evidence_handoff x
 WHERE (x.tenant_id,x.subject,x.job_id)=(e.tenant,e.subject,e.job)))::text,'UTF8')),'hex') INTO seal_value;
 IF seal_value IS DISTINCT FROM e.seal OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal x WHERE (x.tenant_id,x.subject,x.job_id,x.bundle_sha256)=(e.tenant,e.subject,e.job,e.seal)) THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>0='versioned_brand_facts' AND x->>1='brand-v'||b.brand_version||'-'||b.brand_sha256 AND x->>2=b.brand_sha256) THEN RETURN; END IF;
 FOR s IN SELECT x FROM jsonb_array_elements(e.sources) x WHERE x->>0 LIKE 'A%' ORDER BY x->>0 LOOP
  SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff x WHERE (x.tenant_id,x.subject,x.job_id,x.kind)=(e.tenant,e.subject,e.job,s->>0);
  IF NOT FOUND OR (h.source_job,h.source_generation,h.receipt_id,h.output_sha256) IS DISTINCT FROM (s->>3,(s->>4)::bigint,s->>1,s->>2) THEN RETURN; END IF;
  SELECT * INTO j FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(e.tenant,e.subject,h.source_job) FOR SHARE;
  IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>h.source_generation OR j.producer IS DISTINCT FROM s->>5 OR j.reviewer IS NULL OR j.reviewer=j.producer OR j.draft_sha256 IS DISTINCT FROM h.output_sha256 THEN RETURN; END IF;
  SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.job_subject,x.job_key,x.generation,x.receipt_id)=(e.tenant,e.subject,h.source_job,h.source_generation,h.receipt_id);
  IF NOT FOUND OR (a.kind,a.digest,a.actor_id,a.provenance) IS DISTINCT FROM (s->>0,s->>2,s->>5,'AGENT_ARTIFACT') OR a.issued_at+interval '24 hours'<to_timestamp(e.expiry) THEN RETURN; END IF;
  SELECT * INTO p FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(e.tenant,e.subject,h.source_job,h.source_generation) FOR SHARE;
  IF NOT FOUND OR NOT p.active THEN RETURN; END IF;
  IF s->>0='A13_attribution_evidence' THEN a13_source=s; END IF;
 END LOOP;
 -- Same source-provider revocation lock as canonical A13 consent revoker.
 PERFORM pg_advisory_xact_lock(hashtextextended(e.tenant||':'||e.subject||':'||(a13_source->>3),721204));
 IF EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(e.tenant,e.subject,a13_source->>3,(a13_source->>4)::bigint))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(e.tenant,e.subject,a13_source->>3,(a13_source->>4)::bigint))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_result_consent x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.output_sha256,x.target_role,x.target_job,x.target_generation,x.model)
 =(e.tenant,e.subject,a13_source->>3,(a13_source->>4)::bigint,a13_source->>2,'GM',e.job,e.generation,e.model) AND x.consent_until>=e.expiry) THEN RETURN; END IF;
 -- This is NOT the canonical locked proof: profile payload/current GA4 and
 -- provider-selected vault/limits checks must still be attached to the new
 -- dedicated source projection via explicit reviewed helper changes.
 IF NOT gm_commitment_v1.approved(e) OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT gm_commitment_v1.enrollment_sha(e),e.seal,e.source_tuple,e.expiry,false;
 END;$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_commitment_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_commitment_v1 TO gm_plan_projector,gm_plan_owner_approver,gm_plan_source_approver;
GRANT EXECUTE ON FUNCTION gm_commitment_v1.decide(text,text) TO gm_plan_owner_approver,gm_plan_source_approver;
GRANT EXECUTE ON FUNCTION gm_commitment_v1.locked_enrollment() TO gm_plan_projector;
RESET ROLE;
COMMIT;
