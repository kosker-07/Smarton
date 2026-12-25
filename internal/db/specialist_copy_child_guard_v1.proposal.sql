-- Review-only deterministic A06 child safety. No source/admission routing.
-- Reserved copy1-sp1-... keys cannot accept without exact independent PASS.
BEGIN;
DO $p$ BEGIN
 IF to_regprocedure('snapshot_v1.specialist_accepted(text,text,text,text,text)') IS NULL
 OR to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') IS NULL
 OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE request_key LIKE 'copy1-sp1-%')
 THEN RAISE EXCEPTION 'copy child prerequisites';END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.specialist_copy_child_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE parent_key text; q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF NEW.request_key NOT LIKE 'copy1-sp1-%' THEN RETURN NEW;END IF;
 parent_key:=substring(NEW.request_key from 7);
 IF NEW.request_key !~ '^copy1-sp1-[a-f0-9]{48}-A06$' OR NEW.predecessor IS DISTINCT FROM parent_key
  OR session_user NOT IN ('queue_runtime','queue_reviewer') THEN RETURN NULL;END IF;
 PERFORM snapshot_v1.specialist_scope(NEW.tenant_id,NEW.subject);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(NEW.tenant_id,NEW.subject,parent_key);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.deadline<NEW.deadline OR q.deadline<=clock_timestamp()
  OR NOT snapshot_v1.specialist_job_current(NEW.tenant_id,NEW.subject,parent_key,'A06')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,parent_key,'A06','A06_copy_reference_plan')) THEN RETURN NULL;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'queue_runtime' OR NEW.state<>'PLANNED' OR NEW.generation<>0 OR NEW.revision<>0 THEN RETURN NULL;END IF;
  IF NOT snapshot_v1.specialist_job_claim_source_current(NEW.tenant_id,NEW.subject,parent_key,'A06',q.producer) THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF (NEW.predecessor,NEW.deadline) IS DISTINCT FROM (OLD.predecessor,OLD.deadline) THEN RETURN NULL;END IF;
 IF NEW.state IS NOT DISTINCT FROM OLD.state THEN
  IF (NEW.generation,NEW.lease_owner,NEW.lease_until,NEW.producer,NEW.reviewer,NEW.draft_sha256,NEW.revision)
     IS DISTINCT FROM (OLD.generation,OLD.lease_owner,OLD.lease_until,OLD.producer,OLD.reviewer,OLD.draft_sha256,OLD.revision) THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF NEW.state IN ('RUNNING','REVIEW_PENDING') THEN
  IF session_user<>'queue_runtime' OR NOT snapshot_v1.specialist_job_claim_source_current(NEW.tenant_id,NEW.subject,parent_key,'A06',q.producer) THEN RETURN NULL;END IF;
  IF NEW.state='RUNNING' AND (OLD.state<>'PLANNED' OR NEW.generation<>1 OR NEW.lease_owner IS DISTINCT FROM q.producer OR NEW.lease_until>NEW.deadline) THEN RETURN NULL;END IF;
  IF NEW.state='REVIEW_PENDING' AND (OLD.state<>'RUNNING' OR NEW.producer IS DISTINCT FROM q.producer) THEN RETURN NULL;END IF;
 ELSIF NEW.state='ACCEPTED' THEN
  IF session_user<>'queue_reviewer' OR OLD.state<>'REVIEW_PENDING' OR NEW.producer IS DISTINCT FROM q.producer
   OR NOT EXISTS(
   SELECT 1 FROM snapshot_v1.artifact_receipt a
   JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
   JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
   JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
   JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
   JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
   WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.generation)
    AND a.kind='A06_fact_checked_copy' AND a.actor_id=NEW.producer AND a.digest=NEW.draft_sha256 AND a.actor_role='A06' AND a.provenance='AGENT_ARTIFACT'
    AND v.actor_id=NEW.reviewer AND v.actor_role='A15' AND v.provenance='INDEPENDENT_VERDICT' AND v.kind='A15_exact_artifact_verdict' AND v.verdict='PASS'
    AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
    AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id AND e.actor_role='EVIDENCE' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.kind='exact_test_evidence'
    AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id
    AND pm.active AND pm.member_role='artifact_producer_A06' AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
   FOR SHARE OF pm,rm,em) THEN RETURN NULL;END IF;
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER specialist_copy_child_guard BEFORE INSERT OR UPDATE ON snapshot_v1.queue_job
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.specialist_copy_child_guard();
REVOKE ALL ON FUNCTION snapshot_v1.specialist_copy_child_guard() FROM PUBLIC;
COMMIT;
