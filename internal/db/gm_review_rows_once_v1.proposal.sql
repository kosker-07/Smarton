-- Proposal only, not live. Apply as snapshot_owner after 048.
-- Same checks, same signature, owner and grants as 048; the A14 branch reads its
-- locked source rows once instead of once per output row and once more to return.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE OR REPLACE FUNCTION snapshot_v1.review_a02_a14_rows(t text,s text,j text,g bigint,k text,parent_id text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; r snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; prov snapshot_v1.production_provider_approval%ROWTYPE; exp bigint; role_value text; n bigint;
 kinds text[]; ids text[]; digests text[]; contents bytea[];
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver')
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR s IS DISTINCT FROM nullif(current_setting('smarton.review_subject',true),'')
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR g IS NULL OR g NOT BETWEEN 1 AND 2
 OR parent_id IS NULL OR parent_id !~ '^draft-[a-f0-9]{64}$'
 OR k NOT IN ('A02_market_matrix','A14_performance_report') OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 role_value:=split_part(k,'_',1);
 IF NOT snapshot_v1.artifact_admitted(t,s,j,g) THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state NOT IN ('REVIEW_PENDING','ACCEPTED') OR q.generation<>g THEN RETURN; END IF;
 SELECT x.* INTO p FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.job_subject=s AND x.job_key=j AND x.generation=g AND x.receipt_id=parent_id;
 IF NOT FOUND OR p.kind<>k OR p.provenance<>'AGENT_ARTIFACT' OR p.actor_role<>role_value OR p.actor_id<>q.producer
 OR p.digest IS DISTINCT FROM q.draft_sha256 OR p.issued_at<=clock_timestamp()-interval '24 hours'
 OR NOT snapshot_v1.artifact_actor_role(t,p.actor_id,role_value) THEN RETURN; END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=s AND job_id=j AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR r.role<>role_value OR r.worker_actor<>p.actor_id OR r.fixture_only OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.inputs_reviewed
 OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2' OR r.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR (role_value='A02' AND (r.skill<>'marketing-customer-research' OR r.skill_sha256<>'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0' OR r.envelope_sha256<>'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'))
 OR (role_value='A14' AND (r.skill<>'marketing-analytics' OR r.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7' OR r.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169')) THEN RETURN; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=s AND job_id=j;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256<>p.digest OR a.lease_generation<>g OR a.worker_actor<>p.actor_id OR a.authority_sha256<>r.authority_sha256 OR a.reservation_id<>r.reservation_id THEN RETURN; END IF;
 SELECT * INTO prov FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=s AND job_id=j AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT prov.active OR prov.authority_sha256<>a.authority_sha256 OR prov.request_sha256<>a.request_sha256 OR prov.model<>r.model THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.request_sha256=a.request_sha256 AND x.payload_sha256=prov.payload_sha256 AND x.configuration_sha256=prov.configuration_sha256 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN; END IF;
 IF (SELECT count(DISTINCT stage) FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.lease_generation=g AND z.worker_actor=p.actor_id AND z.stage IN ('PRECOMMIT','FINISH') AND z.state='REVIEW_PENDING' AND z.request_sha256=a.request_sha256 AND z.output_sha256=p.digest)<>2 THEN RETURN; END IF;
 IF role_value='A02' THEN
  exp:=snapshot_v1.a02_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  IF exp IS NULL THEN RETURN; END IF;
  SELECT count(*) INTO n FROM snapshot_v1.a02_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id;
  IF n<>3 OR (SELECT count(DISTINCT x.source_sha256) FROM snapshot_v1.a02_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>3 THEN RETURN; END IF;
  IF EXISTS(SELECT 1 FROM snapshot_v1.a02_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND
    NOT (EXISTS(SELECT 1 FROM snapshot_v1.a02_source_approval y WHERE (y.tenant_id,y.subject,y.job_id,y.generation,y.kind,y.receipt_id,y.normalized_sha256)=(t,s,j,g,x.source_kind,x.source_receipt_id,x.source_sha256))
      OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_consent y WHERE (y.tenant_id,y.subject,y.target_job,y.target_generation,y.derived_id,y.digest)=(t,s,j,g,x.source_receipt_id,x.source_sha256) AND x.source_kind='A01_public_competitor_profile'))) THEN RETURN; END IF;
  RETURN QUERY SELECT x.source_kind,x.source_receipt_id,x.source_sha256,
    CASE WHEN x.source_kind='A01_public_competitor_profile' THEN d.content ELSE z.content END,exp
    FROM snapshot_v1.a02_output_source x LEFT JOIN snapshot_v1.a01_public_derived d ON (d.tenant_id,d.subject,d.derived_id)=(x.tenant_id,x.subject,x.derived_receipt_id)
    LEFT JOIN snapshot_v1.a02_source_snapshot z ON (z.tenant_id,z.subject,z.receipt_id)=(x.tenant_id,x.subject,x.intake_receipt_id)
    WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 ELSE
  exp:=snapshot_v1.a14_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  IF exp IS NULL THEN RETURN; END IF;
  -- Read the source rows once. sources_current above already holds every source
  -- lock until commit; 048 evaluated the same function four more times here.
  SELECT array_agg(z.source_kind),array_agg(z.receipt_id),array_agg(z.digest),array_agg(z.content) INTO kinds,ids,digests,contents
   FROM snapshot_v1.a14_review_source_rows(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256) z;
  IF cardinality(kinds) IS DISTINCT FROM 3 THEN RETURN; END IF;
  IF (SELECT count(*) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id)<>3
  OR (SELECT count(DISTINCT x.source_sha256) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>3
  OR EXISTS(SELECT 1 FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND NOT EXISTS(SELECT 1 FROM unnest(kinds,ids,digests) z(source_kind,receipt_id,digest) WHERE (z.source_kind,z.receipt_id,z.digest)=(x.source_kind,x.source_receipt_id,x.source_sha256))) THEN RETURN; END IF;
  RETURN QUERY SELECT z.source_kind,z.receipt_id,z.digest,z.content,exp
    FROM unnest(kinds,ids,digests,contents) z(source_kind,receipt_id,digest,content);
 END IF;
 END;$fn$;
COMMIT;
