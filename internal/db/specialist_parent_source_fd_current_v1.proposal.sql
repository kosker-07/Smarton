-- Review-only dependent parent source FD authorization metadata.
-- No old function replacement, no source bytes, no credential, no claim,
-- provider dispatch, usage or publishing grant. Only independently scoped
-- reviewer login may check the actual current A03/A11 claimed source.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.specialist_parent_source_fd_current(text,text,text,text,bigint,text)') IS NOT NULL
 OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)')
    AND p.prosrc=$exact$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int; lineage record; run_key text;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime','specialist_response_reviewer','specialist_draft_promoter') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR (session_user IN ('specialist_response_reviewer','specialist_draft_promoter') AND
   (t,s,j) IS DISTINCT FROM (nullif(current_setting('smarton.specialist_output_tenant',true),''),
   nullif(current_setting('smarton.specialist_output_subject',true),''),nullif(current_setting('smarton.specialist_output_job',true),'')))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 IF st='A03' THEN
   SELECT m.request_key INTO run_key FROM snapshot_v1.customer_strategy_specialist_job m WHERE (m.tenant_id,m.subject,m.job_key,m.role)=(t,s,j,'A03');
   IF NOT FOUND THEN RETURN false;END IF;
   SELECT * INTO lineage FROM snapshot_v1.specialist_copy_lineage(t,s,run_key);
   IF NOT FOUND THEN RETURN false;END IF;
 END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   IF st='A03' THEN
    IF i->>'kind'='GM_strategy_brief' AND (a.job_key,a.kind) IS DISTINCT FROM (run_key,'GM_strategy') THEN RETURN false;END IF;
    IF i->>'kind'='A06_fact_checked_copy' AND (a.job_key,a.kind,a.digest) IS DISTINCT FROM (lineage.copy_job,'A06_fact_checked_copy',lineage.copy_digest) THEN RETURN false;END IF;
    IF i->>'kind'='A15_exact_artifact_verdict' AND (a.job_key,a.receipt_id) IS DISTINCT FROM (lineage.copy_job,lineage.copy_review_id) THEN RETURN false;END IF;
   END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$exact$ AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 OR NOT EXISTS(SELECT FROM pg_roles r WHERE r.rolname='specialist_response_reviewer' AND r.rolcanlogin
   AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
   AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'dependent source FD exact private predecessor unavailable';END IF;
END $pre$;
CREATE FUNCTION snapshot_v1.specialist_parent_source_fd_current(t text,s text,j text,w text,g bigint,st text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'specialist_response_reviewer' OR t IS NULL OR s IS NULL OR w IS NULL OR g IS DISTINCT FROM 1
 OR j IS NULL OR st IS NULL OR st NOT IN ('A03','A11') OR j !~ '^sp1-[a-f0-9]{48}-A(03|11)$' OR right(j,3) IS DISTINCT FROM st
 OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL
 OR nullif(current_setting('smarton.specialist_output_tenant',true),'') IS NOT NULL
 OR nullif(current_setting('smarton.specialist_output_subject',true),'') IS NOT NULL
 OR nullif(current_setting('smarton.specialist_output_job',true),'') IS NOT NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);
 PERFORM set_config('smarton.specialist_output_tenant',t,true);
 PERFORM set_config('smarton.specialist_output_subject',s,true);
 PERFORM set_config('smarton.specialist_output_job',j,true);
 IF snapshot_v1.specialist_job_claim_source_current(t,s,j,st,w) IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_job q JOIN snapshot_v1.customer_strategy_specialist_job x
  ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
  WHERE (q.tenant_id,q.subject,q.request_key,x.role,q.generation,q.lease_owner)=(t,s,j,st,g,w)
   AND q.state='RUNNING' AND q.lease_until>clock_timestamp() AND q.deadline>=q.lease_until FOR SHARE OF q;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.specialist_parent_source_fd_current(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.specialist_parent_source_fd_current(text,text,text,text,bigint,text) TO specialist_response_reviewer;
COMMIT;
