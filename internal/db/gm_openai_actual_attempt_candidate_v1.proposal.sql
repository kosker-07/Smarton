-- Review-only exact post-claim role grant candidate. Metadata only.
-- This proposal cannot issue any role grant, provider approval or send.
-- No trigger is altered, no canonical migration, no new runtime grants.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text)') IS NULL
 OR to_regprocedure('gm_openai_claim_only_v1.approved(text)') IS NULL
 OR to_regprocedure('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)') IS NULL
 OR to_regclass('gm_openai_hold_review_v1.approved') IS NULL
 OR to_regclass('gm_openai_payload_custody_v1.receipt') IS NULL
 THEN RAISE EXCEPTION 'GM attempt candidate requires original actual claim and four-source lineage'; END IF;
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()') AND p.prosecdef AND p.provolatile='v'
 AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='1823d80e26df8bb37521788968c015bcabf7d031c53a129f64bb7abc6771f823')
 OR (SELECT count(*) FROM (VALUES ('snapshot_v1.role_attempt_grant','zz_gm_openai_grant_stopped'),
 ('snapshot_v1.production_dispatch','zz_gm_openai_dispatch_stopped'),('snapshot_v1.deepseek_presend','zz_gm_openai_deepseek_stopped')) v(rel,n)
 JOIN pg_trigger tr ON tr.tgrelid=to_regclass(v.rel) AND tr.tgname=v.n AND tr.tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()')
 WHERE tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0)<>3
 THEN RAISE EXCEPTION 'GM explicit execution stops must remain exact'; END IF;
END $pre$;
-- Only the original hold writer may obtain a metadata digest.
-- Candidate includes the precise canonical grant field projection, current
-- lineage/request/payload, independent role-job approval and config/cap.
CREATE FUNCTION snapshot_v1.gm_actual_attempt_candidate(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(candidate_sha text,request_sha text,payload_sha text,lease_until bigint,
 role_grant_authorized boolean,provider_authorized boolean,launch_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE l record;c gm_openai_commitment_v1.commitment%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 b gm_openai_hold_review_v1.approved%ROWTYPE;v snapshot_v1.gm_hold_approval%ROWTYPE;
 x jsonb;candidate jsonb;d text;
BEGIN
 IF session_user<>'gm_hold_writer' OR g IS DISTINCT FROM 1 OR coalesce(h,'')!~'^[a-f0-9]{64}$' THEN RETURN;END IF;
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text)')
 AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='b493784a3b6b1b09204e7d38da73470e42f71dd67f69e5174aef6739ca1b0526'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
 WHERE acl.grantee<>p.proowner AND NOT(acl.grantee=to_regrole('gm_hold_writer')::oid AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable)))
 THEN RETURN;END IF;
 SELECT * INTO l FROM snapshot_v1.gm_actual_execution_lineage(t,s,j,g,h);
 IF NOT FOUND OR (l.role_grant_authorized,l.attempt_authorized,l.provider_authorized,l.launch_authorized)
 IS DISTINCT FROM (false,false,false,false) THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR (a.tenant,a.subject,a.job,a.generation,a.provider,a.authority_sha,a.source_tuple) IS DISTINCT FROM (t,s,j,g,'openai',c.authority_sha,l.source_sha) THEN RETURN;END IF;
 SELECT * INTO b FROM gm_openai_hold_review_v1.approved z WHERE z.scope_sha=h;
 IF NOT FOUND OR EXISTS(SELECT FROM gm_openai_hold_review_v1.revoked z WHERE z.scope_sha=h)
 OR b.commit_sha IS DISTINCT FROM gm_openai_hold_review_v1.commit_sha(c) THEN RETURN;END IF;
 SELECT * INTO v FROM snapshot_v1.gm_hold_approval z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,g) FOR SHARE NOWAIT;
 IF NOT FOUND OR (v.worker_actor,v.authority_sha,v.seal_sha,v.source_tuple_sha,v.job_sha,v.lease_until) IS DISTINCT FROM
 (c.worker,c.authority_sha,c.seal_sha,c.source_tuple_sha,b.role_job_sha,l.lease_until)
 OR gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'RUNNING') IS DISTINCT FROM true THEN RETURN;END IF;
 x:=c.authority_body::jsonb;
 IF (x->>'role',x->>'provider',x->>'model',x->'key'->>'tenant',x->'key'->>'subject',x->'key'->>'job_id',x->'key'->>'worker_actor',(x->'key'->>'lease_generation')::bigint)
 IS DISTINCT FROM ('GM','openai',a.model,t,s,j,c.worker,g)
 OR (x->>'reservation_id',(x->>'reserved_microusd')::bigint,x->>'scope_grant_id',(x->>'scope_generation')::bigint,(x->>'lease_until')::bigint)
 IS DISTINCT FROM (v.reservation_id,v.amount*10000,v.scope_id,v.scope_generation,l.lease_until)
 OR (x->>'reserved_microusd')::bigint IS DISTINCT FROM (a.gm_descriptor->>'cap_micro')::bigint
 OR x->>'model' IS DISTINCT FROM a.gm_descriptor->>'model'
 OR x->>'route' IS DISTINCT FROM 'gpt-primary'
 OR (x->>'grant_expires_at')::bigint<l.lease_until OR (x->>'reservation_expires_at')::bigint<l.lease_until
 OR l.lease_until<=extract(epoch FROM clock_timestamp())
 OR (l.request_sha,l.payload_sha) IS DISTINCT FROM (c.request_sha,c.payload_sha)
 THEN RETURN;END IF;
 -- Positional projection exactly follows internal.skills.role_attempts._COLUMNS.
 candidate:=jsonb_build_array(t,s,j,c.worker,g,'GM',x->>'skill',x->>'version',x->>'skill_sha256',x->>'envelope_sha256',x->>'manifest_sha256',
 b.role_job_sha,c.authority_sha,x->>'policy_version',x->>'scope_grant_id',(x->>'scope_generation')::bigint,
 x->>'reservation_id',(x->>'reservation_generation')::bigint,(x->>'reserved_microusd')::bigint,x->>'model',x->>'route',x->>'idempotency_key',
 (x->>'deadline')::bigint,(x->>'lease_until')::bigint,(x->>'grant_expires_at')::bigint,(x->>'reservation_expires_at')::bigint,
 (x->>'max_input_tokens')::bigint,(x->>'max_output_tokens')::bigint,false,true,true,true);
 IF jsonb_array_length(candidate)<>32 OR EXISTS(SELECT FROM jsonb_array_elements(candidate) e WHERE e='null'::jsonb) THEN RETURN;END IF;
 d:=encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-candidate-v1',h,l.lineage_sha,c.schema_sha,l.request_sha,l.payload_sha,a.gm_descriptor->>'config_sha',b.commit_sha,candidate)::text,'UTF8')),'hex');
 IF l.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN QUERY SELECT d,l.request_sha,l.payload_sha,l.lease_until,false,false,false;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text) TO gm_hold_writer;
COMMIT;
