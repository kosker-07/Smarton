-- Review-only additive post-claim, actual four-predecessor metadata fence.
-- No role grant, attempt, provider approval, launch or send is authorized.
-- Independent raw/phase and claim-only review must be installed unchanged.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF to_regprocedure('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)') IS NULL
 OR to_regprocedure('gm_openai_claim_only_v1.approved(text)') IS NULL
 OR to_regprocedure('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)') IS NULL
 THEN RAISE EXCEPTION 'GM actual execution lineage prerequisites absent'; END IF;
END $pre$;
-- Only source receipts belonging to the immutable enrolled run may be read
-- internally by the exact hold writer; no raw/table grants to role logins.
CREATE POLICY gm_execution_actual_receipts ON snapshot_v1.artifact_receipt
 FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer' AND EXISTS(
 SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e
 CROSS JOIN LATERAL jsonb_array_elements(e.sources) x
 WHERE (e.tenant,e.subject,x->>3,(x->>4)::bigint)=(artifact_receipt.tenant_id,artifact_receipt.job_subject,artifact_receipt.job_key,artifact_receipt.generation)));
CREATE POLICY gm_execution_actual_usage ON snapshot_v1.production_usage_receipt
 FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer' AND EXISTS(
 SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e
 CROSS JOIN LATERAL jsonb_array_elements(e.sources) x
 WHERE (e.tenant,e.subject,x->>3)=(production_usage_receipt.tenant_id,production_usage_receipt.subject,production_usage_receipt.job_id)));
-- No authenticated caller may create this proof from a PLANNED job or a
-- caller-supplied lease. The existing phase gate supplies current owner,
-- custody, held budget and form2 checks. The actual four receipt chain is
-- separately rechecked, not inferred from the queue's ACCEPTED state.
CREATE FUNCTION snapshot_v1.gm_actual_execution_lineage(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(lineage_sha text,source_sha text,request_sha text,payload_sha text,lease_until bigint,
 role_grant_authorized boolean,attempt_authorized boolean,provider_authorized boolean,launch_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;
 x gm_openai_claim_only_v1.opened%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 w jsonb;item jsonb;proof jsonb:='[]'::jsonb;one jsonb;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS DISTINCT FROM 1 OR coalesce(h,'')!~'^[a-f0-9]{64}$'
 OR (SELECT count(*) FROM (VALUES
 ('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)','ccdd6d7b3f835a155b40725c264cfe5a0b555afccb6e71aaf48517b825d13249',true),
 ('gm_openai_claim_only_v1.approved(text)','7af8f7c1ee5dd3dd7add1af61f48d42d63230a580d9deda59a4c211710123748',false),
 ('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)','792c3158a3b597844078ac1a2ea525dee1769f04c6042b64a27456603010d1a7',false),
 ('snapshot_v1.gm_managed_openai_attempt_stopped()','1823d80e26df8bb37521788968c015bcabf7d031c53a129f64bb7abc6771f823',true)
 ) v(sig,digest,definer) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile='v'
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) z
 WHERE z.grantee<>p.proowner AND NOT(v.sig LIKE 'gm_openai_phase_review_v1.held_source_current(%' AND z.grantee=to_regrole('gm_hold_writer')::oid AND z.privilege_type='EXECUTE' AND NOT z.is_grantable)))<>4
 OR (SELECT count(*) FROM (VALUES ('snapshot_v1.role_attempt_grant','zz_gm_openai_grant_stopped'),
 ('snapshot_v1.production_dispatch','zz_gm_openai_dispatch_stopped'),('snapshot_v1.deepseek_presend','zz_gm_openai_deepseek_stopped')) v(rel,n)
 JOIN pg_trigger tr ON tr.tgrelid=to_regclass(v.rel) AND tr.tgname=v.n AND tr.tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()')
 WHERE tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0)<>3
 OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204))
 OR gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'RUNNING') IS DISTINCT FROM true
 OR gm_openai_claim_only_v1.approved(h) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR (a.tenant,a.subject,a.job,a.generation,a.provider) IS DISTINCT FROM (t,s,j,g,'openai') THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);
 IF NOT FOUND OR (c.base_sha,c.plan_sha,c.source_tuple_sha,c.worker,c.authority_sha) IS DISTINCT FROM (a.base_sha,a.plan_sha,a.source_tuple,a.worker,a.authority_sha) THEN RETURN;END IF;
 SELECT * INTO x FROM gm_openai_claim_only_v1.opened z WHERE (z.scope_sha,z.tenant,z.subject,z.job,z.generation,z.claimed)=(h,t,s,j,g,true);
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR (q.state,q.generation,q.lease_owner,q.revision,q.lease_until) IS DISTINCT FROM ('RUNNING',g,c.worker,x.previous_revision+1,to_timestamp(x.lease_until))
 OR x.worker IS DISTINCT FROM c.worker OR x.lease_until IS DISTINCT FROM (c.authority_body::jsonb->>'lease_until')::bigint
 OR x.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,a.run_key);
 IF NOT FOUND OR m.envelope->'GM'->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_gm_late_marker(t,s,a.run_key) THEN RETURN;END IF;
 w:=snapshot_v1.manifest_gm_late_descriptor(t,s,a.run_key,m.envelope->'GM');
 IF w IS NULL OR w IS DISTINCT FROM a.gm_descriptor OR w->>'source_version_sha' IS DISTINCT FROM c.source_tuple_sha THEN RETURN;END IF;
 IF (SELECT array_agg(y->>0 ORDER BY (y->>0) COLLATE "C") FROM jsonb_array_elements(a.sources) y)
 IS DISTINCT FROM ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report','approved_goals_caps','versioned_brand_facts'] THEN RETURN;END IF;
 IF (SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(y->>0,y->>1,y->>2) ORDER BY (y->>0) COLLATE "C")::text,'UTF8')),'hex') FROM jsonb_array_elements(a.sources) y)
 IS DISTINCT FROM c.source_tuple_sha THEN RETURN;END IF;
 FOR item IN SELECT y FROM jsonb_array_elements(a.sources) y WHERE y->>0 LIKE 'A%' ORDER BY (y->>0) COLLATE "C" LOOP
 SELECT count(*),min(jsonb_build_array(item->>0,p.receipt_id,p.digest,p.job_key,p.generation,p.actor_id,v.receipt_id,v.digest,f.receipt_id,f.digest,u.request_sha256,u.payload_sha256,u.configuration_sha256,u.response_sha256,u.reply_sha256)::text)::jsonb INTO n,one
 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job jq
 ON (z.tenant_id,z.subject,z.job_key)=(jq.tenant_id,jq.subject,jq.request_key)
 JOIN snapshot_v1.artifact_receipt p ON (p.tenant_id,p.job_subject,p.job_key,p.generation,p.receipt_id,p.digest,p.actor_id,p.kind,p.provenance)=
 (jq.tenant_id,jq.subject,jq.request_key,jq.generation,item->>1,item->>2,jq.producer,item->>0,'AGENT_ARTIFACT')
 JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer,v.actor_id,v.actor_role,v.kind,v.provenance,v.verdict)=
 (p.tenant_id,p.job_subject,p.job_key,p.generation,p.receipt_id,p.digest,p.actor_id,jq.reviewer,'A15','A15_exact_artifact_verdict','INDEPENDENT_VERDICT','PASS')
 JOIN snapshot_v1.artifact_receipt f ON (f.tenant_id,f.job_subject,f.job_key,f.generation,f.receipt_id,f.target_id,f.target_sha256,f.target_producer,f.actor_role,f.kind,f.provenance)=
 (v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id,p.receipt_id,p.digest,p.actor_id,'EVIDENCE','exact_test_evidence','VERIFIED_TEST_EVIDENCE')
 JOIN snapshot_v1.production_usage_receipt u ON (u.tenant_id,u.subject,u.job_id)=(jq.tenant_id,jq.subject,jq.request_key)
 WHERE (z.tenant_id,z.subject,z.request_key,z.stage,z.job_key,jq.state,jq.generation,jq.draft_sha256,jq.producer,p.actor_role)=
 (t,s,a.run_key,split_part(item->>0,'_',1),item->>3,'ACCEPTED',(item->>4)::bigint,item->>2,item->>5,split_part(item->>0,'_',1))
 AND jq.producer<>jq.reviewer AND f.actor_id NOT IN (jq.producer,jq.reviewer);
 IF n<>1 OR one IS NULL THEN RETURN;END IF;
 proof:=proof||jsonb_build_array(one);
 END LOOP;
 IF jsonb_array_length(proof)<>4 OR x.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN QUERY SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-execution-lineage-v1',h,c.base_sha,c.plan_sha,c.source_tuple_sha,c.authority_sha,c.request_sha,c.payload_sha,x.challenge,x.lease_until,proof)::text,'UTF8')),'hex'),
 c.source_tuple_sha,c.request_sha,c.payload_sha,x.lease_until,false,false,false,false;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text) TO gm_hold_writer;
COMMIT;
