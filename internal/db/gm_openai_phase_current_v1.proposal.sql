-- Review only source-current phase check. No queue write, claim/grant/key/send.
BEGIN;
DO $p$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_raw_openai_purpose_v1.scope_matches(gm_raw_openai_purpose_v1.enrollment)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='fc5fd7c79c6e927cdbf4d84d66985d2378769b894d09d006e676a7e771cbd7f8')
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_openai_hold_review_v1.current(text,bigint)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='7e8432004cdbe8adc4252b20744a78ff3566d97addfab8a3defd4592ae658ec7')
 THEN RAISE EXCEPTION 'exact GM phase source prerequisites';END IF;
END $p$;
CREATE SCHEMA gm_openai_phase_review_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_phase_review_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY gm_phase_event_read ON snapshot_v1.queue_event FOR SELECT TO snapshot_owner
 USING(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE (e.tenant,e.subject,e.job)=(queue_event.tenant_id,queue_event.subject,queue_event.request_key)));
CREATE POLICY gm_phase_payload_receipt ON gm_openai_payload_custody_v1.receipt FOR SELECT TO snapshot_owner
 USING(session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE FUNCTION gm_openai_phase_review_v1.scope_matches(a gm_raw_openai_purpose_v1.enrollment,phase text,lease_value bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE;c gm_custody_v1.enrollment%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 fs jsonb; l snapshot_v1.customer_strategy_limit%ROWTYPE; policy_row snapshot_v1.customer_strategy_run_policy%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE; runrow snapshot_v1.customer_strategy_run%ROWTYPE;
 br snapshot_v1.managed_openai_review_binding%ROWTYPE;cf snapshot_v1.managed_openai_review_configuration%ROWTYPE; raw jsonb;cfg jsonb;quoted numeric;expiry_bound bigint;brand text;goals text;wanted text;
 BEGIN
 IF phase NOT IN ('PLANNED','RUNNING') OR lease_value IS NULL OR lease_value<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true OR a.base_sha<>gm_commitment_v1.enrollment_sha(e)
 OR gm_commitment_v1.approved(e) IS DISTINCT FROM true
 OR (a.tenant,a.subject,a.job,a.worker,a.generation,a.provider,a.model,a.seal,a.source_tuple,a.authority_sha,a.sources)
 IS DISTINCT FROM (e.tenant,e.subject,e.job,e.worker,e.generation,e.provider,e.model,e.seal,e.source_tuple,e.authority_sha,e.sources)
 OR a.expiry>e.expiry OR a.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR a.custody_sha<>gm_custody_v1.record_sha(c)
 OR NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='approve')
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='revoke') THEN RETURN false;END IF;
 SELECT jsonb_agg(jsonb_build_array(x->>0,
 encode(sha256(convert_to(replace(jsonb_build_array(e.tenant,e.subject,x->>3,x->>5,(x->>4)::bigint,x->>2)::text,', ',','),'UTF8')),'hex')||'.json',x->>2) ORDER BY (x->>0) COLLATE "C") INTO fs
 FROM jsonb_array_elements(c.private_sources) x;
 IF a.files IS DISTINCT FROM fs THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR a.manifest_sha<>encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex')
 OR (a.owner_actor,a.operator_actor,a.policy_version,a.limit_version,a.gm_descriptor)
 IS DISTINCT FROM (m.owner_actor,m.operator_actor,m.run_policy_version,m.limit_version,m.envelope->'GM')
 OR a.provider IS DISTINCT FROM a.gm_descriptor->>'provider' OR a.model IS DISTINCT FROM a.gm_descriptor->>'model'
 OR a.job IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(a.run_key,'GM')
 OR a.expiry>extract(epoch FROM m.expires_at)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key))
 THEN RETURN false;END IF;
 -- Actual current managed run, mapping, independent principals, policy and
 -- selected key generation. These are conditions for recording approval,
 -- not a live source-read transaction witness.
 PERFORM set_config('smarton.run_tenant',a.tenant,true);
 PERFORM set_config('smarton.request_subject',a.subject,true);
 SELECT * INTO runrow FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR (runrow.operator,runrow.policy_version) IS DISTINCT FROM (a.operator_actor,a.policy_version)
 OR runrow.deadline<to_timestamp(a.expiry) THEN RETURN false; END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>a.limit_version OR l.max_open=0 OR l.max_day=0 OR l.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO policy_row FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR policy_row.version<>a.policy_version OR policy_row.max_minutes<runrow.minutes OR policy_row.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant z WHERE (z.tenant_id,z.subject)=(a.tenant,a.subject);
 IF NOT FOUND OR NOT q.active OR q.expires_at<to_timestamp(a.expiry) THEN RETURN false;END IF;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal z WHERE z.tenant_id=a.tenant AND z.active AND ((z.duty='POLICY' AND z.actor=a.owner_actor) OR (z.duty='START' AND z.actor=a.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.active AND ((z.subject=a.owner_actor AND z.member_role='customer_strategy_owner') OR (z.subject=a.operator_actor AND z.member_role='customer_strategy_operator') OR (z.subject=a.subject AND z.member_role='viewer') OR (z.subject=a.worker AND z.member_role='artifact_producer_GM')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_job jq WHERE (jq.tenant_id,jq.subject)=(a.tenant,a.subject) AND (jq.request_key=a.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(a.sources) x WHERE x->>3=jq.request_key)) ORDER BY jq.request_key FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 IF snapshot_v1.customer_strategy_manifest_map_exact(a.tenant,a.subject,a.run_key) IS DISTINCT FROM true
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key) WHERE (z.tenant_id,z.subject,z.request_key,z.stage,z.job_key)=(a.tenant,a.subject,a.run_key,'GM',a.job) AND ((phase='PLANNED' AND j.state='PLANNED' AND j.generation+1=a.generation AND j.lease_owner IS NULL AND j.lease_until IS NULL)
 OR (phase='RUNNING' AND j.state='RUNNING' AND j.generation=a.generation AND j.lease_owner=a.worker
 AND j.lease_until=to_timestamp(lease_value) AND j.lease_until>clock_timestamp()))
 AND EXISTS(SELECT 1 FROM snapshot_v1.queue_event ev WHERE (ev.tenant_id,ev.subject,ev.request_key,ev.revision,ev.state)=(j.tenant_id,j.subject,j.request_key,j.revision,j.state)))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key)
 JOIN LATERAL jsonb_array_elements(a.sources) x ON (z.stage,z.job_key,j.generation,j.draft_sha256,j.producer)=(split_part(x->>0,'_',1),x->>3,(x->>4)::bigint,x->>2,x->>5)
 WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key) AND j.state='ACCEPTED' AND j.producer<>j.reviewer)<>4 THEN RETURN false;END IF;
 IF a.provider IS DISTINCT FROM 'openai' OR a.gm_descriptor->>'source_version_sha' IS DISTINCT FROM a.source_tuple
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key)) THEN RETURN false;END IF;
 SELECT * INTO br FROM snapshot_v1.managed_openai_review_binding z WHERE z.reader_login='customer_strategy_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(a.tenant,a.subject,a.run_key,a.job,'GM');
 IF NOT FOUND OR (br.configuration_sha,br.source_sha,br.reviewer_actor) IS DISTINCT FROM (a.gm_descriptor->>'config_sha',a.source_tuple,a.config_reviewer)
 OR br.cap_micro>(a.gm_descriptor->>'cap_micro')::bigint OR br.cap_micro>m.total_cap_micro THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.subject=a.config_reviewer AND z.member_role='artifact_reviewer_A15' AND z.active) THEN RETURN false;END IF;
 SELECT * INTO cf FROM snapshot_v1.managed_openai_review_configuration z WHERE (z.tenant_id,z.configuration_sha,z.reviewed_by)=(a.tenant,br.configuration_sha,br.reviewer_actor);
 IF NOT FOUND OR cf.configuration_sha<>encode(sha256(convert_to(cf.config_body,'UTF8')),'hex')
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(a.tenant,br.configuration_sha)) THEN RETURN false;END IF;
 raw:=cf.config_body::jsonb;cfg:=raw->'configuration';
 IF jsonb_typeof(raw) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(raw))<>2 OR raw->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(cfg) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(cfg))<>10
 OR NOT(cfg ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (cfg->>'tenant',cfg->>'provider',cfg->>'model') IS DISTINCT FROM (a.tenant,'openai',a.model)
 OR coalesce(cfg->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(cfg->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) k WHERE jsonb_typeof(cfg->k) IS DISTINCT FROM 'number' OR coalesce(cfg->>k,'')!~'^[1-9][0-9]{0,12}$') THEN RETURN false;END IF;
 IF (cfg->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR br.max_input_tokens+br.max_output_tokens>(cfg->>'context_tokens')::bigint
 OR (cfg->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000 OR br.max_output_tokens>(cfg->>'max_output_tokens')::bigint
 OR (cfg->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (cfg->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR (cfg->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 THEN RETURN false;END IF;
 quoted:=ceil((br.max_input_tokens::numeric*(cfg->>'input_rate_microusd_per_million')::numeric+br.max_output_tokens::numeric*(cfg->>'output_rate_microusd_per_million')::numeric)/1000000);
 expiry_bound:=least(e.expiry,(cfg->>'expires_at')::bigint);
 IF quoted>br.cap_micro OR expiry_bound<>a.plan_expiry OR a.expiry>expiry_bound OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault z WHERE z.tenant_id=a.tenant AND z.active AND z.key_ref=a.gm_descriptor->>'credential_ref' AND z.generation=(a.gm_descriptor->>'credential_generation')::bigint AND z.monthly_cap_minor::numeric*10000>=br.cap_micro) THEN RETURN false;END IF;
 SELECT z->>2 INTO brand FROM jsonb_array_elements(e.sources) z WHERE z->>0='versioned_brand_facts';
 SELECT z->>2 INTO goals FROM jsonb_array_elements(e.sources) z WHERE z->>0='approved_goals_caps';
 wanted:=encode(sha256(convert_to(jsonb_build_array('gm-managed-openai-plan-v1',a.base_sha,e.seal,e.source_tuple,brand,goals,a.manifest_sha,br.configuration_sha,br.reviewer_actor,e.model,a.gm_descriptor->>'credential_ref',(a.gm_descriptor->>'credential_generation')::bigint,br.max_input_tokens,br.max_output_tokens,br.cap_micro,quoted,expiry_bound)::text,'UTF8')),'hex');
 IF wanted IS DISTINCT FROM a.plan_sha THEN RETURN false;END IF;
 RETURN true;
 EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;
 END;$f$;
CREATE FUNCTION gm_openai_phase_review_v1.current(h text,expires bigint,phase text,lease_value bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;br gm_openai_hold_review_v1.binding%ROWTYPE;n bigint;
BEGIN
 IF session_user<>'gm_hold_writer' OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true
 OR expires IS NULL OR expires<=extract(epoch FROM clock_timestamp()) OR NOT pg_try_advisory_xact_lock_shared(726485108::bigint) OR NOT pg_try_advisory_xact_lock_shared(726485109::bigint) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',h,true);
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;
 IF NOT FOUND OR c.expiry<expires THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.record_sha(a) IS DISTINCT FROM h OR gm_raw_openai_purpose_v1.record_approved(a) IS DISTINCT FROM true OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||a.tenant,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',a.tenant,true);PERFORM set_config('smarton.request_subject',a.subject,true);
 SELECT * INTO br FROM gm_openai_hold_review_v1.binding b WHERE b.scope_sha=h;
 IF NOT FOUND OR br.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=a.tenant AND p.active AND ((p.duty='POLICY' AND p.actor=a.owner_actor) OR (p.duty='START' AND p.actor=a.operator_actor)) ORDER BY p.duty FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=a.tenant AND m.active AND m.subject IN (a.owner_actor,a.operator_actor,a.config_reviewer,a.subject,a.worker,br.reviewer_actor) ORDER BY m.subject FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>6 THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=a.tenant AND m.subject=br.reviewer_actor AND m.member_role='artifact_reviewer_A15' AND m.active) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_grant q WHERE (q.tenant_id,q.subject)=(a.tenant,a.subject) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=a.tenant AND v.active AND v.key_ref=a.gm_descriptor->>'credential_ref' AND v.generation=(a.gm_descriptor->>'credential_generation')::bigint FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.managed_openai_review_configuration v WHERE v.tenant_id=a.tenant AND v.configuration_sha=a.gm_descriptor->>'config_sha' FOR UPDATE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 RETURN gm_openai_phase_review_v1.scope_matches(a,phase,lease_value) IS TRUE AND gm_openai_hold_review_v1.form2_current(a,expires) IS TRUE;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_phase_review_v1.held_source_current(t text,s text,j text,g bigint,h text,phase text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v snapshot_v1.gm_hold_approval%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;b gm_openai_hold_review_v1.approved%ROWTYPE;d gm_openai_payload_custody_v1.receipt%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;money snapshot_v1.budget%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR phase NOT IN ('PLANNED','RUNNING') OR coalesce(h,'')!~'^[a-f0-9]{64}$' OR g NOT BETWEEN 1 AND 2 THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.gm_subject',s,true);
 PERFORM set_config('smarton.gm_final_subject',s,true);PERFORM set_config('smarton.gm_final_job',j,true);PERFORM set_config('smarton.gm_final_scope',h,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t,172017)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm_final_approval:'||h,0)) THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE (x.tenant,x.subject,x.job,x.generation,x.scope_sha)=(t,s,j,g,h);
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_hold_review_v1.approved x WHERE scope_sha=h;
 IF NOT FOUND OR b.commit_sha IS DISTINCT FROM gm_openai_hold_review_v1.commit_sha(c) OR EXISTS(SELECT 1 FROM gm_openai_hold_review_v1.revoked x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO d FROM gm_openai_payload_custody_v1.receipt x WHERE x.scope_sha=h;
 IF NOT FOUND OR (d.payload_sha,d.source_xid) IS DISTINCT FROM (c.payload_sha,c.source_xid) THEN RETURN false;END IF;
 SELECT a.* INTO v FROM snapshot_v1.gm_hold_approval a JOIN snapshot_v1.gm_hold_binding x USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,g) FOR SHARE OF a NOWAIT;
 IF NOT FOUND OR (v.worker_actor,v.authority_sha,v.seal_sha,v.source_tuple_sha,v.job_sha,v.lease_until,v.reservation_id) IS DISTINCT FROM
 (c.worker,c.authority_sha,c.seal_sha,c.source_tuple_sha,b.role_job_sha,(c.authority_body::jsonb->>'lease_until')::bigint,c.authority_body::jsonb->>'reservation_id')
 OR b.expiry<v.lease_until THEN RETURN false;END IF;
 IF gm_openai_phase_review_v1.current(h,b.expiry,phase,v.lease_until) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO money FROM snapshot_v1.budget x WHERE (x.tenant_id,x.kind,x.period_start,x.currency)=(t,'operating',v.period_start,'USD') FOR SHARE NOWAIT;
 IF NOT FOUND OR money.held<v.amount THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,v.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.period_start,r.currency,r.amount) IS DISTINCT FROM ('operating',v.period_start,'USD',v.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,v.reservation_id) FOR SHARE NOWAIT;
 RETURN FOUND AND o.state='HELD';
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_phase_review_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_phase_review_v1 TO gm_hold_writer;
GRANT EXECUTE ON FUNCTION gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text) TO gm_hold_writer;
COMMIT;
