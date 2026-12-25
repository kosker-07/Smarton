-- Additive review-only GM late owner refinement. No provider, grant, queue,
-- raw data, key or financial authority. Install after exact GM metadata
-- and source/custody schemas, before the separately reviewed raw/phase overlay.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.manifest_gm_late_source(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, request_key snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL, descriptor_sha text NOT NULL CHECK(descriptor_sha~'^[a-f0-9]{64}$'),
 enrollment_sha text NOT NULL CHECK(enrollment_sha~'^[a-f0-9]{64}$'),
 custody_sha text NOT NULL CHECK(custody_sha~'^[a-f0-9]{64}$'),
 source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key));
CREATE TABLE snapshot_v1.manifest_gm_late_source_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.manifest_gm_late_source(tenant_id,subject,request_key));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_gm_late_source','manifest_gm_late_source_revoked'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY gm_late_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(
 session_user IN ('customer_strategy_limit_admin','customer_strategy_openai_metadata_reader','customer_strategy_gm_openai_metadata_reader','gm_plan_projector','gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver','gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer')
 AND (tenant_id,subject,request_key)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true)))$q$,tab);
 EXECUTE format($q$CREATE POLICY gm_late_exact_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='customer_strategy_limit_admin' AND (tenant_id,subject,request_key)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true)))$q$,tab);
 END LOOP;
END $p$;
-- Exact owner-only metadata, never raw bytes. The canonical source projector
-- and custody broker must independently establish current proofs afterwards.
CREATE POLICY gm_late_owner_queue ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(
 session_user='customer_strategy_limit_admin' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE
 (e.tenant,e.subject)=(queue_job.tenant_id,queue_job.subject) AND (e.tenant,e.subject,e.job)=
 (current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true))
 AND (queue_job.request_key=e.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=queue_job.request_key))));
CREATE POLICY gm_late_owner_receipts ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner USING(
 session_user='customer_strategy_limit_admin' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE
 (e.tenant,e.subject)=(artifact_receipt.tenant_id,artifact_receipt.job_subject)
 AND (e.tenant,e.subject,e.job)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true))
 AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=artifact_receipt.job_key AND (x->>4)::bigint=artifact_receipt.generation)));
CREATE POLICY gm_late_owner_usage ON snapshot_v1.production_usage_receipt FOR SELECT TO snapshot_owner USING(
 session_user='customer_strategy_limit_admin' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE
 (e.tenant,e.subject)=(production_usage_receipt.tenant_id,production_usage_receipt.subject)
 AND (e.tenant,e.subject,e.job)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true))
 AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=production_usage_receipt.job_id)));
CREATE POLICY gm_late_owner_bundle ON snapshot_v1.gm_evidence_bundle FOR SELECT TO snapshot_owner USING(
 session_user='customer_strategy_limit_admin' AND (tenant_id,subject,job_id)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true)));
-- Bounded custody metadata only; lookup is scoped to one enrolled job set by
-- an authenticated definer and independently compared with the recorded row.
CREATE POLICY gm_late_custody_read ON gm_custody_v1.enrollment FOR SELECT TO snapshot_owner USING(
 session_user IN ('customer_strategy_limit_admin','customer_strategy_openai_metadata_reader','customer_strategy_gm_openai_metadata_reader','gm_plan_projector','gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver','gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer')
 AND (tenant,subject,job)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true)));
CREATE POLICY gm_late_custody_decision_read ON gm_custody_v1.decision FOR SELECT TO snapshot_owner USING(
 session_user IN ('customer_strategy_limit_admin','customer_strategy_openai_metadata_reader','customer_strategy_gm_openai_metadata_reader','gm_plan_projector','gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver','gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer')
 AND EXISTS(SELECT 1 FROM gm_custody_v1.enrollment c WHERE (c.tenant,c.subject,c.job)=(current_setting('smarton.gm_late_tenant',true),current_setting('smarton.gm_late_subject',true),current_setting('smarton.gm_late_request',true)) AND c.gm_enrollment_sha=decision.gm_enrollment_sha));
CREATE FUNCTION snapshot_v1.manifest_gm_late_marker(t text,s text,k text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',t,s,k,'GM')::text,'UTF8')),'hex')
$f$;
CREATE FUNCTION snapshot_v1.manifest_gm_late_descriptor(t text,s text,k text,base jsonb) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.manifest_gm_late_source%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;c gm_custody_v1.enrollment%ROWTYPE;
BEGIN
 IF base IS NULL THEN RETURN NULL;END IF;
 IF base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_gm_late_marker(t,s,k) THEN RETURN base;END IF;
 IF session_user NOT IN ('customer_strategy_limit_admin','customer_strategy_openai_metadata_reader','customer_strategy_gm_openai_metadata_reader','gm_plan_projector','gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver','gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer')
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0))
 OR NOT pg_try_advisory_xact_lock_shared(726485108) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.gm_late_tenant',t,true);PERFORM set_config('smarton.gm_late_subject',s,true);PERFORM set_config('smarton.gm_late_request',k,true);
 SELECT * INTO a FROM snapshot_v1.manifest_gm_late_source x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR a.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(base::text,'UTF8')),'hex')
 OR EXISTS(SELECT FROM snapshot_v1.manifest_gm_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN NULL;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR (e.tenant,e.subject,e.job,e.source_tuple,e.provider) IS DISTINCT FROM (t,s,k,a.source_sha,'openai')
 OR e.expiry<=extract(epoch FROM clock_timestamp()) OR gm_commitment_v1.enrollment_sha(e)<>a.enrollment_sha OR NOT gm_commitment_v1.approved(e) THEN RETURN NULL;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR gm_custody_v1.record_sha(c)<>a.custody_sha
 OR NOT EXISTS(SELECT FROM gm_custody_v1.decision d WHERE (d.custody_sha,d.gm_enrollment_sha,d.action)=(a.custody_sha,a.enrollment_sha,'approve'))
 OR EXISTS(SELECT FROM gm_custody_v1.decision d WHERE (d.custody_sha,d.gm_enrollment_sha,d.action)=(a.custody_sha,a.enrollment_sha,'revoke')) THEN RETURN NULL;END IF;
 RETURN jsonb_set(base,'{source_version_sha}',to_jsonb(a.source_sha),false);
EXCEPTION WHEN data_exception OR lock_not_available OR deadlock_detected THEN RETURN NULL;
END;$f$;
CREATE FUNCTION snapshot_v1.approve_manifest_gm_late_source(s text,k text,w jsonb,expected_enrollment text,expected_custody text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 e gm_commitment_v1.enrollment%ROWTYPE;c gm_custody_v1.enrollment%ROWTYPE;b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 t text;base jsonb;x jsonb;n integer;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR w IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;t:=actor.tenant_id;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM set_config('smarton.gm_late_tenant',t,true);PERFORM set_config('smarton.gm_late_subject',s,true);PERFORM set_config('smarton.gm_late_request',k,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0)) OR NOT pg_try_advisory_xact_lock(726485108) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest a WHERE (a.tenant_id,a.subject,a.request_key,a.owner_actor)=(t,s,k,actor.actor);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR NOT snapshot_v1.customer_strategy_manifest_valid(m.envelope,m.total_cap_micro)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked a WHERE (a.tenant_id,a.subject,a.request_key)=(t,s,k))
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_end a WHERE (a.tenant_id,a.subject,a.request_key)=(t,s,k))
 OR snapshot_v1.customer_strategy_run_open(t,s,k) IS DISTINCT FROM true OR snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) IS DISTINCT FROM true THEN RETURN false;END IF;
 base:=m.envelope->'GM';
 IF base->>'provider' IS DISTINCT FROM 'openai' OR base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_gm_late_marker(t,s,k)
 OR coalesce(w->>'source_version_sha','')!~'^[a-f0-9]{64}$' OR w->>'source_version_sha'=base->>'source_version_sha'
 OR jsonb_set(base,'{source_version_sha}',to_jsonb(w->>'source_version_sha'),false) IS DISTINCT FROM w THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR (e.tenant,e.subject,e.job,e.provider,e.model,e.source_tuple) IS DISTINCT FROM (t,s,k,'openai',w->>'model',w->>'source_version_sha')
 OR gm_commitment_v1.enrollment_sha(e) IS DISTINCT FROM expected_enrollment OR NOT gm_commitment_v1.approved(e) OR e.expiry<=extract(epoch FROM clock_timestamp()) OR to_timestamp(e.expiry)>m.expires_at THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR gm_custody_v1.record_sha(c) IS DISTINCT FROM expected_custody
 OR NOT EXISTS(SELECT FROM gm_custody_v1.decision d WHERE (d.custody_sha,d.gm_enrollment_sha,d.action)=(expected_custody,expected_enrollment,'approve'))
 OR EXISTS(SELECT FROM gm_custody_v1.decision d WHERE (d.custody_sha,d.gm_enrollment_sha,d.action)=(expected_custody,expected_enrollment,'revoke')) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle a WHERE (a.tenant_id,a.subject,a.job_id)=(t,s,k);
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<to_timestamp(e.expiry)
 OR (b.worker_actor,b.scope_grant_id) IS DISTINCT FROM (e.worker,e.scope)
 OR NOT EXISTS(SELECT FROM jsonb_array_elements(e.sources) z WHERE z->>0='versioned_brand_facts' AND z->>1='brand-v'||b.brand_version||'-'||b.brand_sha256 AND z->>2=b.brand_sha256)
 OR NOT EXISTS(SELECT FROM jsonb_array_elements(e.sources) z WHERE z->>0='approved_goals_caps' AND z->>1='goals-v'||b.goal_version||'-'||(z->>2)) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.queue_job a WHERE (a.tenant_id,a.subject,a.request_key,a.state,a.generation)=(t,s,k,'PLANNED',0)) THEN RETURN false;END IF;
 -- Only exact source jobs in this managed run; independently admitted PASS
 -- and verified test evidence must target the actual producer's actual bytes.
 FOR x IN SELECT z FROM jsonb_array_elements(e.sources) z WHERE z->>0 LIKE 'A%' LOOP
 SELECT count(*) INTO n FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job j
 ON (a.tenant_id,a.subject,a.job_key)=(j.tenant_id,j.subject,j.request_key)
 JOIN snapshot_v1.artifact_receipt p ON (p.tenant_id,p.job_subject,p.job_key,p.generation,p.receipt_id,p.digest,p.actor_id,p.kind,p.provenance)=
 (j.tenant_id,j.subject,j.request_key,j.generation,x->>1,x->>2,j.producer,x->>0,'AGENT_ARTIFACT')
 JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer,v.actor_id,v.actor_role,v.kind,v.provenance,v.verdict)=
 (p.tenant_id,p.job_subject,p.job_key,p.generation,p.receipt_id,p.digest,p.actor_id,j.reviewer,'A15','A15_exact_artifact_verdict','INDEPENDENT_VERDICT','PASS')
 JOIN snapshot_v1.artifact_receipt f ON (f.tenant_id,f.job_subject,f.job_key,f.generation,f.receipt_id,f.target_id,f.target_sha256,f.target_producer,f.actor_role,f.kind,f.provenance)=
 (v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id,p.receipt_id,p.digest,p.actor_id,'EVIDENCE','exact_test_evidence','VERIFIED_TEST_EVIDENCE')
 WHERE (a.tenant_id,a.subject,a.request_key,a.stage,a.job_key,j.state,j.generation,j.draft_sha256,j.producer,p.actor_role)=(t,s,k,split_part(x->>0,'_',1),x->>3,'ACCEPTED',(x->>4)::bigint,x->>2,x->>5,split_part(x->>0,'_',1))
 AND j.producer<>j.reviewer AND f.actor_id NOT IN (j.producer,j.reviewer)
 AND (SELECT count(*) FROM snapshot_v1.production_usage_receipt u WHERE (u.tenant_id,u.subject,u.job_id)=(t,s,a.job_key))=1;
 IF n<>1 THEN RETURN false;END IF;
 END LOOP;
 INSERT INTO snapshot_v1.manifest_gm_late_source(tenant_id,subject,request_key,owner_actor,descriptor_sha,enrollment_sha,custody_sha,source_sha)
 VALUES(t,s,k,actor.actor,encode(sha256(convert_to(base::text,'UTF8')),'hex'),expected_enrollment,expected_custody,e.source_tuple) ON CONFLICT DO NOTHING;
 RETURN FOUND;
EXCEPTION WHEN data_exception OR lock_not_available OR deadlock_detected THEN RETURN false;
END;$f$;
CREATE FUNCTION snapshot_v1.revoke_manifest_gm_late_source(s text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_late_tenant',actor.tenant_id,true);PERFORM set_config('smarton.gm_late_subject',s,true);PERFORM set_config('smarton.gm_late_request',k,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||actor.tenant_id,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_gm_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(actor.tenant_id,s,k,actor.actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_gm_late_source_revoked(tenant_id,subject,request_key) VALUES(actor.tenant_id,s,k) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_gm_late_marker(text,text,text),snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb),snapshot_v1.approve_manifest_gm_late_source(text,text,jsonb,text,text),snapshot_v1.revoke_manifest_gm_late_source(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_gm_late_source(text,text,jsonb,text,text),snapshot_v1.revoke_manifest_gm_late_source(text,text) TO customer_strategy_limit_admin;
COMMIT;
