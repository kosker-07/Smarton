-- Review-only private same-transaction witness. No provider capability or grant.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR NOT EXISTS(
 SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)')
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='9b6a683ff47a3c490d97ab735531e46b5a3380a16f999e144c3865c5ceee2357'
 AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 THEN RAISE EXCEPTION 'exact private broker consumption prerequisite'; END IF;END $p$;
CREATE FUNCTION snapshot_v1.broker_consumed_current(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea,expected_request text,expected_payload text,expected_model text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_broker_binding%ROWTYPE;a snapshot_v1.manifest_launch_approval%ROWTYPE;o snapshot_v1.manifest_launch_observed%ROWTYPE;r snapshot_v1.manifest_broker_request%ROWTYPE;attempt snapshot_v1.role_attempt%ROWTYPE;p jsonb;ok boolean;h text;
BEGIN
 -- A01-only, exact current metadata witness in the same transaction.
 -- This private function does not enable dispatch, key disclosure or networking.
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0'
 OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.broker_job',j,true);PERFORM set_config('smarton.launch_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);IF NOT FOUND OR b.stage IS DISTINCT FROM 'A01' THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.broker_actor,x.stage)=(t,s,j,expected_epoch,h,b.broker_actor,b.stage);
 IF NOT FOUND OR r.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.attempt_id)=(t,s,j,expected_epoch,h,r.attempt_id) AND x.xmin::text=(pg_current_xact_id()::text::numeric % 4294967296)::text) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.stage)=(t,s,j,b.stage);
 IF NOT FOUND OR a.provider IS DISTINCT FROM 'openai' OR a.model IS DISTINCT FROM expected_model OR (r.request_sha,r.payload_sha) IS DISTINCT FROM (expected_request,expected_payload) OR a.expires_at<=clock_timestamp() OR r.expires_at>a.expires_at OR r.launch_sha IS DISTINCT FROM encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') OR (r.plan_sha,r.request_sha,r.payload_sha) IS DISTINCT FROM (a.plan_sha,a.request_sha,a.payload_sha) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.stage,x.reviewer_actor)=(t,s,j,b.stage,a.reviewer_actor) AND x.reviewer_login='customer_strategy_launch_reviewer') THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.attempt_id,x.request_sha,x.payload_sha)=(t,s,j,r.attempt_id,r.request_sha,r.payload_sha);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.manifest_launch_plan(t,s,j,b.stage);
 IF p IS NULL OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint)
 OR b.broker_actor IN (s,a.reviewer_actor,p->>'owner_actor',p->>'operator_actor',p->>'worker_actor') OR (p->>'generation')::bigint IS DISTINCT FROM g OR p->>'worker_actor' IS DISTINCT FROM worker THEN RETURN false;END IF;
 PERFORM set_config('smarton.broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO attempt FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.lease_generation,x.attempt_id,x.request_sha256,x.state)=(t,s,j,worker,g,r.attempt_id,r.request_sha,'PRESEND') FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 ok:=snapshot_v1.manifest_a01_runtime_current(t,s,j,worker,g,r.request_sha);
 RETURN ok IS TRUE AND r.expires_at>clock_timestamp();
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text) FROM PUBLIC;
COMMIT;
