-- Review-only opt-in A02 runtime validator. Never grants runtime EXECUTE or changes canonical dispatch.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.manifest_a02_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.manifest_a02_canonical_pins() AND count(*)=12 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0 OR (v.private AND a.grantee<>x.proowner))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a02_canonical_pins()','9a9d00f7455d65c6dcc5fdd96534c7860363a1f42d28ca4ba2b7ef0ca6811247',false,'s',true),
 ('snapshot_v1.manifest_a02_hold_binding_fence()','b5574404848b08ecf66a530ec96dd6a5a6efb0f14d67de8349fd124b0cbfa71c',true,'v',true),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad',true,'v',true),
 ('snapshot_v1.manifest_a02_plan_shape(jsonb)','cd23e19bad830286229a3b083eac8ee24f724c409472be071088c9ecf44c817c',false,'i',true),
 ('snapshot_v1.manifest_a02_plan_current(text,text,text,text,jsonb,jsonb)','fdd03428e848fa95196cb82f30bacec0351350d19f009b7812da50d69ff785ca',false,'v',true),
 ('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)','11019871fb76850e607d8dd2dd428a8ffcbe1b737b285bf4037f972bf1b93e95',true,'v',false),
 ('snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb)','63ec18d46893111ba2712586bda4355a8b6c839f91687cf62321e136dcfc0511',true,'v',false),
 ('snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb)','deafca5d08559af6e77787b133f92964eef047090743e57b195da72028d4aae7',true,'v',false),
 ('snapshot_v1.a02_require_bound_hold()','ef4e0932046dce1b5e5c50660c4b4f9977199b06374aec23fef66c3d080d0dfe',true,'v',false),
 ('snapshot_v1.a02_require_bound_provider()','56908b18b84bcc783fd564656f2778f28b258131e5269dbe00635eb2806ee2b4',true,'v',false),
 ('snapshot_v1.claim_preapproved_a02(text,text,text,text,text,text,text)','82e6a0dfd150fd846e7cd063beb6dcb54e3368cfc6f1cbba93d1872bf345082d',true,'v',false),
 ('snapshot_v1.customer_vault_a02_ready(text,text,text,text,text,text)','ba12d1a60048dc720099416ad32402a311bdda43c1082f1900c8fd970e8c3c39',true,'v',false)
 ) v(sig,digest,definer,volatility,private) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_runtime_pins() FROM PUBLIC;
DO $pre$ BEGIN IF NOT snapshot_v1.manifest_a02_runtime_pins() THEN RAISE EXCEPTION 'manifest A02 runtime canonical pins differ';END IF;END $pre$;
-- Internal snapshot_owner RLS only, no table/schema/function privileges to callers.
-- Tenant-only limit/principal metadata is needed for exact independently enrolled actor and version locks.
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_used','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.manifest_a02_runtime_plan'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_a02_prepared','customer_strategy_manifest_a02_binding'] LOOP
 EXECUTE format('CREATE POLICY manifest_a02_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.manifest_a02_runtime_plan'',true),'''') AND job_id=nullif(current_setting(''smarton.manifest_a02_runtime_job'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a02_runtime_read ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY manifest_a02_runtime_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a02_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;da snapshot_v1.deepseek_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg snapshot_v1.deepseek_execution_configuration%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a02_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof text;digests text[];source_rows jsonb;job snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RAISE NOTICE 'A02_RUNTIME_DIAG_1';RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A02'));
 END IF;
 PERFORM set_config('smarton.manifest_a02_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a02_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a02_runtime_pins() OR NOT snapshot_v1.manifest_a02_runtime_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_2';RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,plan.request_key,plan.owner_actor);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_3';RETURN false;END IF;
 IF NOT snapshot_v1.manifest_a02_plan_shape(plan.execution_plan) OR plan.execution_plan_sha<>encode(sha256(convert_to(plan.execution_plan::text,'UTF8')),'hex') THEN RAISE NOTICE 'A02_RUNTIME_DIAG_4';RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_binding x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.gate_login)=(t,s,plan.request_key,j,'customer_strategy_manifest_a02_gate'::name)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_5';RETURN false;END IF;
 w:=m.envelope->'A02';g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A02'::text) OR w->>'provider'<>'deepseek' OR w->>'model'<>g.model OR g.reserved_microusd>(w->>'cap_micro')::bigint OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RAISE NOTICE 'A02_RUNTIME_DIAG_6';RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RAISE NOTICE 'A02_RUNTIME_DIAG_7';RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A02')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A02')))<>4 THEN RAISE NOTICE 'A02_RUNTIME_DIAG_8';RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,plan.request_key,'A01','ACCEPTED')) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_9';RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint OR (req IS NULL AND NOT (job.state='PLANNED' AND job.generation=0)) OR (req IS NOT NULL AND NOT (job.state='RUNNING' AND job.generation=gen AND job.lease_owner=wactor)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_10';RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.job_key)=(t,s,plan.request_key,'A01',job.predecessor)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_11';RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RAISE NOTICE 'A02_RUNTIME_DIAG_12';RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RAISE NOTICE 'A02_RUNTIME_DIAG_13';RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;IF NOT FOUND THEN RAISE NOTICE 'A02_RUNTIME_DIAG_14';RETURN false;END IF;
 SELECT * INTO cfg FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=t AND x.configuration_sha256=w->>'config_sha' AND x.active AND x.rate_version='deepseek-peak-2026-12-24' FOR SHARE NOWAIT;IF NOT FOUND THEN RAISE NOTICE 'A02_RUNTIME_DIAG_15';RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,cfg.expires_at,job.deadline)))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_16';RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A02',g.reserved_microusd)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_17';RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RAISE NOTICE 'A02_RUNTIME_DIAG_18';RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,300000::bigint,1200000::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'deepseek'::text) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_19';RETURN false;END IF;
 SELECT * INTO da FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (da.credential_generation,da.evidence_sha256,da.expires_at,da.active) IS DISTINCT FROM ((w->>'credential_generation')::bigint,ARRAY(SELECT jsonb_array_elements_text(provider->'evidence_sha256')),to_timestamp(g.lease_until),true) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_20';RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a02_hold_approval a JOIN snapshot_v1.a02_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_21';RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_22';RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RAISE NOTICE 'A02_RUNTIME_DIAG_23';RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RAISE NOTICE 'A02_RUNTIME_DIAG_24';RETURN false;END IF;
 -- Same canonical source verifier and locks with its original runtime session identity; do not reimplement canonical history/lineage/result consent.
 src_expiry:=snapshot_v1.a02_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RAISE NOTICE 'A02_RUNTIME_DIAG_25';RETURN false;END IF;
 -- The canonical verifier holds exact original public source, independent A15,
 -- typed source and derived-consent locks through transaction end. Recompute only
 -- their approved metadata fingerprint, never return or expose source content.
 SELECT ((SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)
   FROM snapshot_v1.a02_source_approval a JOIN snapshot_v1.a02_source_snapshot v USING(tenant_id,subject,receipt_id)
   WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen))||
  (SELECT jsonb_build_array(jsonb_build_array(to_jsonb(c),to_jsonb(d)-'content'))
   FROM snapshot_v1.a01_public_derived_consent c JOIN snapshot_v1.a01_public_derived d USING(tenant_id,subject,derived_id)
   WHERE (c.tenant_id,c.subject,c.target_job,c.target_generation)=(t,s,j,gen))) INTO source_rows;
 IF source_rows IS NULL OR jsonb_array_length(source_rows)<>3 THEN RAISE NOTICE 'A02_RUNTIME_DIAG_26';RETURN false;END IF;
 proof:=encode(sha256(convert_to(source_rows::text,'UTF8')),'hex');
 SELECT array_agg(x ORDER BY x) INTO digests FROM
  (SELECT value->0->>'normalized_sha256' AS x FROM jsonb_array_elements(source_rows) value WHERE value->0 ? 'normalized_sha256'
   UNION ALL SELECT value->0->>'digest' AS x FROM jsonb_array_elements(source_rows) value WHERE value->0 ? 'digest') d;
 RAISE NOTICE 'A02_RUNTIME_DIAG_FINAL: hash=% size=%',proof IS NOT DISTINCT FROM w->>'source_version_sha',cardinality(digests);
 RETURN proof IS NOT DISTINCT FROM w->>'source_version_sha' AND cardinality(digests)=3
    AND digests IS NOT DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a02_claim_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state='RUNNING' AND OLD.state<>'RUNNING' AND NOT snapshot_v1.manifest_a02_runtime_current(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.lease_owner,NEW.generation,NULL) THEN RAISE EXCEPTION 'manifest A02 current claim authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_claim_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a02_claim_fence BEFORE UPDATE OF state ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a02_claim_fence();
CREATE FUNCTION snapshot_v1.manifest_a02_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a02_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A02 current attempt authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_attempt_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a02_attempt_fence BEFORE INSERT OR UPDATE OF state ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a02_attempt_fence();

CREATE FUNCTION snapshot_v1.manifest_a02_runtime_seams() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=6 FROM (VALUES
 ('snapshot_v1.a02_hold_binding','manifest_a02_hold_binding_fence','snapshot_v1.manifest_a02_hold_binding_fence()',7,false),
 ('snapshot_v1.production_dispatch','manifest_a02_dispatch_stopped','snapshot_v1.manifest_a02_dispatch_stopped()',7,false),
 ('snapshot_v1.role_attempt_grant','a02_require_bound_hold','snapshot_v1.a02_require_bound_hold()',7,false),
 ('snapshot_v1.production_provider_approval','a02_require_bound_provider','snapshot_v1.a02_require_bound_provider()',7,false),
 ('snapshot_v1.queue_job','manifest_a02_claim_fence','snapshot_v1.manifest_a02_claim_fence()',19,true),
 ('snapshot_v1.role_attempt','manifest_a02_attempt_fence','snapshot_v1.manifest_a02_attempt_fence()',23,true)
 ) v(rel,n,sig,typ,has_state)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig) AND x.tgtype=v.typ
 WHERE x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0
 AND x.tgattr::text=CASE WHEN v.has_state THEN (SELECT a.attnum::text FROM pg_attribute a WHERE a.attrelid=x.tgrelid AND a.attname='state' AND NOT a.attisdropped) ELSE '' END
 ) AND (
 SELECT count(*)=5 AND coalesce(bool_and(r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a02_runtime_pins()',false,'s'),
 ('snapshot_v1.manifest_a02_runtime_seams()',false,'s'),
 ('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)',false,'v'),
 ('snapshot_v1.manifest_a02_claim_fence()',true,'v'),
 ('snapshot_v1.manifest_a02_attempt_fence()',true,'v')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 );
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_runtime_seams() FROM PUBLIC;
DO $pre$ BEGIN IF NOT snapshot_v1.manifest_a02_runtime_seams() THEN RAISE EXCEPTION 'manifest A02 runtime exact seams differ';END IF;END $pre$;
COMMIT;
