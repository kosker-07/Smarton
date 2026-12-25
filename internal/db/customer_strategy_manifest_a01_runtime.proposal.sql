-- Review-only A01 runtime-current fence. No dispatch authority, no new caller privileges.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.manifest_a01_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=12 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a01_%' AND a.grantee<>x.proowner) OR (v.stage_gate AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_manifest_gate')::oid)))),false)
 FROM (VALUES
 ('snapshot_v1.a01_sources_current(text,text,text,text,bigint,text,bigint,text)','62c2d3931f2a971bc0c9d0e932a78d0a6035dc70c990cba817172dc2a56169ee',false,false),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false,false),
 ('snapshot_v1.claim_preapproved_a01(text,text,text,text,text,text,text)','36e0e38f85a0ba27aaca101ccfc6cac9ca69b4f92da13f887efd0cad05e55799',true,false),
 ('snapshot_v1.customer_vault_a01_ready(text,text,text,text,text,text)','d0bc10c110085a61bcb59eb3b23c22afbe1065db02164765e1631dab1cecfdb6',true,false),
 ('snapshot_v1.a01_require_bound_hold()','19500494dd7eb7193e360e7783e7e1256b52e852d6b67aacfdfe194af2c23b84',true,false),
 ('snapshot_v1.a01_require_bound_provider()','18c029d2560e0ed411310fa89d4d0bda20ba96d87acda05553ea23c6bc28d524',true,false),
 ('snapshot_v1.manifest_a01_hold_binding_fence()','a4628ed22fc8d9a442e2277b9036cff4cb9147732250ba81d8290efa7e89762d',true,false),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','6149ba212be17ced4df48882a94d288374bac291507f59654a35276c05c13676',true,false),
 ('snapshot_v1.manifest_a01_source_proof(text,text,text,snapshot_v1.role_attempt_grant)','7c359f03d9cdb665b31c87be3c164a62ff15498b526575262708d95bb343dd14',false,false),
 ('snapshot_v1.manifest_a01_plan_current(text,text,text,text,jsonb,jsonb)','6f77c4552c24aae4d40da583f1dd705907a59e4700895e2ee8e8375be700efa0',false,false),
 ('snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb)','ddc71119987a918e5951f0e2cd6fdb07ec89128a06800d3c6d6ba5062e3213dd',true,true),
 ('snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb)','00b157afd7e95713c38180ff609c077acc6a9086386216670b6c16384aae3436',true,true)
 ) v(sig,digest,definer,stage_gate) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_runtime_pins() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a01_runtime_pins() THEN RAISE EXCEPTION 'manifest A01 runtime canonical pins differ';END IF;END $p$;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_used','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY manifest_a01_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.manifest_a01_runtime_plan'',true),''''))',tab);
 END LOOP;
 CREATE POLICY manifest_a01_runtime_read ON snapshot_v1.customer_strategy_manifest_a01_prepared FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND job_id=nullif(current_setting('smarton.manifest_a01_runtime_job',true),''));
END $p$;
CREATE POLICY manifest_a01_runtime_gate_lookup ON snapshot_v1.customer_strategy_manifest_gate_binding FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND request_key=nullif(current_setting('smarton.manifest_a01_runtime_plan',true),''));
CREATE POLICY manifest_a01_runtime_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a01_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a01_prepared%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;da snapshot_v1.deepseek_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg snapshot_v1.deepseek_execution_configuration%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a01_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof text;digests text[];
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM set_config('smarton.manifest_a01_runtime_job',j,true);
 -- Existing union hold rows are visible only under this exact subject setting; A01 claim does not set it itself.
 PERFORM set_config('smarton.union_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A01') AND mm.envelope->'A01'?'execution_plan_sha');
 END IF;
 PERFORM set_config('smarton.manifest_a01_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a01_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a01_runtime_pins() OR NOT snapshot_v1.manifest_a01_runtime_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,plan.request_key,j,'A01')) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR m.envelope->'A01'->>'execution_plan_sha' IS DISTINCT FROM plan.execution_plan_sha OR encode(sha256(convert_to(plan.execution_plan::text,'UTF8')),'hex') IS DISTINCT FROM plan.execution_plan_sha THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_gate_binding x WHERE x.gate_login='customer_strategy_manifest_gate' AND (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR NOT EXISTS(SELECT 1 FROM pg_roles x WHERE x.rolname='customer_strategy_manifest_gate' AND x.rolcanlogin AND NOT(x.rolsuper OR x.rolbypassrls OR x.rolcreaterole OR x.rolcreatedb OR x.rolinherit OR x.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members y WHERE y.member=x.oid OR y.roleid=x.oid))
 OR EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)')::oid,to_regprocedure('snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb)')::oid,to_regprocedure('snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb)')::oid])) AND has_function_privilege('customer_strategy_manifest_gate',f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege('customer_strategy_manifest_gate',c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege('customer_strategy_manifest_gate',c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 w:=m.envelope->'A01'; IF NOT snapshot_v1.customer_strategy_manifest_valid(m.envelope,m.total_cap_micro) THEN RETURN false; END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A01'::text) OR g.reserved_microusd>(w->>'cap_micro')::bigint OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A01')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A01')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO cfg FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=t AND x.configuration_sha256=w->>'config_sha' AND x.active AND x.rate_version='deepseek-peak-2026-12-24' FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,cfg.expires_at)))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A01',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND floor(extract(epoch FROM x.deadline))::bigint=g.deadline AND ((x.state='PLANNED' AND x.generation=0 AND req IS NULL) OR (x.state='RUNNING' AND x.generation=gen AND x.lease_owner=wactor))) THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,300000::bigint,1200000::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'deepseek'::text) THEN RETURN false;END IF;
 SELECT * INTO da FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (da.credential_generation,da.evidence_sha256,da.expires_at,da.active) IS DISTINCT FROM ((w->>'credential_generation')::bigint,ARRAY(SELECT jsonb_array_elements_text(provider->'evidence_sha256')),to_timestamp(g.lease_until),true) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a01_hold_approval a JOIN snapshot_v1.a01_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 -- Same canonical source verifier and locks with its original runtime session identity; do not reimplement canonical history/lineage/result consent.
 src_expiry:=snapshot_v1.a01_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(to_jsonb(x),v.normalized_sha256,v.imported_at) ORDER BY x.receipt_id)::text,'UTF8')),'hex'),array_agg(x.normalized_sha256 ORDER BY x.normalized_sha256)
 INTO proof,digests FROM snapshot_v1.a01_public_approval x JOIN snapshot_v1.a01_public_snapshot v USING(tenant_id,subject,receipt_id) WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,gen);
 IF cardinality(digests) IS DISTINCT FROM 2 OR proof IS DISTINCT FROM w->>'source_version_sha' OR digests IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a01_claim_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state='RUNNING' AND OLD.state<>'RUNNING' AND NOT snapshot_v1.manifest_a01_runtime_current(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.lease_owner,NEW.generation,NULL) THEN RAISE EXCEPTION 'manifest A01 current claim authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_claim_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a01_claim_fence BEFORE UPDATE OF state ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a01_claim_fence();
CREATE FUNCTION snapshot_v1.manifest_a01_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a01_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A01 current attempt authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_attempt_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a01_attempt_fence BEFORE INSERT OR UPDATE OF state ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a01_attempt_fence();
CREATE FUNCTION snapshot_v1.manifest_a01_runtime_seams() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=6 FROM (VALUES
 ('snapshot_v1.a01_hold_binding','manifest_a01_hold_binding_fence','snapshot_v1.manifest_a01_hold_binding_fence()',7,false),
 ('snapshot_v1.production_dispatch','manifest_a01_dispatch_stopped','snapshot_v1.manifest_a01_dispatch_stopped()',7,false),
 ('snapshot_v1.role_attempt_grant','a01_require_bound_hold','snapshot_v1.a01_require_bound_hold()',7,false),
 ('snapshot_v1.production_provider_approval','a01_require_bound_provider','snapshot_v1.a01_require_bound_provider()',7,false),
 ('snapshot_v1.queue_job','manifest_a01_claim_fence','snapshot_v1.manifest_a01_claim_fence()',19,true),
 ('snapshot_v1.role_attempt','manifest_a01_attempt_fence','snapshot_v1.manifest_a01_attempt_fence()',23,true)
 ) v(rel,n,sig,typ,has_state)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig) AND x.tgtype=v.typ
 WHERE x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=CASE WHEN v.has_state THEN (SELECT a.attnum::text FROM pg_attribute a WHERE a.attrelid=x.tgrelid AND a.attname='state' AND NOT a.attisdropped) ELSE '' END
 ) AND (
 SELECT count(*)=5 AND coalesce(bool_and(r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a01_runtime_pins()',false,'s'),
 ('snapshot_v1.manifest_a01_runtime_seams()',false,'s'),
 ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)',false,'v'),
 ('snapshot_v1.manifest_a01_claim_fence()',true,'v'),
 ('snapshot_v1.manifest_a01_attempt_fence()',true,'v')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 );
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a01_runtime_seams() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a01_runtime_seams() THEN RAISE EXCEPTION 'manifest A01 runtime seams differ';END IF;END $p$;
COMMIT;
