-- Review-only V5 A13 late current composed with exact A02 canonical route; no A13 PRESEND/send or GM.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_seams() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','5e7650d3fb0bc86632808f15aa856bade0f46ec0e961bf6ff3d535d8b4a9df0f'),
 ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','03da709d3d1d4bc848da0668cbf9f7727f6d8510acb0d3acf97116b7f9c51bb9'),
 ('snapshot_v1.manifest_a13_attempt_fence()','30f5f46f52db764e66ae2542ee22f02c2f6fdc0ad4d999653625db40fa64d723'),
 ('snapshot_v1.manifest_a13_runtime_pins()','a807a2e65347da14250988089dc9290769a5550af59e88a36a350a6a2bbfe56d'),
 ('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','c6a27e083551550ab401ca152514dd2d32d6f21971be994630c0631f0c91d092'),
 ('snapshot_v1.manifest_launch_prerequisites()','2c0ee832ed53ee8a26f06a9d5a0791f2ed3de90eee20c8a2df9684cd5330a6fa'),
 ('snapshot_v1.broker_metadata_prerequisites()','f5c5681a7471c265a708e8905b45ff3ca5b859c21366a39288386a2bf4f880c7')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>7 THEN RAISE EXCEPTION 'exact prior A13 late current V4 profile differs';END IF;
END $pre$;
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a13_late_source','manifest_a13_late_source_revoked'] LOOP
 EXECUTE format('CREATE POLICY late_a13_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=current_setting(''smarton.tenant'',true) AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.manifest_a13_runtime_job'',true) AND job_id=current_setting(''smarton.late_a13_job'',true) AND request_key=current_setting(''smarton.manifest_a13_runtime_plan'',true))',tab);
 END LOOP;
END $p$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_effective_descriptor(t text,s text,k text,j text,base jsonb) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a13_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a13_owner','customer_strategy_manifest_a13_gate','a13_hold_writer','role_attempt_runtime') OR base IS NULL THEN RETURN NULL;END IF;
 IF base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a13_late_marker(t,s,k) THEN RETURN base;END IF;
 PERFORM set_config('smarton.late_a13_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a13_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND OR b.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(base::text,'UTF8')),'hex') OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j)) THEN RETURN NULL;END IF;
 IF session_user='customer_strategy_manifest_a13_owner' THEN
 IF b.execution_plan_sha IS DISTINCT FROM nullif(current_setting('smarton.late_a13_plan_sha',true),'') THEN RETURN NULL;END IF;
 ELSE
 IF session_user='role_attempt_runtime' AND (current_setting('smarton.manifest_a13_runtime_plan',true),current_setting('smarton.manifest_a13_runtime_job',true)) IS DISTINCT FROM (k,j) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(t,s,k,j,b.execution_plan_sha);
 IF NOT FOUND THEN RETURN NULL;END IF;
 IF session_user='customer_strategy_manifest_a13_gate' AND b.execution_plan_sha IS DISTINCT FROM nullif(current_setting('smarton.late_a13_plan_sha',true),'') THEN RETURN NULL;END IF;
 END IF;
 RETURN jsonb_set(base,'{source_version_sha}',to_jsonb(b.source_sha),false);
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg jsonb;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a13_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof jsonb;budget_row snapshot_v1.budget%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A13'));
 END IF;
 PERFORM set_config('smarton.manifest_a13_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a13_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a13_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a13_binding x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,plan.request_key,j) AND ((x.gate_login='customer_strategy_manifest_a13_owner' AND x.actor=m.owner_actor) OR (x.gate_login='customer_strategy_manifest_a13_gate' AND x.actor=m.operator_actor)))<>2
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RETURN false;END IF;
 w:=snapshot_v1.manifest_a13_effective_descriptor(t,s,plan.request_key,j,m.envelope->'A13');IF w IS NULL THEN RETURN false;END IF;g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A13'::text) OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A13')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A13')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j);
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint OR NOT ((req IS NULL AND job.state='PLANNED' AND job.generation=0) OR (req IS NOT NULL AND job.state='RUNNING' AND job.generation=gen AND job.lease_owner=wactor AND job.lease_until=to_timestamp(g.lease_until))) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended(t,172017)) THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a13_openai_config(t,s,plan.request_key,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A13',g.reserved_microusd))
 OR coalesce((SELECT sum(x.cap_micro) FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key)),0)>m.total_cap_micro
 OR g.reserved_microusd>(w->>'cap_micro')::bigint THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'openai'::text) THEN RETURN false;END IF;

 SELECT a.* INTO h FROM snapshot_v1.a13_hold_approval a JOIN snapshot_v1.a13_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 SELECT * INTO budget_row FROM snapshot_v1.budget x WHERE (x.tenant_id,x.kind,x.period_start,x.currency)=(t,'operating',r.period_start,'USD') FOR SHARE NOWAIT;
 IF NOT FOUND OR budget_row.held<r.amount THEN RETURN false;END IF;
 -- Same canonical source verifier and lock identity; do not issue downstream consent.
 src_expiry:=snapshot_v1.a13_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 proof:=snapshot_v1.manifest_a13_runtime_source_proof(t,s,j,g);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha' OR (proof->>'expires')::bigint<greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)
 OR jsonb_array_length(provider->'evidence_sha256')<>3 OR NOT (provider->'evidence_sha256' ? (proof->>'digest')) THEN RETURN false;END IF;
 RETURN snapshot_v1.a13_grant_covered(t,s,j,wactor,gen) AND snapshot_v1.customer_vault_worker_ready(t,s,j,wactor,w->>'credential_ref',w->>'config_sha');
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE base text;k text;
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a13_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A13 current attempt authority changed' USING ERRCODE='42501';END IF;
 IF session_user='role_attempt_runtime' AND NEW.state='PRESEND' THEN
 SELECT m.envelope->'A13'->>'source_version_sha',m.request_key INTO base,k FROM snapshot_v1.customer_strategy_manifest_a13_plan p JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE (p.tenant_id,p.subject,p.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF FOUND AND base IS NOT DISTINCT FROM snapshot_v1.manifest_a13_late_marker(NEW.tenant_id,NEW.subject,k) THEN RAISE EXCEPTION 'managed late A13 PRESEND remains held' USING ERRCODE='42501';END IF;
 END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*) FROM pg_policy x WHERE x.polrelid IN ('snapshot_v1.manifest_a13_late_source'::regclass,'snapshot_v1.manifest_a13_late_source_revoked'::regclass) AND x.polname='late_a13_runtime_read' AND x.polcmd='r' AND x.polpermissive AND x.polroles=ARRAY[to_regrole('snapshot_owner')::oid] AND x.polwithcheck IS NULL)=2 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a13_late_marker(text,text,text)') AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5dbd7bfd3e78051c9d30ab1399b6adb35c477c7060a9fe6373c17c64b7709c22' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND count(*)=17 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a13_%' AND a.grantee<>x.proowner) OR (v.sig='snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_manifest_a13_owner')::oid)) OR (v.sig='snapshot_v1.revoke_manifest_a13_late_source(text,text,text)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid))))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a13_source_proof(text,text,text,snapshot_v1.role_attempt_grant)','a9a7391114456fed3c87e237a1ddb24ac0a745956558a796e9c95e9f4260eb87',false),
 ('snapshot_v1.manifest_a13_plan_current(text,text,text,text,jsonb,jsonb)','7363cbb3e52cd9f3ae4a8aac9df97f73c10a05fc69cbd50c342e170c69b7c9a1',false),
 ('snapshot_v1.manifest_a13_hold_binding_fence()','cd3a6c3dd7a20decefa98ba3e174727e3bdfe69a8bcc3171123e5727b4ab3b64',true),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',true),
 ('snapshot_v1.manifest_a13_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','afc385c832c58036c469c90c0b56b4fc5494deae55567088328cfef2ddff848d',false),
 ('snapshot_v1.manifest_a13_openai_config_revocation_lock()','eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1',true),
 ('snapshot_v1.a13_sources_current(text,text,text,text,bigint,text,bigint,text)','4ea1ceb1a94ff171d8ee06941d68271fbd11b16a3fb0960bdfde096e0ee58a96',false),
 ('snapshot_v1.a13_grant_covered(text,text,text,text,bigint)','d7bd9eee9764d775d5d8e0b789f456d2553952367f087c99fed3fb0279220dc7',false),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false),
 ('snapshot_v1.claim_preapproved_a13(text,text,text,text,text,text,text)','fc0d9ff90b6416532c5d82861b880cd652c435ef99fafafbf664e7dfe4f78287',true),
 ('snapshot_v1.customer_strategy_manifest_map_exact(text,text,text)','f1624dd10d35027a4005dec9b8011142d88469e1c8d625c47a851ed6ea1c60e2',false),
 ('snapshot_v1.customer_vault_worker_ready(text,text,text,text,text,text)','4b53faf9f24490300baa55df91640017822e40bd5e17375efb0f9f21b127a617',true)
,
 ('snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','e855340cc7303f293fc636bce2051e964a816bbfd0ce2f5313c9abc35e62ae77',false),
 ('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)','282e3aa9bc809b8e65f90eb364a434821c1dbf46ed3737b20ab76b27226111d6',true),
 ('snapshot_v1.revoke_manifest_a13_late_source(text,text,text)','f3412fe8013f95e281bdaa3f0b18cea590f1f1a891e23c12196a891e721434ca',true)
,
 ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f',false),
 ('snapshot_v1.manifest_a13_attempt_fence()','37c77414b716ac971b515ff01e9599a8c78d7f6a71d9ef2b92e54d3e04a05403',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_rpc_stage_current(t text,s text,j text,w text,g bigint,st text,model_name text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE; mapping text; strict_stage text; strict_request text; exact_request text; sg text; expected text; current_ok boolean;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 strict_stage:=nullif(current_setting('smarton.managed_rpc_stage',true),'');
 strict_request:=nullif(current_setting('smarton.managed_rpc_request',true),'');
 IF strict_stage IS NOT NULL AND (strict_stage NOT IN ('A01','A02','A13','A14') OR strict_stage IS DISTINCT FROM st OR strict_request IS NULL OR strict_request!~'^[a-f0-9]{64}$') THEN RETURN false;END IF;
 IF st NOT IN ('A01','A02','A13','A14','GM') THEN RETURN strict_stage IS NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM set_config('smarton.managed_rpc_job',j,true);PERFORM set_config('smarton.managed_rpc_role',st,true);
 SELECT x.* INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject)=(t,s) AND snapshot_v1.customer_strategy_stage_key(x.request_key,st)=j;
 IF NOT FOUND THEN
  -- Explicit broker plan cannot fall through to an unprepared/legacy job;
  -- original non-managed callers retain their reviewed canonical path.
  IF strict_stage IS NOT NULL THEN RETURN false;END IF;
  -- The narrower previous A14 wrapper, if installed, remains at least as strict.
  IF st='A14' AND model_name='deepseek-flash' AND to_regprocedure('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)') IS NOT NULL THEN
   IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='56802b470beb1b59cd0ef1f82f7631356cbc6e94674c790bd44b891acc7cd534' AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
   RETURN snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,NULL);
  END IF;
  RETURN true;
 END IF;
 SELECT x.request_key INTO mapping FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,st);
 IF NOT FOUND OR mapping IS DISTINCT FROM m.request_key OR m.envelope->st->>'model' IS DISTINCT FROM model_name OR m.envelope->st->>'provider' IS DISTINCT FROM 'openai' OR model_name IS NULL OR model_name !~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR model_name LIKE 'gpt-fixture%' THEN RETURN false;END IF;
 CASE st
 WHEN 'A01' THEN sg:='snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)';expected:='065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a';
 WHEN 'A02' THEN sg:='snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)';expected:='a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67';
 WHEN 'A13' THEN sg:='snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)';expected:='ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f';
 WHEN 'A14' THEN sg:='snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)';expected:='ad44d175977edc09bf62d2624986211b9902d5d06886e8d23ebe79abdb15e21b';
 ELSE RETURN false; -- managed GM has a separate unimplemented source-current seam
 END CASE;
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(sg)
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
 IF st='A02' AND (SELECT count(*) FROM (VALUES
   ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79','v'),
   ('snapshot_v1.manifest_a02_runtime_pins()','e21e1b1ed9127851da13219a4e5487336b458989f37ee2b7a1d2255c624f7c49','s')
  ) v(sig,digest,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
  WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) <>2 THEN RETURN false;END IF;
 IF st='A14' AND (SELECT count(*) FROM (VALUES
   ('snapshot_v1.manifest_a14_derivation_pins()','26cae94b62c800b4904ca078db8f47674fc438ef179bc4a88c5af3d34d53d7cb'),
   ('snapshot_v1.manifest_a14_derivation_seams()','8bc0bd742d5ac122a0f9e180aa90bec7a43b83ab69dca58e8b706ed7f204477f')
  ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
  WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) <>2 THEN RETURN false;END IF;
 -- Existing A02/A13 validators deliberately interpret NULL request as
 -- PLANNED prior to queue claim, not RUNNING. At the current post-lease
 -- seam derive the *exact* approved request from the immutable DB plan.
 -- The broker's root request is an extra equality restriction, not input
 -- authority or a replacement for the independent plan digest.
 CASE st
 WHEN 'A01' THEN
  PERFORM set_config('smarton.manifest_a01_runtime_job',j,true);PERFORM set_config('smarton.manifest_a01_runtime_plan',m.request_key,true);
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 WHEN 'A02' THEN
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 WHEN 'A13' THEN
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 WHEN 'A14' THEN
  PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',m.request_key,true);
  SELECT x.execution_plan->'provider'->>'request_sha256' INTO exact_request FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,m.request_key);
 END CASE;
 IF NOT FOUND OR exact_request IS NULL OR exact_request!~'^[a-f0-9]{64}$' OR (strict_stage IS NOT NULL AND strict_request IS DISTINCT FROM exact_request) THEN RETURN false;END IF;
 CASE st
 WHEN 'A01' THEN current_ok:=snapshot_v1.manifest_a01_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A02' THEN current_ok:=snapshot_v1.manifest_a02_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A13' THEN current_ok:=snapshot_v1.manifest_a13_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A14' THEN current_ok:=snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,exact_request);
 END CASE;
 RETURN current_ok IS TRUE;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 AND snapshot_v1.manifest_transport_catalog()
 AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams()
 AND snapshot_v1.manifest_a02_runtime_pins() AND snapshot_v1.manifest_a02_runtime_seams()
 AND snapshot_v1.manifest_a13_runtime_pins() AND snapshot_v1.manifest_a13_runtime_seams()
 FROM (VALUES ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a',false,'v'),
('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67',false,'v'),
('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f',false,'v'),
('snapshot_v1.manifest_transport_catalog()','bf02b0164a599da351f4b7eb29aafdd5ec3d9f89a7738ae8fe4a86f499cad349',false,'s'),
('snapshot_v1.manifest_transport_deny()','84b42c7d3f401df31db5957f6aeb59f015673a3b4102711c63b0949d43b518b3',true,'v')) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND snapshot_v1.stage_launch_prereqs()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','e0b81b2a855ba92943fe77b5ef43416973d9112ba4a8bac0996fe2ce370b2835',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','ffac07f0478a0b01f6e2450fe4489132c4fbd1c656cbc26204f89e5b910f0e8a',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','5cd841c1d961fdc9b0484a070f20d7bd39c95d6cda86b5da4ccf2b8e6fbb50a6',true,'v',false),
('snapshot_v1.stage_launch_prereqs()','40f54600c8f1237123ac50a04d77b950cb9531e1e9f4d1392948d8c5c45b9aad',false,'s',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_seams() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A13 late-current V5 pins differ';END IF;END $post$;
COMMIT;
