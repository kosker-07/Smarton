-- Review-only exact composed V9 late A14 current and canonical claim. No provider send.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams()
 OR NOT snapshot_v1.manifest_a01_runtime_pins() OR NOT snapshot_v1.manifest_a02_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_pins()
 OR NOT snapshot_v1.stage_a13_wire_prereqs()
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','c3348e7b6eeb6d5f3284ecd4bbe103e66bfddb0f348cd3c2d3541322d7a39d2f','v'),
 ('snapshot_v1.manifest_a14_derivation_pins()','763f98f49cc9af3ef803cc49c58943e823202dfc2ce7159f52e476e6776db545','s'),
 ('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','ac447c00e2ee0a8f8af8b46464d230b4350c97546c89cd272073cc12f520b8ec','v')
 ) v(sig,digest,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT p.prosecdef AND p.provolatile::text=v.volatility AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>3
 THEN RAISE EXCEPTION 'A14 late claim exact prior profile differs';END IF;
END $pre$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg jsonb;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof text;digests text[];job snapshot_v1.queue_job%ROWTYPE;budget_row snapshot_v1.budget%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A14'));
 END IF;
 PERFORM set_config('smarton.manifest_a14_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,plan.request_key,plan.owner_actor);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RETURN false;END IF;
 w:=snapshot_v1.manifest_a14_late_descriptor(t,s,plan.request_key,j,m.envelope->'A14');IF w IS NULL THEN RETURN false;END IF;g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A14'::text) OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A14')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A14')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,plan.request_key,'A13','ACCEPTED')) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j);
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint OR NOT ((req IS NULL AND job.state='PLANNED' AND job.generation=0) OR (req IS NOT NULL AND job.state='RUNNING' AND job.generation=gen AND job.lease_owner=wactor AND job.lease_until=to_timestamp(g.lease_until))) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended(t,172017)) THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a14_openai_config(t,s,plan.request_key,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A14',g.reserved_microusd))
 OR coalesce((SELECT sum(x.cap_micro) FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key)),0)>m.total_cap_micro
 OR g.reserved_microusd>(w->>'cap_micro')::bigint THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'openai'::text) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen)) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a14_hold_approval a JOIN snapshot_v1.a14_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 SELECT * INTO budget_row FROM snapshot_v1.budget x WHERE (x.tenant_id,x.kind,x.period_start,x.currency)=(t,'operating',r.period_start,'USD') FOR SHARE NOWAIT;
 IF NOT FOUND OR budget_row.held<r.amount THEN RETURN false;END IF;
 -- Same canonical source verifier and locks with its original runtime session identity; do not reimplement canonical history/lineage/result consent.
 src_expiry:=snapshot_v1.a14_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(x.source_kind,x.receipt_id,x.digest,x.producer_id) ORDER BY x.source_kind)::text,'UTF8')),'hex'),array_agg(x.digest ORDER BY x.digest)
 INTO proof,digests FROM snapshot_v1.a14_worker_source_rows(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) x;
 IF cardinality(digests) IS DISTINCT FROM 3 OR proof IS DISTINCT FROM w->>'source_version_sha' OR digests IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 RETURN snapshot_v1.manifest_a14_runtime_form2_current(t,s,j,gen,g.reservation_id) AND snapshot_v1.customer_vault_a14_ready(t,s,j,wactor,w->>'credential_ref',w->>'config_sha');
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_derivation_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.customer_strategy_manifest_a14_plan'::regclass AND x.tgname='manifest_a14_late_plan_fence' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_a14_late_plan_fence()') AND x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0) AND count(*)=21 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a14_%' AND a.grantee<>x.proowner)))),false)
 FROM (VALUES
 ('snapshot_v1.a14_sources_current(text,text,text,text,bigint,text,bigint,text)','4b9fa1d142fef13adc81466aa334374261585efdd5a7828fc58f76fbc61bc098',false),
 ('snapshot_v1.a14_worker_source_rows(text,text,text,text,bigint,text,bigint,text)','7b0b52e27dbc7c02cc15280c90a9e371c472e7178c6ca2a619b341156b3be60d',false),
 ('snapshot_v1.a14_worker_ga4_current(text,text,text,text,bigint,text)','f7e1416c6436dc763a1735cee42e4cbca04bf99a3b92e3b0c6b250cb59c3b1ff',false),
 ('snapshot_v1.reserve_a14_operating(text,text,text,text,bigint,text,bigint,text)','295b3788de15613d584d44b1198fc09cb75855d0443f8860332bbc215be0c21e',true),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false),
 ('snapshot_v1.claim_preapproved_a14(text,text,text,text,text,text,text)','47b2b876cd647123599cb37ade8be8ab5d83056db1697ee31620b98ae7567219',true),
 ('snapshot_v1.a14_require_bound_hold()','c52962247b7e66d0699dfe7175af7a5a2bf5800e94d2ba1ce8f7123c65d77db2',true),
 ('snapshot_v1.a14_require_bound_provider()','c60225f3cf5d5ccfdac9eabfb3b90126849a65d1fda4dbeac2a1824fe630101d',true),
 ('snapshot_v1.customer_vault_a14_ready(text,text,text,text,text,text)','18f0e4443fb803ac0c7b0b206533bff63f04bbfd97fdc92badf07f09a348505c',true),
 ('snapshot_v1.manifest_a14_hold_binding_fence()','a94e7dd260e348e0c43bff4ec7f97cee258cd72e2406c34a8d836f2a6f0c19e6',true),
 ('snapshot_v1.manifest_a14_latest_ga4_fence()','3cdbad85d77f4f048f330eb4d2e338515517a26eece84c9a5f52cb139a5220c6',true),
 ('snapshot_v1.manifest_a14_dispatch_stopped()','9007bceab3a21665980da5bcb09a20e80182f48d62d932c3014011b82483ea49',true)
,
 ('snapshot_v1.manifest_a14_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','c0357eb7da09fe56cd89ba4af320a796c4df9094b6c2b519cb9fdf1c17b92199',false),
 ('snapshot_v1.manifest_a13_openai_config_revocation_lock()','eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1',true),
 ('snapshot_v1.manifest_a14_plan_current(text,text,text,text,jsonb,jsonb)','733bd370cc75cc72f32a0df9cf8a9febe27416099c7609e16c0adda740bd5d72',false),
 ('snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)','2e6727190e8016c8ff1ce72edb4a1d5cc44148cc7a9700c20005fc97f08a5c7f',true)
,
 ('snapshot_v1.manifest_a14_late_descriptor(text,text,text,text,jsonb)','ff1c172f6365d0c2da781c0e28805f5ea55fa26f3d485fc711840c787ec3bf3e',false),
 ('snapshot_v1.manifest_a14_derive_at_hold()','5ac0bbd6282060f7a36e7fb04ed03626e71c1901f7cb56b4c03b0957f80d3647',true),
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df',false),
 ('snapshot_v1.manifest_a14_attempt_fence()','35e04d366f63582dd0daf10925fb47c5b9513002819fa210626c9e54c8a07505',true),
 ('snapshot_v1.manifest_a14_late_plan_fence()','00b6434feb7ec709f680e491ff911c9bb1abd9b04ea807a6183433871e7dc3ab',true)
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
 WHEN 'A14' THEN sg:='snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)';expected:='7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df';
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
   ('snapshot_v1.manifest_a14_derivation_pins()','f88099e1567e516c59a6ef61d2403200e3c254f19c0a107c8966cc49d3b849a2'),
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
DO $post$ BEGIN
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams()
 OR NOT snapshot_v1.manifest_a01_runtime_pins() OR NOT snapshot_v1.manifest_a02_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_pins()
 OR NOT snapshot_v1.stage_a13_wire_prereqs() OR NOT snapshot_v1.managed_a13_response_prereqs()
 THEN RAISE EXCEPTION 'A14 late claim exact composed profile differs';END IF;
END $post$;
COMMIT;
