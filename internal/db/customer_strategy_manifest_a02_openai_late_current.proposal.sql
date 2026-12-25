-- Coordinated review-only A02 late-current profile. Separate from prior exact A01 startup.
-- No provider send, no launch for deferred A02, no new direct EXECUTE grants.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_a02_runtime_pins() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','db92d8c0ebe014809c790f915cb1057eb1cc6e2ffb0a81ab380f94386f81d5d1'),
 ('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','c6ba7579fd3c799d1841e267a583621969720fd53372856fee17825a17f4a78d'),
 ('snapshot_v1.manifest_a02_runtime_pins()','a383fea98d27152a3e0c9f5cc9ecd8a5b697a936d3a1aa0e99321e2016e3a81a'),
 ('snapshot_v1.manifest_launch_prerequisites()','c069caa88370ef868d3dad10aff02b87c3d37286cba4e8fca5eca9bcd7e0fcf8'),
 ('snapshot_v1.manifest_launch_plan(text,text,text,text)','ec6cab6857409db7e55509fc28d2d9c09334ee52b5de4adf0c855405b45e68be'),
 ('snapshot_v1.broker_metadata_prerequisites()','294a73c6da029f129183531350c694ae6c8f68f415a95b4d04d765030a75b803'),
 ('snapshot_v1.manifest_launch_observe_presend()','db50e4dd760d822bb75d87a8d0a04564a58062aa170145503a9021e8491fed25')
 ) v(sig,digest) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(x.proowner)='snapshot_owner' )<>7 THEN RAISE EXCEPTION 'exact late-current previous profile differs';END IF;
 END $pre$;
CREATE POLICY late_a02_runtime_exact_read ON snapshot_v1.manifest_a02_late_source FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a02_job',true) AND job_id=current_setting('smarton.manifest_a02_runtime_job',true));
CREATE POLICY late_a02_runtime_exact_read ON snapshot_v1.manifest_a02_late_source_revoked FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a02_job',true) AND job_id=current_setting('smarton.manifest_a02_runtime_job',true));
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_effective_descriptor(t text,s text,k text,j text,base jsonb) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a02_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') OR base IS NULL THEN RETURN NULL;END IF;
 IF base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a02_late_marker(t,s,k) THEN RETURN base;END IF;
 IF session_user='role_attempt_runtime' AND (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR j IS DISTINCT FROM nullif(current_setting('smarton.manifest_a02_runtime_job',true),'')) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.late_a02_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a02_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND OR b.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(base::text,'UTF8')),'hex') OR
 EXISTS(SELECT FROM snapshot_v1.manifest_a02_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor,x.execution_plan_sha)=(t,s,k,j,b.owner_actor,b.execution_plan_sha);
 IF NOT FOUND OR (session_user='role_attempt_runtime' AND p.execution_plan->'grant'->>'worker_actor' IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')) THEN RETURN NULL;END IF;
 RETURN jsonb_set(base,'{source_version_sha}',to_jsonb(b.source_sha),false);
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg jsonb;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a02_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof text;digests text[];source_rows jsonb;job snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 -- Existing 043 holds are private to the exact runtime tenant/worker/subject; bind the canonical subject before lookup (no privilege grant).
 PERFORM set_config('smarton.union_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A02'));
 END IF;
 PERFORM set_config('smarton.manifest_a02_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a02_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a02_runtime_pins() OR NOT snapshot_v1.manifest_a02_runtime_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,plan.request_key,plan.owner_actor);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RETURN false;END IF;
 IF NOT snapshot_v1.manifest_a02_plan_shape(plan.execution_plan) OR plan.execution_plan_sha<>encode(sha256(convert_to(plan.execution_plan::text,'UTF8')),'hex') THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_binding x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.gate_login)=(t,s,plan.request_key,j,'customer_strategy_manifest_a02_gate'::name)) THEN RETURN false;END IF;
 w:=snapshot_v1.manifest_a02_effective_descriptor(t,s,plan.request_key,j,m.envelope->'A02');IF w IS NULL THEN RETURN false;END IF;g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A02'::text) OR w->>'provider' IS DISTINCT FROM 'openai' OR w->>'model'<>g.model OR g.reserved_microusd>(w->>'cap_micro')::bigint OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A02')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A02')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,plan.request_key,'A01','ACCEPTED')) THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint OR (req IS NULL AND NOT (job.state='PLANNED' AND job.generation=0)) OR (req IS NOT NULL AND NOT (job.state='RUNNING' AND job.generation=gen AND job.lease_owner=wactor)) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.job_key)=(t,s,plan.request_key,'A01',job.predecessor)) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a02_openai_config(t,s,plan.request_key,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A02',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'openai'::text) THEN RETURN false;END IF;

 SELECT a.* INTO h FROM snapshot_v1.a02_hold_approval a JOIN snapshot_v1.a02_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 -- Same canonical source verifier and locks with its original runtime session identity; do not reimplement canonical history/lineage/result consent.
 src_expiry:=snapshot_v1.a02_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 -- The canonical verifier holds exact original public source, independent A15,
 -- typed source and derived-consent locks through transaction end. Recompute only
 -- their approved metadata fingerprint, never return or expose source content.
 SELECT ((SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)
   FROM snapshot_v1.a02_source_approval a JOIN snapshot_v1.a02_source_snapshot v USING(tenant_id,subject,receipt_id)
   WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen))||
  (SELECT jsonb_build_array(jsonb_build_array(to_jsonb(c),to_jsonb(d)-'content'))
   FROM snapshot_v1.a01_public_derived_consent c JOIN snapshot_v1.a01_public_derived d USING(tenant_id,subject,derived_id)
   WHERE (c.tenant_id,c.subject,c.target_job,c.target_generation)=(t,s,j,gen))) INTO source_rows;
 IF source_rows IS NULL OR jsonb_array_length(source_rows)<>3 THEN RETURN false;END IF;
 proof:=encode(sha256(convert_to(source_rows::text,'UTF8')),'hex');
 SELECT array_agg(x ORDER BY x) INTO digests FROM
  (SELECT value->0->>'normalized_sha256' AS x FROM jsonb_array_elements(source_rows) value WHERE value->0 ? 'normalized_sha256'
   UNION ALL SELECT value->0->>'digest' AS x FROM jsonb_array_elements(source_rows) value WHERE value->0 ? 'digest') d;
 RETURN proof IS NOT DISTINCT FROM w->>'source_version_sha' AND cardinality(digests)=3
    AND digests IS NOT DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x);
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.manifest_a02_canonical_pins() AND count(*)=17 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0 OR (v.private AND a.grantee<>x.proowner) OR (v.sig IN ('snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','snapshot_v1.revoke_manifest_a02_late_source(text,text,text)') AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid)))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a02_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','a3823b3c8886da59f84e0e6ee89dccc1ba474915749ba7e6cbff7a828fe64add',false,'v',true),
 ('snapshot_v1.manifest_a02_canonical_pins()','9a9d00f7455d65c6dcc5fdd96534c7860363a1f42d28ca4ba2b7ef0ca6811247',false,'s',true),
 ('snapshot_v1.manifest_a02_hold_binding_fence()','9c66e7f2432020fd5ca0a9edfe58469b047d72e83aafa18d5ef8437badb9859d',true,'v',true),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad',true,'v',true),
 ('snapshot_v1.manifest_a02_plan_shape(jsonb)','cd23e19bad830286229a3b083eac8ee24f724c409472be071088c9ecf44c817c',false,'i',true),
 ('snapshot_v1.manifest_a02_plan_current(text,text,text,text,jsonb,jsonb)','2cfd177dee554c747a39346c145cb27c0559b029aed06cc6ff3623f369bff9fa',false,'v',true),
 ('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)','11019871fb76850e607d8dd2dd428a8ffcbe1b737b285bf4037f972bf1b93e95',true,'v',false),
 ('snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb)','fac5c125170811c79c232ec3cf7d1b3b6542ffb2b7307c00024cfe27ba240fb5',true,'v',false),
 ('snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb)','deafca5d08559af6e77787b133f92964eef047090743e57b195da72028d4aae7',true,'v',false),
 ('snapshot_v1.a02_require_bound_hold()','ef4e0932046dce1b5e5c50660c4b4f9977199b06374aec23fef66c3d080d0dfe',true,'v',false),
 ('snapshot_v1.a02_require_bound_provider()','56908b18b84bcc783fd564656f2778f28b258131e5269dbe00635eb2806ee2b4',true,'v',false),
 ('snapshot_v1.claim_preapproved_a02(text,text,text,text,text,text,text)','82e6a0dfd150fd846e7cd063beb6dcb54e3368cfc6f1cbba93d1872bf345082d',true,'v',false),
 ('snapshot_v1.customer_vault_a02_ready(text,text,text,text,text,text)','ba12d1a60048dc720099416ad32402a311bdda43c1082f1900c8fd970e8c3c39',true,'v',false)
,
 ('snapshot_v1.manifest_a02_late_marker(text,text,text)','4f35d7fd138123e2e0d7adda44d2167eba6aa43229808f45eac351511366e721',false,'i',true),
 ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79',false,'v',true),
 ('snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','46f9b40c3872d6ea6f7705b9f3b203b4f4fa7c1c474d178abc6b172676d82add',true,'v',false),
 ('snapshot_v1.revoke_manifest_a02_late_source(text,text,text)','ffae3ae36fd01e48c42268a15923640728ca086da711e418ff043cbea467e6cb',true,'v',false)
 ) v(sig,digest,definer,volatility,private) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 AND snapshot_v1.manifest_transport_catalog()
 AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams()
 AND snapshot_v1.manifest_a02_runtime_pins() AND snapshot_v1.manifest_a02_runtime_seams()
 AND snapshot_v1.manifest_a13_runtime_pins() AND snapshot_v1.manifest_a13_runtime_seams()
 FROM (VALUES ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','065e5b2ad2d3089669850a4c433c3b75d8097a04ed1ad7d8e033a852750d729a',false,'v'),
('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67',false,'v'),
('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','03da709d3d1d4bc848da0668cbf9f7727f6d8510acb0d3acf97116b7f9c51bb9',false,'v'),
('snapshot_v1.manifest_transport_catalog()','bd04765deef4c9b59c8a1f8c514917a23ee753104d645a4b360ea74a72668daf',false,'s'),
('snapshot_v1.manifest_transport_deny()','5838d8b0481ce5d23bf5a25ffe1356cb602b3db140aca535bc5bdc8bb521e40f',true,'v')) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_plan(t text,s text,j text,st text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p record;m snapshot_v1.customer_strategy_manifest%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;w jsonb;v jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_launch_reviewer','role_attempt_runtime') OR st NOT IN ('A01','A02','A13') THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.launch_job',j,true);
 CASE st
 WHEN 'A01' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 WHEN 'A02' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 WHEN 'A13' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 END CASE;
 IF p.request_key IS NULL THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.launch_request',p.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,p.request_key);
 IF NOT FOUND OR snapshot_v1.customer_strategy_stage_key(p.request_key,st)<>j THEN RETURN NULL;END IF;
 w:=m.envelope->st;
 -- Deferred A02 source must use a future stage-scoped exact launch binding. Never sign the initial marker or reuse A01 singleton.
 IF st='A02' AND w->>'source_version_sha' IS NOT DISTINCT FROM snapshot_v1.manifest_a02_late_marker(t,s,p.request_key) THEN RETURN NULL;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');v:=p.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.model,g.active,g.fixture_only) IS DISTINCT FROM (t,s,j,st,w->>'model',true,false) OR w->>'provider'<>'openai' OR g.model IS NULL OR g.model !~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%' OR g.reserved_microusd>(w->>'cap_micro')::bigint OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') THEN RETURN NULL;END IF;
 IF st='A01' AND p.execution_plan_sha IS DISTINCT FROM w->>'execution_plan_sha' THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('request_key',p.request_key,'plan_sha',p.execution_plan_sha,'source_sha',w->>'source_version_sha','request_sha',v->>'request_sha256','payload_sha',v->>'payload_sha256','configuration_sha',w->>'config_sha','credential_ref',w->>'credential_ref','credential_generation',(w->>'credential_generation')::bigint,'provider',w->>'provider','model',g.model,'cap_micro',g.reserved_microusd,'owner_actor',m.owner_actor,'operator_actor',m.operator_actor,'worker_actor',g.worker_actor,'lease_until',g.lease_until,'generation',g.lease_generation);
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_launch_observe_presend() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.manifest_launch_approval%ROWTYPE;p jsonb;ok boolean;
BEGIN
 IF session_user<>'role_attempt_runtime' OR NEW.state<>'PRESEND' OR OLD.state='PRESEND' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);PERFORM set_config('smarton.launch_job',NEW.job_id,true);
 -- An immutable deferred A02 stage has no eligible old singleton launch.
 -- Even a missing plan/map cannot turn that job into a legacy PRESEND path.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest mm WHERE (mm.tenant_id,mm.subject)=(NEW.tenant_id,NEW.subject)
  AND snapshot_v1.customer_strategy_stage_key(mm.request_key,'A02')=NEW.job_id
  AND mm.envelope->'A02'->>'source_version_sha' IS NOT DISTINCT FROM snapshot_v1.manifest_a02_late_marker(NEW.tenant_id,NEW.subject,mm.request_key))
 THEN RAISE EXCEPTION 'late A02 stage-specific launch still held' USING ERRCODE='42501';END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN RETURN NEW;END IF;
 IF NOT snapshot_v1.manifest_launch_prerequisites() THEN RAISE EXCEPTION 'launch existing runtime/deny prerequisites changed' USING ERRCODE='42501';END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||NEW.tenant_id||':'||NEW.job_id,0)) THEN RAISE EXCEPTION 'launch observation busy' USING ERRCODE='42501';END IF;
 IF a.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN RAISE EXCEPTION 'independent launch metadata revoked or expired' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(NEW.tenant_id,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RAISE EXCEPTION 'launch reviewer inactive' USING ERRCODE='42501';END IF;
 p:=snapshot_v1.manifest_launch_plan(NEW.tenant_id,NEW.subject,NEW.job_id,a.stage);
 IF p IS NULL OR a.reviewer_actor IN (a.subject,p->>'owner_actor',p->>'operator_actor',p->>'worker_actor') OR
 (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint)
 OR NEW.request_sha256<>a.request_sha THEN RAISE EXCEPTION 'launch metadata differs' USING ERRCODE='42501';END IF;
 CASE a.stage
 WHEN 'A01' THEN ok:=snapshot_v1.manifest_a01_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 WHEN 'A02' THEN ok:=snapshot_v1.manifest_a02_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 WHEN 'A13' THEN ok:=snapshot_v1.manifest_a13_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 END CASE;
 IF ok IS DISTINCT FROM true THEN RAISE EXCEPTION 'launch stage current authority denied' USING ERRCODE='42501';END IF;
 INSERT INTO snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id,attempt_id,request_sha,payload_sha) VALUES(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.attempt_id,a.request_sha,a.payload_sha) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE EXCEPTION 'launch observation already used' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','24aebfb20fb25d295de08db00ac5627f620c1f8bb10186379769033c2528b5d7',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','ffac07f0478a0b01f6e2450fe4489132c4fbd1c656cbc26204f89e5b910f0e8a',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','dfafb93ab1057fee45a761baf70bbe0b0e4c90e6d803031654043b0075a58feb',true,'v',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.manifest_a02_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a02_runtime_seams() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'late-current coordinated pins differ';END IF;END $post$;
COMMIT;
