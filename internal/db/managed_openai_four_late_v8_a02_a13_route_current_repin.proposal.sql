-- Exact composed V8 current helper repin. No grants, dispatch, send or phase changes.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.managed_a13_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a13_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.a13_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)','246515941cf25c955d019561b309e35f0b02e59c909875a1d8eff1e6a5c930c1'),
 ('snapshot_v1.manifest_a02_runtime_pins()','88950566e1b2866aa2efbdd240a8c7f5ec6fd1aa68e5bd6ce9f3688e5283debe'),
 ('snapshot_v1.manifest_a13_runtime_pins()','ff9fb2957b469f674d0efcf82accdc9fec9527898c7d4d35c720a92885007bb9')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT p.prosecdef AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>3 THEN RAISE EXCEPTION 'exact V8 composed current prerequisite differs';END IF;
END $pre$;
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
   ('snapshot_v1.manifest_a02_runtime_pins()','88950566e1b2866aa2efbdd240a8c7f5ec6fd1aa68e5bd6ce9f3688e5283debe','s')
  ) v(sig,digest,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
  WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) <>2 THEN RETURN false;END IF;
 IF st='A13' AND (SELECT count(*) FROM (VALUES
   ('snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)','e855340cc7303f293fc636bce2051e964a816bbfd0ce2f5313c9abc35e62ae77','v'),
   ('snapshot_v1.manifest_a13_runtime_pins()','ff9fb2957b469f674d0efcf82accdc9fec9527898c7d4d35c720a92885007bb9','s')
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
DO $post$ BEGIN IF snapshot_v1.managed_a13_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a13_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_transport_catalog() IS DISTINCT FROM true
 OR NOT EXISTS (SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='3427c0a0df889ecd907dadccddfddf3b2812f3303d595ccecf72c1a021676fc3' AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RAISE EXCEPTION 'exact V8 composed current catalog differs';END IF;END $post$;
COMMIT;
