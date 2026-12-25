-- Restricted MVP GPT admission diagnosis, review-only. No new login, table,
-- grant to customer reader, key access, hold, claim, audit, PRESEND or send.
-- Existing attempt login must be confined to a dedicated trusted broker.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $check$ BEGIN
 IF NOT (SELECT count(*)=4 AND coalesce(bool_and(
    encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest
    AND NOT p.prosecdef AND p.provolatile::text=v.vol
    AND pg_get_userbyid(p.proowner)='snapshot_owner'
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
    AND NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')),false)
  FROM (VALUES
  ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','3eb4d7c52c6a966f3494f7c2d40e4c3b23821e9a5efa3b2b073ccf0a2324ed9b','v'),
  ('snapshot_v1.manifest_a13_runtime_pins()','0b4eac207140bbde9fff5e2fac34b94e9c5be13022a41295e08e0b43fdc676fe','s'),
  ('snapshot_v1.manifest_a13_runtime_seams()','cd5e1caaedb68d7103ec6dbcb9c6e2697842e59abf648b5c4d468cbcbd5a4a7f','s'),
  ('snapshot_v1.owner_model_cap_current(text)','b868db88ef2f7ded407b8688b9718be1ae74432c54686543e81197a15aa73bbe','v')
  ) v(sig,digest,vol) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)) THEN RAISE EXCEPTION 'restricted GPT canonical review seam differs';END IF;
END $check$;
CREATE FUNCTION snapshot_v1.inspect_restricted_gpt_a13(t text,s text,rq text,j text,w text,g bigint,plan_sha text,request_sha text,payload_sha text,source_receipt text,scope_id text,scope_gen bigint,job_sha text,configuration_sha text,credential_ref_value text,cap_micro bigint,wanted_model text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;
 m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 c snapshot_v1.a13_provider_consent%ROWTYPE;
 monthly_policy snapshot_v1.owner_monthly_spend_policy%ROWTYPE;
 f snapshot_v1.role_attempt_grant%ROWTYPE;
 provider jsonb; envelope jsonb;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR t IS NULL OR s IS NULL OR w IS NULL OR j IS NULL OR rq IS NULL OR t='' OR s='' OR w='' OR j=''
 OR rq!~'^[a-f0-9]{48}$' OR g IS NULL OR g NOT IN (1,2) OR scope_id IS NULL OR scope_id='' OR scope_gen IS NULL OR scope_gen<1
 OR cap_micro IS NULL OR cap_micro NOT BETWEEN 1 AND 100000000 OR wanted_model IS NULL OR wanted_model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR wanted_model~'^gpt-fixture'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY[plan_sha,request_sha,payload_sha,source_receipt,job_sha,configuration_sha]) h WHERE h IS NULL OR h!~'^[a-f0-9]{64}$')
 OR credential_ref_value IS NULL OR credential_ref_value!~'^((ref-[A-Za-z0-9_-]{1,90})|(deepseek-ref-[a-f0-9]{32}))$'
 THEN RETURN 'HOLD_SCOPE';END IF;
 IF NOT (SELECT count(*)=4 AND coalesce(bool_and(
    encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest
    AND NOT p.prosecdef AND p.provolatile::text=v.vol
    AND pg_get_userbyid(p.proowner)='snapshot_owner'
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
    AND NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')),false)
  FROM (VALUES
  ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','3eb4d7c52c6a966f3494f7c2d40e4c3b23821e9a5efa3b2b073ccf0a2324ed9b','v'),
  ('snapshot_v1.manifest_a13_runtime_pins()','0b4eac207140bbde9fff5e2fac34b94e9c5be13022a41295e08e0b43fdc676fe','s'),
  ('snapshot_v1.manifest_a13_runtime_seams()','cd5e1caaedb68d7103ec6dbcb9c6e2697842e59abf648b5c4d468cbcbd5a4a7f','s'),
  ('snapshot_v1.owner_model_cap_current(text)','b868db88ef2f7ded407b8688b9718be1ae74432c54686543e81197a15aa73bbe','v')
  ) v(sig,digest,vol) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 OR NOT snapshot_v1.manifest_a13_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_seams()
 THEN RETURN 'HOLD_CATALOG';END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.union_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a13_plan x
  WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(t,s,rq,j,plan_sha);
 IF NOT FOUND THEN RETURN 'HOLD_UNBOUND_CUSTOMER_REQUEST';END IF;
 provider:=plan.execution_plan->'provider';
 f:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');
 IF (f.tenant_id,f.subject,f.job_id,f.worker_actor,f.lease_generation,f.role,f.scope_grant_id,f.scope_generation,f.role_job_sha256,f.reserved_microusd,f.fixture_only)
 IS DISTINCT FROM (t,s,j,w,g,'A13'::text,scope_id,scope_gen,job_sha,cap_micro,false)
 OR (provider->>'request_sha256',provider->>'payload_sha256') IS DISTINCT FROM (request_sha,payload_sha)
 THEN RETURN 'HOLD_SCOPE';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,rq);
 IF NOT FOUND THEN RETURN 'HOLD_UNBOUND_CUSTOMER_REQUEST';END IF;
 envelope:=m.envelope->'A13';
 IF (envelope->>'config_sha',envelope->>'credential_ref') IS DISTINCT FROM (configuration_sha,credential_ref_value) THEN RETURN 'HOLD_SCOPE';END IF;
 SELECT * INTO c FROM snapshot_v1.a13_provider_consent x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,g);
 IF NOT FOUND OR encode(c.ga4_receipt_sha256,'hex') IS DISTINCT FROM source_receipt THEN RETURN 'HOLD_CURRENT_AUTHORITY';END IF;
 -- Canonical independent owner, operator, customer, stage mapping, current GA4 form2
 -- receipt/credential, exact request+payload approval, bound HELD UTC reservation,
 -- source consent and current lease; never mint or consume any authority here.
 IF NOT snapshot_v1.manifest_a13_runtime_current(t,s,j,w,g,request_sha) THEN RETURN 'HOLD_CURRENT_AUTHORITY';END IF;
 SELECT * INTO monthly_policy FROM snapshot_v1.owner_monthly_spend_policy x WHERE x.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date FOR SHARE;
 IF NOT FOUND OR monthly_policy.cap_minor IS NULL OR monthly_policy.cap_minor<1 OR monthly_policy.cap_minor>10000 OR monthly_policy.server_charge_minor IS NULL OR monthly_policy.server_receipt_sha256 IS NULL
 OR NOT snapshot_v1.owner_model_cap_current(t)
 THEN RETURN 'HOLD_BUDGET';END IF;
 -- A managed current DeepSeek stage MUST NOT be relabeled GPT or sent through
 -- the legacy, unmanaged A13 path. Even if a future plan differs, this
 -- review-only metadata RPC never authorizes transport.
 IF (c.provider,envelope->>'provider',f.model) IS DISTINCT FROM ('openai'::text,'openai'::text,wanted_model) THEN RETURN 'HOLD_GPT_PROVIDER_REQUIRED';END IF;
 RETURN 'HOLD_BROKER_EXECUTION_UNREVIEWED';
END;
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.inspect_restricted_gpt_a13(text,text,text,text,text,bigint,text,text,text,text,text,bigint,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.inspect_restricted_gpt_a13(text,text,text,text,text,bigint,text,text,text,text,text,bigint,text,text,text,bigint,text) TO role_attempt_runtime;
COMMIT;
