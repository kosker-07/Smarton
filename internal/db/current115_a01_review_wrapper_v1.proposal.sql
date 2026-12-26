-- Review-only corrected115 A01 callback bridge, dormant and owner-only.
-- No grants, no historical function/ACL replacement, no GM path, no key bytes.
BEGIN;
DO $pre$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_a01_review_v1') IS NOT NULL
 OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM TRUE OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM TRUE
 OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM TRUE OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM TRUE
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','9b6a683ff47a3c490d97ab735531e46b5a3380a16f999e144c3865c5ceee2357'),
 ('snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb'),
 ('snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','8b699006fe2ed743a3bec91af4aec570a334b00bff9587b956dae349d2935a8d'),
 ('snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','ec0d0ece9bcf70ba59c4cb5e0420d49c648116231f0ac33a311679a02fe0d449'),
 ('snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','688f1196379c29e77e2f6ef2f100e7a97d57b5b4eddd008b7b7b9322f1aad9e3'),
 ('snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)','92374d82c0e77c15137aa1abd382aa35ccfa3c09a60d9ee4190ab79771b61f75'),
 ('snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','13c4817e83ea68a87c7b99cb7f801a68987230bfbdad9680409be96284fcd89c'),
 ('snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(p.proowner,p.oid,'EXECUTE') AND NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE') AND NOT has_function_privilege('production_usage_reviewer',p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>8
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_transport_identity(text,text,text)','e8b6f8f83124612d1d674f3d5cb78fe6d09aab115dd9f4fb74a8937c68d98511','v'),
 ('snapshot_v1.manifest_transport_catalog()','e5b02e670dae09f91cb1c271e3c763e93400b9489b2107fc322d8f60451b3524','s'),
 ('snapshot_v1.manifest_launch_prerequisites()','09b553d4af5a71afae9106a5b66eedac2bfc37e8a658faab237319763f5296fd','s'),
 ('snapshot_v1.broker_metadata_prerequisites()','2f4f8619f9bc6ff7dffb7692438aecb2f9056e1ae82254a85ea47c8e69efe51e','s'),
 ('snapshot_v1.broker_wire_prereqs()','79fd68ab8c2189a030084c5ab84ed81e565ef6c299faeeded23e03ca48759b2d','s'),
 ('snapshot_v1.managed_a01_response_prereqs()','538cf650c2cbf4d593c1829ae6f8b6c06535f66f5b21a09e0d72a1ff74649d13','s')
 ) v(sig,digest,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(p.proowner,p.oid,'EXECUTE') AND NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE') AND NOT has_function_privilege('production_usage_reviewer',p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>6
 OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_launch_plan(text,text,text,text)') AND p.prosrc=$expected$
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
END;$expected$
 AND NOT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(p.proowner,p.oid,'EXECUTE') AND NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE') AND NOT has_function_privilege('production_usage_reviewer',p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 THEN RAISE EXCEPTION 'exact corrected115 A01 private callback profile unavailable';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_a01_review_v1;
REVOKE ALL ON SCHEMA current115_a01_review_v1 FROM PUBLIC;
CREATE TABLE current115_a01_review_v1.binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,worker_actor snapshot_v1.label NOT NULL,
 generation bigint NOT NULL CHECK(generation=1),epoch bigint NOT NULL CHECK(epoch=1),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 profile_scope text NOT NULL CHECK(profile_scope='SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1'),
 cluster_identifier text NOT NULL CHECK(cluster_identifier~'^[0-9]{19,20}$'),
 profile_plan_sha text NOT NULL CHECK(profile_plan_sha='e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58'),journal_sha text NOT NULL CHECK(journal_sha~'^[a-f0-9]{64}$'),
 native_request_sha text NOT NULL CHECK(native_request_sha~'^[a-f0-9]{64}$'),manifest_sha text NOT NULL CHECK(manifest_sha~'^[a-f0-9]{64}$'),
 operator_actor snapshot_v1.label NOT NULL,operator_approval_sha text NOT NULL CHECK(operator_approval_sha~'^[a-f0-9]{64}$'),
 operator_approval_until timestamptz NOT NULL CHECK(isfinite(operator_approval_until)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at) AND expires_at<=operator_approval_until),fixture_only boolean NOT NULL CHECK(fixture_only),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 CHECK(request_key~'^[a-f0-9]{48}$' AND job_id~'^[a-f0-9]{48}$' AND native_request_sha=encode(sha256(convert_to(request_key,'UTF8')),'hex'))
);
CREATE TABLE current115_a01_review_v1.revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES current115_a01_review_v1.binding(tenant_id,subject,job_id)
);
DO $p$ DECLARE rel text;scope text:='tenant_id=nullif(current_setting(''smarton.current115_a01_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.current115_a01_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.current115_a01_job'',true),'''')';BEGIN
 FOR rel IN SELECT unnest(ARRAY['binding','revoked']) LOOP
  EXECUTE format('ALTER TABLE current115_a01_review_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_a01_review_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_a01_review_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY exact_read ON current115_a01_review_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''role_attempt_runtime'',''production_usage_reviewer'') AND %s)',rel,scope);
  EXECUTE format('CREATE POLICY offline_insert ON current115_a01_review_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND %s)',rel,scope);
 END LOOP;
 CREATE POLICY binding_lock ON current115_a01_review_v1.binding FOR UPDATE TO snapshot_owner USING(session_user IN ('snapshot_owner','role_attempt_runtime','production_usage_reviewer') AND tenant_id=nullif(current_setting('smarton.current115_a01_tenant',true),'') AND subject=nullif(current_setting('smarton.current115_a01_subject',true),'') AND job_id=nullif(current_setting('smarton.current115_a01_job',true),'')) WITH CHECK(false);
END $p$;
CREATE FUNCTION current115_a01_review_v1.immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'corrected115 A01 review binding immutable';END $f$;
CREATE TRIGGER binding_immutable BEFORE UPDATE OR DELETE ON current115_a01_review_v1.binding FOR EACH ROW EXECUTE FUNCTION current115_a01_review_v1.immutable();
CREATE TRIGGER revoked_immutable BEFORE UPDATE OR DELETE ON current115_a01_review_v1.revoked FOR EACH ROW EXECUTE FUNCTION current115_a01_review_v1.immutable();
CREATE FUNCTION current115_a01_review_v1.lock_revocation() RETURNS trigger LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM FROM current115_a01_review_v1.binding b WHERE (b.tenant_id,b.subject,b.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'corrected115 A01 review scope unavailable';END IF;RETURN NEW;
END $f$;
CREATE TRIGGER revoked_scope_lock BEFORE INSERT ON current115_a01_review_v1.revoked FOR EACH ROW EXECUTE FUNCTION current115_a01_review_v1.lock_revocation();

-- A future separately reviewed root-peer operator must verify the protected
-- activation descriptor (scope/system/journal/plan/request/expiry/purpose)
-- and enroll exact immutable scope. This table is not itself signature proof.
-- No enrollment API/grant exists in this dormant proposal.
CREATE FUNCTION current115_a01_review_v1.profile_current(b current115_a01_review_v1.binding)
 RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT current_database()='smarton'
 AND (SELECT count(*)=1 FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker m
      WHERE (m.scope,m.system_identifier,m.plan_sha256)=(b.profile_scope,b.cluster_identifier,b.profile_plan_sha))
 AND (SELECT system_identifier::text=b.cluster_identifier FROM pg_control_system())
 AND (SELECT count(*)=230 AND encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\n' ORDER BY ordinal,event),'UTF8')),'hex')=b.journal_sha
      FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal);
 $f$;
CREATE FUNCTION current115_a01_review_v1.scope_clean() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT nullif(current_setting('smarton.current115_a01_tenant',true),'') IS NULL
 AND nullif(current_setting('smarton.current115_a01_subject',true),'') IS NULL
 AND nullif(current_setting('smarton.current115_a01_job',true),'') IS NULL;
 $f$;
CREATE FUNCTION current115_a01_review_v1.clear_scope() RETURNS void LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN PERFORM set_config('smarton.current115_a01_tenant','',true);PERFORM set_config('smarton.current115_a01_subject','',true);PERFORM set_config('smarton.current115_a01_job','',true);END;$f$;

-- Called only as snapshot_owner inside a wrapper; original role remains
-- session_user. No authority is established merely by offline marker.
CREATE FUNCTION current115_a01_review_v1.worker_scope(t text,s text,j text,w text,g bigint,ep bigint,r text,p text,m text,terminal_only boolean)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b current115_a01_review_v1.binding%ROWTYPE;plan jsonb;
BEGIN
 IF current_database()<>'smarton' OR session_user<>'role_attempt_runtime' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL
 OR g IS DISTINCT FROM 1::bigint OR ep IS DISTINCT FROM 1::bigint OR m IS DISTINCT FROM 'gpt-approved-test'
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR current_setting('log_parameter_max_length') IS DISTINCT FROM '0' OR current_setting('log_parameter_max_length_on_error') IS DISTINCT FROM '0'
 OR (r~'^[a-f0-9]{64}$' AND p~'^[a-f0-9]{64}$') IS DISTINCT FROM true OR terminal_only IS NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.current115_a01_tenant',t,true);PERFORM set_config('smarton.current115_a01_subject',s,true);PERFORM set_config('smarton.current115_a01_job',j,true);
 SELECT * INTO b FROM current115_a01_review_v1.binding x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.generation,x.epoch,x.request_sha,x.payload_sha,x.fixture_only)=(t,s,j,w,g,ep,r,p,true) FOR SHARE;
 IF NOT FOUND OR current115_a01_review_v1.profile_current(b) IS DISTINCT FROM TRUE THEN RETURN false;END IF;
 IF terminal_only THEN RETURN true;END IF; -- unknown only: original durable MAY_HAVE_SENT guard remains mandatory.
 IF b.expires_at<=clock_timestamp() OR b.operator_approval_until<=clock_timestamp() OR EXISTS(SELECT FROM current115_a01_review_v1.revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR snapshot_v1.manifest_transport_identity(t,s,j) IS DISTINCT FROM 'A01_PREPARED' THEN RETURN false;END IF;
 plan:=snapshot_v1.manifest_launch_plan(t,s,j,'A01');
 IF plan IS NULL OR (plan->>'request_key',plan->>'worker_actor',plan->>'request_sha',plan->>'payload_sha',plan->>'configuration_sha',plan->>'model',plan->>'provider',plan->>'operator_actor') IS DISTINCT FROM (b.request_key::text,w,r,p,b.configuration_sha,'gpt-approved-test','openai',b.operator_actor::text)
 OR (plan->>'generation')::bigint IS DISTINCT FROM g OR (b.expires_at<=to_timestamp((plan->>'lease_until')::bigint)) IS DISTINCT FROM TRUE THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest z WHERE (z.tenant_id,z.subject,z.request_key,z.operator_actor)=(t,s,b.request_key,b.operator_actor) AND encode(sha256(convert_to(z.envelope::text,'UTF8')),'hex')=b.manifest_sha) THEN RETURN false;END IF;
 PERFORM set_config('smarton.broker_job',j,true);
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_approval a WHERE (a.tenant_id,a.subject,a.job_id,a.stage,a.request_sha,a.payload_sha,a.configuration_sha,a.provider,a.model)=(t,s,j,'A01',r,p,b.configuration_sha,'openai','gpt-approved-test')
  AND a.reviewer_actor NOT IN (s,w,plan->>'owner_actor',plan->>'operator_actor') AND a.expires_at>=b.expires_at
  AND encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex')=b.launch_sha)
 OR EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked a WHERE (a.tenant_id,a.subject,a.job_id)=(t,s,j)) THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION current115_a01_review_v1.wire_step(op text,t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE result boolean;
BEGIN
 IF current115_a01_review_v1.scope_clean() IS DISTINCT FROM TRUE OR op IS NULL OR op NOT IN ('consume','consumed_current','arm','admit','current','unknown') OR octet_length(challenge) IS DISTINCT FROM 32 THEN RETURN false;END IF;
 BEGIN
  IF current115_a01_review_v1.worker_scope(t,s,j,w,g,ep,r,p,m,op='unknown') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'A01 review unavailable';END IF;
  CASE op
  WHEN 'consume' THEN result:=snapshot_v1.broker_consume_launch(t,s,j,w,g,ep,challenge);
  WHEN 'consumed_current' THEN result:=snapshot_v1.broker_consumed_current(t,s,j,w,g,ep,challenge,r,p,m);
  WHEN 'arm' THEN result:=snapshot_v1.broker_arm_dispatch(t,s,j,w,g,ep,challenge,r,p,m);
  WHEN 'admit' THEN result:=snapshot_v1.broker_admit_wire(t,s,j,w,g,ep,challenge,r,p,m);
  WHEN 'current' THEN result:=snapshot_v1.broker_committed_wire_current(t,s,j,w,g,ep,challenge,r,p,m);
  WHEN 'unknown' THEN result:=snapshot_v1.broker_finish_wire_unknown(t,s,j,w,g,ep,challenge,r,p,m);
  ELSE RAISE EXCEPTION 'A01 review unavailable';
  END CASE;
  IF result IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'A01 review unavailable';END IF;
  PERFORM current115_a01_review_v1.clear_scope(); -- only wrapper-local GUCs; original callback transaction scope remains.
  RETURN true;
 EXCEPTION WHEN OTHERS THEN
  -- Subtransaction rollback removes callback writes and all local GUC changes.
  PERFORM current115_a01_review_v1.clear_scope();RETURN false;
 END;
END;$f$;
CREATE FUNCTION current115_a01_review_v1.observe(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF current115_a01_review_v1.scope_clean() IS DISTINCT FROM TRUE OR octet_length(challenge) IS DISTINCT FROM 32 THEN RETURN false;END IF;
 BEGIN
  IF current115_a01_review_v1.worker_scope(t,s,j,w,g,ep,r,p,m,false) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'A01 review unavailable';END IF;
  IF snapshot_v1.broker_observe_openai_a01_response(t,s,j,w,g,ep,challenge,r,p,m,rid,rawhash,replyhash,outdigest,inp,outp,cost) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'A01 review unavailable';END IF;
  PERFORM current115_a01_review_v1.clear_scope();RETURN true;
 EXCEPTION WHEN OTHERS THEN PERFORM current115_a01_review_v1.clear_scope();RETURN false;END;
END;$f$;
CREATE FUNCTION current115_a01_review_v1.confirm(t text,s text,j text,r text,p text,cfg text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b current115_a01_review_v1.binding%ROWTYPE;
BEGIN
 IF current115_a01_review_v1.scope_clean() IS DISTINCT FROM TRUE OR current_database()<>'smarton' OR session_user<>'production_usage_reviewer' OR t IS NULL OR s IS NULL OR j IS NULL
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR current_setting('log_parameter_max_length') IS DISTINCT FROM '0' OR current_setting('log_parameter_max_length_on_error') IS DISTINCT FROM '0'
 OR (r~'^[a-f0-9]{64}$' AND p~'^[a-f0-9]{64}$' AND cfg~'^[a-f0-9]{64}$') IS DISTINCT FROM TRUE THEN RETURN false;END IF;
 BEGIN
  PERFORM set_config('smarton.current115_a01_tenant',t,true);PERFORM set_config('smarton.current115_a01_subject',s,true);PERFORM set_config('smarton.current115_a01_job',j,true);
  SELECT * INTO b FROM current115_a01_review_v1.binding x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha,x.payload_sha,x.configuration_sha,x.fixture_only)=(t,s,j,r,p,cfg,true) FOR SHARE;
  IF NOT FOUND OR current115_a01_review_v1.profile_current(b) IS DISTINCT FROM TRUE OR b.expires_at<=clock_timestamp() OR b.operator_approval_until<=clock_timestamp() OR EXISTS(SELECT FROM current115_a01_review_v1.revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RAISE EXCEPTION 'A01 review unavailable';END IF;
  -- Original exact independent observed-response confirmation and its existing
  -- usage/output fences decide; wrapper never inserts or fabricates receipt.
  IF snapshot_v1.confirm_managed_a01_response(t,s,j,r,p,cfg,rid,rawhash,replyhash,outdigest,inp,outp,cost) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'A01 review unavailable';END IF;
  PERFORM current115_a01_review_v1.clear_scope();RETURN true;
 EXCEPTION WHEN OTHERS THEN PERFORM current115_a01_review_v1.clear_scope();RETURN false;END;
END;$f$;
REVOKE ALL ON FUNCTION current115_a01_review_v1.immutable(),current115_a01_review_v1.lock_revocation(),current115_a01_review_v1.profile_current(current115_a01_review_v1.binding),current115_a01_review_v1.scope_clean(),current115_a01_review_v1.clear_scope(),current115_a01_review_v1.worker_scope(text,text,text,text,bigint,bigint,text,text,text,boolean),
 current115_a01_review_v1.wire_step(text,text,text,text,text,bigint,bigint,bytea,text,text,text),
 current115_a01_review_v1.observe(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint),
 current115_a01_review_v1.confirm(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;
-- Intentionally no EXECUTE or schema access grant. Positive scratch activation
-- must separately review the exact new profile, process custody and role ACLs.
COMMIT;
