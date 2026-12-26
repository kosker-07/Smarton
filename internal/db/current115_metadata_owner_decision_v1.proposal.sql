-- Corrected115 metadata-owner decision primitive, review proposal only.
-- NO enrollment/epoch, broker binding, new login, grants, transport, key or provider.
-- Existing session/RLS boundaries stay unchanged. Explicit source review leaves
-- enabling and independent metadata reviewer/current-enrollment adapter HOLD.
BEGIN;
DO $install$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_metadata_owner_v1') IS NOT NULL
 OR (SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.marker m
     WHERE m.scope='SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1'
       AND m.plan_sha256='e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58'
       AND m.system_identifier=(SELECT system_identifier::text FROM pg_control_system()))<>1
 OR (SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal)<>230
 OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true
 OR snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.customer_strategy_actor(text)',$pin0$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.membership%ROWTYPE;
BEGIN
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.strategy_actor','',true);
 SELECT * INTO p FROM snapshot_v1.customer_strategy_principal x WHERE x.duty=duty_value AND x.active FOR SHARE;
 IF NOT FOUND OR NOT p.active THEN RETURN;END IF;
 PERFORM set_config('smarton.tenant',p.tenant_id,true);PERFORM set_config('smarton.strategy_actor',p.actor,true);
 SELECT * INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=p.tenant_id AND x.subject=p.actor FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>(CASE duty_value WHEN 'POLICY' THEN 'customer_strategy_owner' ELSE 'customer_strategy_operator' END) THEN RETURN;END IF;
 RETURN NEXT p;
END;$pin0$,false,'v',NULL::text),
 ('snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb)',$pin1$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;r snapshot_v1.customer_strategy_run%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;v snapshot_v1.customer_strategy_run_policy%ROWTYPE;t text;now_at timestamptz;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR expires IS NULL OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.customer_strategy_manifest_valid(e,cap) THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('POLICY'); IF NOT FOUND THEN RETURN false;END IF;
 t:=p.tenant_id;PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO r FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR r.policy_version IS NULL OR r.operator IN (p.actor,s) OR p.actor=s THEN RETURN false;END IF;
 -- Current independent START enrollment, viewer/operator membership, then the grant, before the tenant policy lock.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.duty='START' AND x.actor=r.operator AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.subject=r.operator AND x.member_role='customer_strategy_operator' AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.subject=s AND x.member_role='viewer' AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 IF NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,k) THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.customer_strategy_run_policy x WHERE x.tenant_id=t ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR v.version<>r.policy_version THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY version DESC LIMIT 1;
 now_at:=clock_timestamp();IF NOT FOUND OR l.max_open=0 OR l.max_day=0 OR expires<=now_at OR expires>least(r.deadline,l.valid_until,q.expires_at,v.valid_until) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest VALUES(t,s,k,p.actor,r.operator,r.policy_version,l.version,expires,cap,e,now_at) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$pin1$,true,'v','customer_strategy_limit_admin'),
 ('snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint)',$pin2$
DECLARE stage text;v jsonb;total numeric:=0;
BEGIN
 IF e IS NULL OR jsonb_typeof(e)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(e))<>5 OR cap IS NULL OR cap NOT BETWEEN 1 AND 100000000 THEN RETURN false; END IF;
 FOREACH stage IN ARRAY ARRAY['A01','A02','A13','A14','GM'] LOOP
 v:=e->stage;
 IF v IS NULL OR jsonb_typeof(v)<>'object' OR ((SELECT count(*) FROM jsonb_object_keys(v))<>8 AND NOT(stage='A01' AND (SELECT count(*) FROM jsonb_object_keys(v))=9 AND coalesce(v->>'execution_plan_sha','')~'^[a-f0-9]{64}$')) OR NOT(v ?& ARRAY['provider','model','config_sha','credential_ref','credential_generation','source_version_sha','purpose','cap_micro'])
 OR v->>'provider' NOT IN ('openai','deepseek') OR coalesce(v->>'model','') !~ '^[A-Za-z0-9_.-]{1,128}$' OR coalesce(v->>'config_sha','') !~ '^[a-f0-9]{64}$'
 OR coalesce(v->>'credential_ref','') !~ '^[A-Za-z0-9_-]{1,128}$' OR coalesce(v->>'source_version_sha','') !~ '^[a-f0-9]{64}$'
 OR v->>'purpose' IS DISTINCT FROM ('strategy-draft:'||stage) OR jsonb_typeof(v->'credential_generation')<>'number' OR coalesce(v->>'credential_generation','') !~ '^[1-9][0-9]{0,14}$'
 OR jsonb_typeof(v->'cap_micro')<>'number' OR coalesce(v->>'cap_micro','') !~ '^[1-9][0-9]{0,7}$' THEN RETURN false;END IF;
 IF v->>'provider' IS NULL OR v->>'model' IS NULL THEN RETURN false;END IF;
 total:=total+(v->>'cap_micro')::numeric;
 END LOOP;
 RETURN total<=cap;
END;$pin2$,false,'i',NULL::text),
 ('snapshot_v1.customer_strategy_manifest_map_exact(text,text,text)',$pin3$
 SELECT count(*)=5 AND count(DISTINCT x.stage)=5 AND coalesce(bool_and(x.job_key=snapshot_v1.customer_strategy_stage_key(k,x.stage)),false)
 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)
 $pin3$,false,'v',NULL::text),
 ('snapshot_v1.customer_strategy_run_open(text,text,text)',$pin4$
DECLARE u snapshot_v1.customer_strategy_run%ROWTYPE;l snapshot_v1.customer_strategy_run_policy%ROWTYPE;
BEGIN
 PERFORM set_config('smarton.run_tenant',t,true);
 SELECT r.* INTO u FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_run r USING(tenant_id,subject,request_key) WHERE x.tenant_id=t AND x.subject=s AND x.job_key=k;
 IF NOT FOUND OR u.policy_version IS NULL THEN RETURN true;END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=t ORDER BY version DESC LIMIT 1;
 RETURN FOUND AND l.version=u.policy_version AND l.max_minutes>=u.minutes AND l.valid_until>clock_timestamp() AND u.deadline>clock_timestamp();
END;$pin4$,false,'v',NULL::text),
 ('snapshot_v1.customer_strategy_stage_key(text,text)',$pin5$
 SELECT CASE WHEN stage_value='GM' THEN key_value WHEN stage_value IS NOT NULL THEN left(encode(sha256(convert_to('customer-strategy-stage-1|'||key_value||'|'||stage_value,'UTF8')),'hex'),48) END
$pin5$,false,'i',NULL::text)
 ) v(sig,body,definer,volatility,caller)
 JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE p.prosrc=v.body AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility
   AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND has_function_privilege(p.proowner,p.oid,'EXECUTE')
   AND (v.caller IS NULL OR has_function_privilege(v.caller,p.oid,'EXECUTE'))
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
     WHERE a.grantee<>p.proowner AND NOT(coalesce(a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.caller),false)
        AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))<>6
 THEN RAISE EXCEPTION 'current115 metadata owner review prerequisites unavailable';END IF;
END $install$;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_metadata_owner_v1;
REVOKE ALL ON SCHEMA current115_metadata_owner_v1 FROM PUBLIC;

-- No data flag/operator GUC can activate this proposal. A separate independently
-- reviewed source change and role/approval boundary would be required.
CREATE FUNCTION current115_metadata_owner_v1.enabled() RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;

CREATE TABLE current115_metadata_owner_v1.owner_decision(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,operator_actor snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,proposed_reviewer_actor snapshot_v1.label NOT NULL,
 proposed_broker_actor snapshot_v1.label NOT NULL,
 intent_sha text NOT NULL CHECK(intent_sha~'^[a-f0-9]{64}$'),
 manifest_sha text NOT NULL CHECK(manifest_sha~'^[a-f0-9]{64}$'),
 prospective_native_approval_sha text NOT NULL CHECK(prospective_native_approval_sha~'^[a-f0-9]{64}$'),
 prospective_scratch_sha text NOT NULL CHECK(prospective_scratch_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 status text NOT NULL DEFAULT 'OWNER_DECISION_ONLY' CHECK(status='OWNER_DECISION_ONLY'),
 execution_authorized boolean NOT NULL DEFAULT false CHECK(NOT execution_authorized),
 PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(intent_sha),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 CHECK(expires_at>decided_at AND request_key~'^[a-f0-9]{48}$' AND job_id~'^[a-f0-9]{48}$'),
 CHECK(subject NOT IN(owner_actor,operator_actor,worker_actor,proposed_reviewer_actor,proposed_broker_actor)
   AND owner_actor NOT IN(operator_actor,worker_actor,proposed_reviewer_actor,proposed_broker_actor)
   AND operator_actor NOT IN(worker_actor,proposed_reviewer_actor,proposed_broker_actor)
   AND worker_actor NOT IN(proposed_reviewer_actor,proposed_broker_actor)
   AND proposed_reviewer_actor<>proposed_broker_actor)
);
CREATE TABLE current115_metadata_owner_v1.revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES current115_metadata_owner_v1.owner_decision(tenant_id,subject,request_key)
);
DO $policies$
DECLARE rel text;scope constant text:='tenant_id=nullif(current_setting(''smarton.metadata_owner_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.metadata_owner_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.metadata_owner_request'',true),'''')';
BEGIN
 FOREACH rel IN ARRAY ARRAY['owner_decision','revoked'] LOOP
  EXECUTE format('ALTER TABLE current115_metadata_owner_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_metadata_owner_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_metadata_owner_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY scoped_owner_read ON current115_metadata_owner_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_limit_admin'' AND %s)',rel,scope);
  EXECUTE format('CREATE POLICY scoped_owner_insert ON current115_metadata_owner_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_limit_admin'' AND %s)',rel,scope);
 END LOOP;
END $policies$;
CREATE FUNCTION current115_metadata_owner_v1.immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'metadata owner decision immutable';END;$f$;
CREATE TRIGGER owner_decision_immutable BEFORE UPDATE OR DELETE ON current115_metadata_owner_v1.owner_decision FOR EACH ROW EXECUTE FUNCTION current115_metadata_owner_v1.immutable();
CREATE TRIGGER owner_revocation_immutable BEFORE UPDATE OR DELETE ON current115_metadata_owner_v1.revoked FOR EACH ROW EXECUTE FUNCTION current115_metadata_owner_v1.immutable();

-- Only the legitimate existing POLICY owner session may resolve its own scope.
-- This is PARTIAL owner consent only: launch/hold/current runtime, independent
-- metadata reviewer identity and native scratch approval need separate review.
CREATE FUNCTION current115_metadata_owner_v1.owner_scope(s text,k text,j text,expected_manifest text,proposed_reviewer text,proposed_broker text,expires timestamptz)
 RETURNS TABLE(t text,owner_actor text,operator_actor text,worker_actor text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE principal snapshot_v1.customer_strategy_principal%ROWTYPE;
 run snapshot_v1.customer_strategy_run%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;
 policy snapshot_v1.customer_strategy_run_policy%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM true
 OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true
 OR (s~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND k~'^[a-f0-9]{48}$' AND j~'^[a-f0-9]{48}$' AND expected_manifest~'^[a-f0-9]{64}$'
    AND proposed_reviewer~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND proposed_broker~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true
 OR expires IS NULL OR NOT isfinite(expires) OR expires<=clock_timestamp()
 OR j IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(k,'A01') THEN RETURN;END IF;
 SELECT * INTO principal FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN;END IF;
 PERFORM set_config('smarton.run_tenant',principal.tenant_id,true);PERFORM set_config('smarton.request_subject',s,true);
 -- Same independent START authority, active subject and tenant policy lock as
 -- canonical signed manifest approval. Never interpret a caller tenant GUC.
 SELECT * INTO run FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(principal.tenant_id,s,k);
 IF NOT FOUND OR run.policy_version IS NULL OR run.operator IN(principal.actor,s) OR principal.actor=s THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=principal.tenant_id AND x.duty='START' AND x.actor=run.operator AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=principal.tenant_id AND x.subject=run.operator AND x.member_role='customer_strategy_operator' AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=principal.tenant_id AND x.subject=s AND x.member_role='viewer' AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=principal.tenant_id AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||principal.tenant_id,0));
 IF snapshot_v1.customer_strategy_manifest_map_exact(principal.tenant_id,s,k) IS DISTINCT FROM true
 OR snapshot_v1.customer_strategy_run_open(principal.tenant_id,s,k) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(principal.tenant_id,s,k);
 IF NOT FOUND OR (m.owner_actor,m.operator_actor,m.policy_version) IS DISTINCT FROM (principal.actor,run.operator,run.policy_version)
 OR snapshot_v1.customer_strategy_manifest_valid(m.envelope,m.total_cap_micro) IS DISTINCT FROM true
 OR encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex') IS DISTINCT FROM expected_manifest
 OR (m.envelope->'A01'->>'provider',m.envelope->'A01'->>'model') IS DISTINCT FROM ('openai','gpt-approved-test')
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(principal.tenant_id,s,k)) THEN RETURN;END IF;
 SELECT * INTO policy FROM snapshot_v1.customer_strategy_run_policy x WHERE x.tenant_id=principal.tenant_id ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR policy.version<>run.policy_version THEN RETURN;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=principal.tenant_id ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(principal.tenant_id,s,j) FOR SHARE;
 IF NOT FOUND OR job.state<>'RUNNING' OR job.generation<>1 OR job.lease_owner IS NULL OR job.lease_until IS NULL
 OR expires>least(run.deadline,l.valid_until,q.expires_at,policy.valid_until,m.expires_at,job.lease_until)
 OR proposed_reviewer IN(s,principal.actor,run.operator,job.lease_owner,proposed_broker)
 OR proposed_broker IN(s,principal.actor,run.operator,job.lease_owner) THEN RETURN;END IF;
 RETURN QUERY SELECT principal.tenant_id::text,principal.actor::text,run.operator::text,job.lease_owner::text;
END;$f$;

CREATE FUNCTION current115_metadata_owner_v1.record_owner_decision(s text,k text,j text,intent_sha text,manifest_sha text,native_approval_sha text,scratch_sha text,proposed_reviewer text,proposed_broker text,expires timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE scope record; prior jsonb; name text;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM true
 OR (intent_sha~'^[a-f0-9]{64}$' AND native_approval_sha~'^[a-f0-9]{64}$' AND scratch_sha~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT jsonb_object_agg(guc,coalesce(current_setting(guc,true),'')) INTO prior
 FROM unnest(ARRAY['smarton.tenant','smarton.strategy_actor','smarton.run_tenant','smarton.request_subject','smarton.metadata_owner_tenant','smarton.metadata_owner_subject','smarton.metadata_owner_request']) guc;
 BEGIN
  SELECT * INTO scope FROM current115_metadata_owner_v1.owner_scope(s,k,j,manifest_sha,proposed_reviewer,proposed_broker,expires);
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata owner scope unavailable';END IF;
  PERFORM set_config('smarton.metadata_owner_tenant',scope.t,true);PERFORM set_config('smarton.metadata_owner_subject',s,true);PERFORM set_config('smarton.metadata_owner_request',k,true);
  INSERT INTO current115_metadata_owner_v1.owner_decision(tenant_id,subject,request_key,job_id,owner_actor,operator_actor,worker_actor,proposed_reviewer_actor,proposed_broker_actor,intent_sha,manifest_sha,prospective_native_approval_sha,prospective_scratch_sha,expires_at)
  VALUES(scope.t,s,k,j,scope.owner_actor,scope.operator_actor,scope.worker_actor,proposed_reviewer,proposed_broker,intent_sha,manifest_sha,native_approval_sha,scratch_sha,expires) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata owner decision already exists';END IF;
  FOR name IN SELECT jsonb_object_keys(prior) LOOP PERFORM set_config(name,prior->>name,true);END LOOP;
  RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;
 END;
END;$f$;

CREATE FUNCTION current115_metadata_owner_v1.revoke_owner_decision(s text,k text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE principal snapshot_v1.customer_strategy_principal%ROWTYPE;prior jsonb;name text;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM true
 OR (s~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND k~'^[a-f0-9]{48}$') IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT jsonb_object_agg(guc,coalesce(current_setting(guc,true),'')) INTO prior
 FROM unnest(ARRAY['smarton.tenant','smarton.strategy_actor','smarton.metadata_owner_tenant','smarton.metadata_owner_subject','smarton.metadata_owner_request']) guc;
 BEGIN
  SELECT * INTO principal FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RAISE EXCEPTION 'metadata owner scope unavailable';END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||principal.tenant_id,0));
  PERFORM set_config('smarton.metadata_owner_tenant',principal.tenant_id,true);PERFORM set_config('smarton.metadata_owner_subject',s,true);PERFORM set_config('smarton.metadata_owner_request',k,true);
  IF NOT EXISTS(SELECT FROM current115_metadata_owner_v1.owner_decision d WHERE (d.tenant_id,d.subject,d.request_key,d.owner_actor)=(principal.tenant_id,s,k,principal.actor))
  THEN RAISE EXCEPTION 'metadata owner scope unavailable';END IF;
  INSERT INTO current115_metadata_owner_v1.revoked(tenant_id,subject,request_key) VALUES(principal.tenant_id,s,k) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'metadata owner decision already revoked';END IF;
  FOR name IN SELECT jsonb_object_keys(prior) LOOP PERFORM set_config(name,prior->>name,true);END LOOP;
  RETURN true;
 EXCEPTION WHEN OTHERS THEN RETURN false;
 END;
END;$f$;

-- No grants; independent metadata-reviewer decision, current runtime authority
-- and epoch allocator/enrollment are deliberately absent. No historical body,
-- RLS, role, grant, broker or transport modification occurs.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA current115_metadata_owner_v1 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA current115_metadata_owner_v1 FROM PUBLIC;
DO $post$
BEGIN
 IF (SELECT count(*) FROM pg_proc p WHERE p.pronamespace='current115_metadata_owner_v1'::regnamespace)<>5
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   WHERE p.pronamespace='current115_metadata_owner_v1'::regnamespace AND a.grantee<>p.proowner)
 OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
   WHERE c.relnamespace='current115_metadata_owner_v1'::regnamespace AND c.relkind='r' AND a.grantee<>c.relowner)
 OR EXISTS(SELECT FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a
   WHERE n.nspname='current115_metadata_owner_v1' AND a.grantee<>n.nspowner)
 OR current115_metadata_owner_v1.enabled() IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'metadata owner proposal not dormant';END IF;
END $post$;
COMMIT;
