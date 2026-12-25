-- Isolated proposal. An envelope admission receipt is NOT a provider permit or source approval.
-- Installer must create dedicated customer_strategy_manifest_gate login offline. No provider/issuer grants.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='customer_strategy_manifest_gate' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'manifest gate prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.customer_strategy_manifest(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,operator_actor snapshot_v1.label NOT NULL,run_policy_version int NOT NULL,limit_version int NOT NULL,
 expires_at timestamptz NOT NULL,total_cap_micro bigint NOT NULL CHECK(total_cap_micro BETWEEN 1 AND 100000000),
 envelope jsonb NOT NULL,approved_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,request_key), FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_run(tenant_id,subject,request_key),
 CHECK(owner_actor<>operator_actor AND owner_actor<>subject AND operator_actor<>subject),
 CHECK(expires_at>approved_at));
-- One dedicated login, independently bound offline, to one exact run for its lifetime. No runtime rebind.
CREATE TABLE snapshot_v1.customer_strategy_manifest_gate_binding(
 gate_login name PRIMARY KEY CHECK(gate_login='customer_strategy_manifest_gate'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key));
ALTER TABLE snapshot_v1.customer_strategy_manifest_gate_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_manifest_gate_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_manifest_gate_binding FROM PUBLIC;
CREATE POLICY manifest_gate_bound_login ON snapshot_v1.customer_strategy_manifest_gate_binding FOR SELECT TO snapshot_owner
 USING(session_user=gate_login OR session_user='snapshot_owner');
CREATE POLICY manifest_gate_offline_bind ON snapshot_v1.customer_strategy_manifest_gate_binding FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE TABLE snapshot_v1.customer_strategy_manifest_used(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14','GM')),
 admitted_at timestamptz NOT NULL,cap_micro bigint NOT NULL CHECK(cap_micro>0),
 PRIMARY KEY(tenant_id,subject,request_key,stage),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key));
CREATE TABLE snapshot_v1.customer_strategy_manifest_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL, PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key));
DO $rls$ DECLARE tab text; p constant text:='tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''')'; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_used','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY manifest_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_limit_admin'',''customer_strategy_manifest_gate'') AND %s)',tab,p);
 END LOOP;
 EXECUTE format('CREATE POLICY manifest_insert ON snapshot_v1.customer_strategy_manifest FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_limit_admin'' AND %s)',p);
 EXECUTE format('CREATE POLICY manifest_use ON snapshot_v1.customer_strategy_manifest_used FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_manifest_gate'' AND %s)',p);
 EXECUTE format('CREATE POLICY manifest_revoke ON snapshot_v1.customer_strategy_manifest_revoked FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_limit_admin'' AND %s)',p);
 -- Internal owner-definer paths only; no direct SELECT or UPDATE granted to the new login.
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','customer_strategy_limit','queue_job'] LOOP
 EXECUTE format('CREATE POLICY manifest_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_limit_admin'',''customer_strategy_manifest_gate'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_api_vault','deepseek_vault'] LOOP
 EXECUTE format('CREATE POLICY manifest_current_key ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_manifest_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 EXECUTE format('CREATE POLICY manifest_current_key_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user=''customer_strategy_manifest_gate'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job'] LOOP
 EXECUTE format('CREATE POLICY manifest_scope_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN (''customer_strategy_limit_admin'',''customer_strategy_manifest_gate'') AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
END $rls$;
-- Validate a fixed five-stage envelope. Each descriptor commits exact provider/model/config/key reference/generation/source hash/purpose/cap.
CREATE FUNCTION snapshot_v1.customer_strategy_manifest_valid(e jsonb,cap bigint) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE stage text;v jsonb;total numeric:=0;
BEGIN
 IF e IS NULL OR jsonb_typeof(e)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(e))<>5 OR cap IS NULL OR cap NOT BETWEEN 1 AND 100000000 THEN RETURN false; END IF;
 FOREACH stage IN ARRAY ARRAY['A01','A02','A13','A14','GM'] LOOP
 v:=e->stage;
 IF v IS NULL OR jsonb_typeof(v)<>'object' OR ((SELECT count(*) FROM jsonb_object_keys(v))<>8 AND NOT(stage='A01' AND (SELECT count(*) FROM jsonb_object_keys(v))=9 AND coalesce(v->>'execution_plan_sha','')~'^[a-f0-9]{64}(v ?& ARRAY['provider','model','config_sha','credential_ref','credential_generation','source_version_sha','purpose','cap_micro'])
 OR v->>'provider' NOT IN ('openai','deepseek') OR coalesce(v->>'model','') !~ '^[A-Za-z0-9_.-]{1,128}$' OR coalesce(v->>'config_sha','') !~ '^[a-f0-9]{64}$'
 OR coalesce(v->>'credential_ref','') !~ '^[A-Za-z0-9_-]{1,128}$' OR coalesce(v->>'source_version_sha','') !~ '^[a-f0-9]{64}$'
 OR v->>'purpose' IS DISTINCT FROM ('strategy-draft:'||stage) OR jsonb_typeof(v->'credential_generation')<>'number' OR coalesce(v->>'credential_generation','') !~ '^[1-9][0-9]{0,14}$'
 OR jsonb_typeof(v->'cap_micro')<>'number' OR coalesce(v->>'cap_micro','') !~ '^[1-9][0-9]{0,7}$' THEN RETURN false;END IF;
 IF v->>'provider' IS NULL OR v->>'model' IS NULL THEN RETURN false;END IF;
 total:=total+(v->>'cap_micro')::numeric;
 END LOOP;
 RETURN total<=cap;
END;$f$;
-- Exact five stage mappings and corresponding queue rows, including GM, must already exist.
CREATE FUNCTION snapshot_v1.customer_strategy_manifest_map_exact(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND count(DISTINCT x.stage)=5 AND coalesce(bool_and(x.job_key=snapshot_v1.customer_strategy_stage_key(k,x.stage)),false)
 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_manifest_map_exact(text,text,text) FROM PUBLIC;
-- One approved envelope per independent operator-started run. The owner's identity comes from existing offline enrollment.
CREATE FUNCTION snapshot_v1.approve_customer_strategy_manifest(s text,k text,expires timestamptz,cap bigint,e jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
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
END;$f$;
CREATE FUNCTION snapshot_v1.revoke_customer_strategy_manifest(s text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('POLICY'); IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',p.tenant_id,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||p.tenant_id,0));
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(p.tenant_id,s,k) AND m.owner_actor=p.actor) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_revoked VALUES(p.tenant_id,s,k,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
-- Caller receives only one admission receipt. The witness is compared exactly, NOT a claim that those source/credential rows are current.
-- A future derivation transaction must independently resolve all actual existing consent, hold, provider and rotation authorities; no grant is created here.
CREATE FUNCTION snapshot_v1.admit_customer_strategy_manifest_stage(t text,s text,k text,j text,stage_value text,witness jsonb,cap bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE bound snapshot_v1.customer_strategy_manifest_gate_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;stage_cap bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR stage_value IS NULL OR witness IS NULL OR cap IS NULL OR cap<=0 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=session_user AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolinherit OR p.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=p.oid OR am.roleid=p.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
 AND NOT(p.oid=ANY(array_remove(ARRAY[to_regprocedure('snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)')::oid,to_regprocedure('snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb)')::oid,to_regprocedure('snapshot_v1.derive_manifest_a01(text,text,text,text,jsonb,jsonb)')::oid],NULL))) AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
 AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 -- Bind before any lookup based on caller-supplied tenant/run. Rebinding requires a different reviewed design.
 SELECT * INTO bound FROM snapshot_v1.customer_strategy_manifest_gate_binding b WHERE b.gate_login=session_user;
 IF NOT FOUND OR (bound.tenant_id,bound.subject,bound.request_key) IS DISTINCT FROM (t,s,k) THEN RETURN false; END IF;
 PERFORM set_config('smarton.run_tenant',bound.tenant_id,true);PERFORM set_config('smarton.request_subject',bound.subject,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.envelope->stage_value IS DISTINCT FROM witness THEN RETURN false;END IF;
 -- Lock current independent principals and memberships before common tenant lock.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=t AND p.active AND ((p.duty='POLICY' AND p.actor=m.owner_actor) OR (p.duty='START' AND p.actor=m.operator_actor)) ORDER BY p.duty FOR SHARE;
 IF NOT FOUND OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=t AND p.active AND ((p.duty='POLICY' AND p.actor=m.owner_actor) OR (p.duty='START' AND p.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE;
 IF NOT FOUND OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')))<>3 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(q.expires_at,l.valid_until,m.expires_at)<=clock_timestamp() OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN false;END IF;
 IF NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,stage_value)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job b ON (b.tenant_id,b.subject,b.request_key)=(a.tenant_id,a.subject,a.job_key) WHERE (a.tenant_id,a.subject,a.request_key)=(t,s,k) AND b.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 -- For future downstream derivation, existing independently accepted predecessors remain mandatory.
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job b ON (b.tenant_id,b.subject,b.request_key)=(a.tenant_id,a.subject,a.job_key) WHERE (a.tenant_id,a.subject,a.request_key)=(t,s,k) AND ((stage_value='A02' AND a.stage='A01') OR (stage_value='A14' AND a.stage='A13') OR (stage_value='GM' AND a.stage<>'GM')) AND b.state='ACCEPTED') <> (CASE stage_value WHEN 'A02' THEN 1 WHEN 'A14' THEN 1 WHEN 'GM' THEN 4 ELSE 0 END) THEN RETURN false;END IF;
 -- Current credential identity only; no ciphertext is selected or exposed.
 IF witness->>'provider'='deepseek' THEN
  PERFORM 1 FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=t AND v.active AND v.key_ref=witness->>'credential_ref' AND v.generation=(witness->>'credential_generation')::bigint FOR SHARE;
 ELSE
  PERFORM 1 FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t AND v.key_ref=witness->>'credential_ref' AND v.generation=(witness->>'credential_generation')::bigint FOR SHARE;
 END IF;
 IF NOT FOUND THEN RETURN false;END IF;
 stage_cap:=(witness->>'cap_micro')::bigint;
 IF cap>stage_cap OR cap+coalesce((SELECT sum(x.cap_micro) FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)),0)>m.total_cap_micro THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_used VALUES(t,s,k,stage_value,clock_timestamp(),cap) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint),snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb),snapshot_v1.revoke_customer_strategy_manifest(text,text),snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb),snapshot_v1.revoke_customer_strategy_manifest(text,text) TO customer_strategy_limit_admin;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_manifest_gate;
GRANT EXECUTE ON FUNCTION snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint) TO customer_strategy_manifest_gate;
COMMIT;
)) OR NOT(v ?& ARRAY['provider','model','config_sha','credential_ref','credential_generation','source_version_sha','purpose','cap_micro'])
 OR v->>'provider' NOT IN ('openai','deepseek') OR coalesce(v->>'model','') !~ '^[A-Za-z0-9_.-]{1,128}$' OR coalesce(v->>'config_sha','') !~ '^[a-f0-9]{64}$'
 OR coalesce(v->>'credential_ref','') !~ '^[A-Za-z0-9_-]{1,128}$' OR coalesce(v->>'source_version_sha','') !~ '^[a-f0-9]{64}$'
 OR v->>'purpose' IS DISTINCT FROM ('strategy-draft:'||stage) OR jsonb_typeof(v->'credential_generation')<>'number' OR coalesce(v->>'credential_generation','') !~ '^[1-9][0-9]{0,14}$'
 OR jsonb_typeof(v->'cap_micro')<>'number' OR coalesce(v->>'cap_micro','') !~ '^[1-9][0-9]{0,7}$' THEN RETURN false;END IF;
 IF v->>'provider' IS NULL OR v->>'model' IS NULL THEN RETURN false;END IF;
 total:=total+(v->>'cap_micro')::numeric;
 END LOOP;
 RETURN total<=cap;
END;$f$;
-- Exact five stage mappings and corresponding queue rows, including GM, must already exist.
CREATE FUNCTION snapshot_v1.customer_strategy_manifest_map_exact(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=5 AND count(DISTINCT x.stage)=5 AND coalesce(bool_and(x.job_key=snapshot_v1.customer_strategy_stage_key(k,x.stage)),false)
 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_manifest_map_exact(text,text,text) FROM PUBLIC;
-- One approved envelope per independent operator-started run. The owner's identity comes from existing offline enrollment.
CREATE FUNCTION snapshot_v1.approve_customer_strategy_manifest(s text,k text,expires timestamptz,cap bigint,e jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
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
END;$f$;
CREATE FUNCTION snapshot_v1.revoke_customer_strategy_manifest(s text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('POLICY'); IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',p.tenant_id,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||p.tenant_id,0));
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(p.tenant_id,s,k) AND m.owner_actor=p.actor) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_revoked VALUES(p.tenant_id,s,k,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
-- Caller receives only one admission receipt. The witness is compared exactly, NOT a claim that those source/credential rows are current.
-- A future derivation transaction must independently resolve all actual existing consent, hold, provider and rotation authorities; no grant is created here.
CREATE FUNCTION snapshot_v1.admit_customer_strategy_manifest_stage(t text,s text,k text,j text,stage_value text,witness jsonb,cap bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE bound snapshot_v1.customer_strategy_manifest_gate_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;stage_cap bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR stage_value IS NULL OR witness IS NULL OR cap IS NULL OR cap<=0 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=session_user AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolinherit OR p.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=p.oid OR am.roleid=p.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
 AND p.oid<>to_regprocedure('snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)')::oid AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
 AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 -- Bind before any lookup based on caller-supplied tenant/run. Rebinding requires a different reviewed design.
 SELECT * INTO bound FROM snapshot_v1.customer_strategy_manifest_gate_binding b WHERE b.gate_login=session_user;
 IF NOT FOUND OR (bound.tenant_id,bound.subject,bound.request_key) IS DISTINCT FROM (t,s,k) THEN RETURN false; END IF;
 PERFORM set_config('smarton.run_tenant',bound.tenant_id,true);PERFORM set_config('smarton.request_subject',bound.subject,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.envelope->stage_value IS DISTINCT FROM witness THEN RETURN false;END IF;
 -- Lock current independent principals and memberships before common tenant lock.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=t AND p.active AND ((p.duty='POLICY' AND p.actor=m.owner_actor) OR (p.duty='START' AND p.actor=m.operator_actor)) ORDER BY p.duty FOR SHARE;
 IF NOT FOUND OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=t AND p.active AND ((p.duty='POLICY' AND p.actor=m.owner_actor) OR (p.duty='START' AND p.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE;
 IF NOT FOUND OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')))<>3 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(q.expires_at,l.valid_until,m.expires_at)<=clock_timestamp() OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN false;END IF;
 IF NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,stage_value)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job b ON (b.tenant_id,b.subject,b.request_key)=(a.tenant_id,a.subject,a.job_key) WHERE (a.tenant_id,a.subject,a.request_key)=(t,s,k) AND b.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 -- For future downstream derivation, existing independently accepted predecessors remain mandatory.
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job b ON (b.tenant_id,b.subject,b.request_key)=(a.tenant_id,a.subject,a.job_key) WHERE (a.tenant_id,a.subject,a.request_key)=(t,s,k) AND ((stage_value='A02' AND a.stage='A01') OR (stage_value='A14' AND a.stage='A13') OR (stage_value='GM' AND a.stage<>'GM')) AND b.state='ACCEPTED') <> (CASE stage_value WHEN 'A02' THEN 1 WHEN 'A14' THEN 1 WHEN 'GM' THEN 4 ELSE 0 END) THEN RETURN false;END IF;
 -- Current credential identity only; no ciphertext is selected or exposed.
 IF witness->>'provider'='deepseek' THEN
  PERFORM 1 FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=t AND v.key_ref=witness->>'credential_ref' AND v.generation=(witness->>'credential_generation')::bigint FOR SHARE;
 ELSE
  PERFORM 1 FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t AND v.key_ref=witness->>'credential_ref' AND v.generation=(witness->>'credential_generation')::bigint FOR SHARE;
 END IF;
 IF NOT FOUND THEN RETURN false;END IF;
 stage_cap:=(witness->>'cap_micro')::bigint;
 IF cap>stage_cap OR cap+coalesce((SELECT sum(x.cap_micro) FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)),0)>m.total_cap_micro THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_manifest_used VALUES(t,s,k,stage_value,clock_timestamp(),cap) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint),snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb),snapshot_v1.revoke_customer_strategy_manifest(text,text),snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb),snapshot_v1.revoke_customer_strategy_manifest(text,text) TO customer_strategy_limit_admin;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_manifest_gate;
GRANT EXECUTE ON FUNCTION snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint) TO customer_strategy_manifest_gate;
COMMIT;
