-- Independent launch observation only. NOT a provider permit; existing deny pins/triggers unchanged.
BEGIN;
DO $p$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='customer_strategy_launch_reviewer' AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'launch reviewer prerequisites';END IF;END $p$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.manifest_launch_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 AND snapshot_v1.manifest_transport_catalog()
 AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams()
 AND snapshot_v1.manifest_a02_runtime_pins() AND snapshot_v1.manifest_a02_runtime_seams()
 AND snapshot_v1.manifest_a13_runtime_pins() AND snapshot_v1.manifest_a13_runtime_seams()
 AND snapshot_v1.manifest_a14_derivation_pins() AND snapshot_v1.manifest_a14_derivation_seams()
 FROM (VALUES ('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','7d318ab7772efac05c114519ecba311cf7e0ff6fd8a013f7cfd47c993eac51f2',false,'v'),
('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','052f90acb853f570b445b6349ccf6ad8f3a481adcd079fa712f3b042f08ca9f4',false,'v'),
('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','3eb4d7c52c6a966f3494f7c2d40e4c3b23821e9a5efa3b2b073ccf0a2324ed9b',false,'v'),
('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','56802b470beb1b59cd0ef1f82f7631356cbc6e94674c790bd44b891acc7cd534',false,'v'),
('snapshot_v1.manifest_transport_catalog()','5004cd6a3bf8e71f28b0744770d6dea706d9bf922ca50c9d64afb5c48a275a10',false,'s'),
('snapshot_v1.manifest_transport_deny()','80ce149d30950931f4353fcee04f1aa0c49def5e7448abcb7d56fd0b43623e3d',true,'v')) v(sig,digest,definer,volatility) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_launch_prerequisites() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_launch_prerequisites() THEN RAISE EXCEPTION 'launch exact existing runtime/deny prerequisites differ';END IF;END $p$;
CREATE TABLE snapshot_v1.manifest_launch_binding(
 reviewer_login name PRIMARY KEY CHECK(reviewer_login='customer_strategy_launch_reviewer'),tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14')),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.manifest_launch_approval(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14')),
 reviewer_actor snapshot_v1.label NOT NULL,plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),
 credential_ref text NOT NULL,credential_generation bigint NOT NULL CHECK(credential_generation>0),provider text NOT NULL CHECK(provider='deepseek'),model text NOT NULL CHECK(model='deepseek-flash'),cap_micro bigint NOT NULL CHECK(cap_micro>0),
 expires_at timestamptz NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key));
CREATE TABLE snapshot_v1.manifest_launch_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_launch_approval(tenant_id,subject,job_id));
-- Observation is never a send/credential permit, and is durably single-use.
CREATE TABLE snapshot_v1.manifest_launch_observed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),request_sha text NOT NULL,payload_sha text NOT NULL,observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_launch_approval(tenant_id,subject,job_id));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_launch_binding','manifest_launch_approval','manifest_launch_revoked','manifest_launch_observed'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 END LOOP;
 CREATE POLICY launch_binding_read ON snapshot_v1.manifest_launch_binding FOR SELECT TO snapshot_owner USING(session_user=reviewer_login OR session_user='snapshot_owner' OR (session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.launch_job',true)));
 CREATE POLICY launch_binding_insert ON snapshot_v1.manifest_launch_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true));
 FOREACH tab IN ARRAY ARRAY['manifest_launch_approval','manifest_launch_revoked','manifest_launch_observed'] LOOP
 EXECUTE format('CREATE POLICY launch_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_launch_reviewer'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.launch_job'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_launch_approval','manifest_launch_revoked'] LOOP
 EXECUTE format('CREATE POLICY launch_exact_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_launch_reviewer'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY launch_observe_insert ON snapshot_v1.manifest_launch_observed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.launch_job',true));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_a01_prepared','customer_strategy_manifest_a02_plan','customer_strategy_manifest_a13_plan','customer_strategy_manifest_a14_plan'] LOOP
 EXECUTE format('CREATE POLICY launch_plan_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_launch_reviewer'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.launch_job'',true))',tab);
 END LOOP;
 CREATE POLICY launch_manifest_exact_read ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND request_key=current_setting('smarton.launch_request',true));
 CREATE POLICY launch_actor_exact_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.launch_actor',true));
 CREATE POLICY launch_actor_exact_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_launch_reviewer','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.launch_actor',true)) WITH CHECK(false);
END $p$;
CREATE FUNCTION snapshot_v1.manifest_launch_plan(t text,s text,j text,st text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p record;m snapshot_v1.customer_strategy_manifest%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;w jsonb;v jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_launch_reviewer','role_attempt_runtime') OR st NOT IN ('A01','A02','A13','A14') THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.launch_job',j,true);
 CASE st
 WHEN 'A01' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 WHEN 'A02' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 WHEN 'A13' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 WHEN 'A14' THEN SELECT request_key,execution_plan_sha,execution_plan INTO p FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 END CASE;
 IF p.request_key IS NULL THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.launch_request',p.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,p.request_key);
 IF NOT FOUND OR snapshot_v1.customer_strategy_stage_key(p.request_key,st)<>j THEN RETURN NULL;END IF;
 w:=m.envelope->st;g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');v:=p.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.model,g.active,g.fixture_only) IS DISTINCT FROM (t,s,j,st,'deepseek-flash'::text,true,false) OR w->>'provider'<>'deepseek' OR g.reserved_microusd>(w->>'cap_micro')::bigint OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') THEN RETURN NULL;END IF;
 IF st='A01' AND p.execution_plan_sha IS DISTINCT FROM w->>'execution_plan_sha' THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('request_key',p.request_key,'plan_sha',p.execution_plan_sha,'source_sha',w->>'source_version_sha','request_sha',v->>'request_sha256','payload_sha',v->>'payload_sha256','configuration_sha',w->>'config_sha','credential_ref',w->>'credential_ref','credential_generation',(w->>'credential_generation')::bigint,'provider',w->>'provider','model',g.model,'cap_micro',g.reserved_microusd,'owner_actor',m.owner_actor,'operator_actor',m.operator_actor,'worker_actor',g.worker_actor,'lease_until',g.lease_until,'generation',g.lease_generation);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_launch_plan(text,text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_launch_reviewer_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_launch_reviewer' AND EXISTS(SELECT 1 FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)'),to_regprocedure('snapshot_v1.revoke_manifest_launch()')))
 AND NOT EXISTS(SELECT 1 FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_launch_reviewer_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.approve_manifest_launch(expected_plan text,expected_request text,expected_payload text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_launch_binding%ROWTYPE;p jsonb;
BEGIN
 IF NOT snapshot_v1.manifest_launch_reviewer_acl() OR NOT snapshot_v1.manifest_launch_prerequisites() OR NOT snapshot_v1.recovery_is_open() OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_launch_binding x WHERE x.reviewer_login=session_user;IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.manifest_launch_plan(b.tenant_id,b.subject,b.job_id,b.stage);
 IF p IS NULL OR (expected_plan,expected_request,expected_payload) IS DISTINCT FROM (p->>'plan_sha',p->>'request_sha',p->>'payload_sha') OR expires>to_timestamp((p->>'lease_until')::bigint) OR b.reviewer_actor IN (b.subject,p->>'owner_actor',p->>'operator_actor',p->>'worker_actor') THEN RETURN false;END IF;
 PERFORM set_config('smarton.launch_actor',b.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(b.tenant_id,b.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE;IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_launch_approval VALUES(b.tenant_id,b.subject,b.job_id,p->>'request_key',b.stage,b.reviewer_actor,p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,expires,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_manifest_launch(text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.revoke_manifest_launch() RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_launch_binding%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.manifest_launch_reviewer_acl() THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_launch_binding x WHERE x.reviewer_login=session_user;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',b.tenant_id,true);PERFORM set_config('smarton.request_subject',b.subject,true);PERFORM set_config('smarton.launch_job',b.job_id,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_launch:'||b.tenant_id||':'||b.job_id,0));
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_approval a WHERE (a.tenant_id,a.subject,a.job_id,a.reviewer_actor)=(b.tenant_id,b.subject,b.job_id,b.reviewer_actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_launch_revoked(tenant_id,subject,job_id) VALUES(b.tenant_id,b.subject,b.job_id) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_manifest_launch() FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_launch_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_launch(text,text,text,timestamptz),snapshot_v1.revoke_manifest_launch() TO customer_strategy_launch_reviewer;
CREATE FUNCTION snapshot_v1.manifest_launch_observe_presend() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.manifest_launch_approval%ROWTYPE;p jsonb;ok boolean;
BEGIN
 IF session_user<>'role_attempt_runtime' OR NEW.state<>'PRESEND' OR OLD.state='PRESEND' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);PERFORM set_config('smarton.launch_job',NEW.job_id,true);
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
 WHEN 'A14' THEN ok:=snapshot_v1.manifest_a14_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256);
 END CASE;
 IF ok IS DISTINCT FROM true THEN RAISE EXCEPTION 'launch stage current authority denied' USING ERRCODE='42501';END IF;
 INSERT INTO snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id,attempt_id,request_sha,payload_sha) VALUES(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.attempt_id,a.request_sha,a.payload_sha) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE EXCEPTION 'launch observation already used' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_launch_observe_presend() FROM PUBLIC;
CREATE TRIGGER zz_manifest_launch_observe_presend AFTER UPDATE OF state ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_launch_observe_presend();
COMMIT;
