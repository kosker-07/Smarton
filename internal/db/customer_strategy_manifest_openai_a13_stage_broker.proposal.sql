-- Review-only A13 per-job metadata request/consume. No dispatch, key, wire, receipt, or UNKNOWN claims.
-- Independent broker login; canonical consume remains ungranted by default, only disposable review exercises explicit grant.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_a13_stage_transport_broker' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'A13 stage broker role prerequisites';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.a13_stage_launch_prereqs() IS DISTINCT FROM true OR snapshot_v1.manifest_a13_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_launch_prerequisites() IS DISTINCT FROM true OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.a13_stage_launch_prereqs()','c6acb668b53918ecdb0378f0893aa2bb7f4b21f9f8a532b70d3e0e081d3afdb6'),
 ('snapshot_v1.manifest_a13_runtime_pins()','2ca9d3410a7f8ea9fb5ca582f6588cdbc286feca4b8c7da9ac243b6cccd05d8d'),
 ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f'),
 ('snapshot_v1.manifest_a13_attempt_fence()','94548c110012ee97d92d3eff00b969876b64245c62f11ea06efa320aac7283a2'),
 ('snapshot_v1.attempt_current_row(text,text,text,text,bigint)','d3540784d99654df06997a7025dfb7045973b217f2a93c9622bc1b549ff6a0ff')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>5 THEN RAISE EXCEPTION 'A13 broker exact prior V6 stage launch';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a13_stage_broker_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL CHECK(epoch>0),
 stage text NOT NULL CHECK(stage='A13'),broker_login name NOT NULL CHECK(broker_login='customer_strategy_a13_stage_transport_broker'),broker_actor snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_launch_binding(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,broker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),CHECK(broker_actor<>subject));
CREATE TABLE snapshot_v1.manifest_a13_stage_broker_disabled(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 disabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_broker_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a13_stage_broker_request(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 broker_actor snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A13'),challenge_sha text NOT NULL UNIQUE CHECK(challenge_sha~'^[a-f0-9]{64}$'),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),worker_actor snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL CHECK(lease_generation=1),
 expires_at timestamptz NOT NULL,requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_broker_binding(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_launch_observed(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a13_stage_broker_consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 challenge_sha text NOT NULL CHECK(challenge_sha~'^[a-f0-9]{64}$'),attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a13_stage_broker_request(tenant_id,subject,job_id,epoch));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a13_stage_broker_binding','manifest_a13_stage_broker_disabled','manifest_a13_stage_broker_request','manifest_a13_stage_broker_consumed'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY a13_stage_broker_row_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_a13_stage_transport_broker'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a13_stage_broker_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY a13_stage_broker_binding_offline_read ON snapshot_v1.manifest_a13_stage_broker_binding FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner');
 FOREACH tab IN ARRAY ARRAY['manifest_a13_stage_broker_binding','manifest_a13_stage_broker_disabled'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_broker_offline_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a13_stage_broker_epoch'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a13_stage_broker_request'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_broker_metadata_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_a13_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a13_stage_broker_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY a13_stage_broker_consume_insert ON snapshot_v1.manifest_a13_stage_broker_consumed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a13_stage_broker_job',true) AND epoch::text=current_setting('smarton.a13_stage_broker_epoch',true));
 FOREACH tab IN ARRAY ARRAY['manifest_a13_stage_launch_binding','manifest_a13_stage_launch_approval','manifest_a13_stage_launch_revoked','manifest_a13_stage_launch_observed'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_broker_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a13_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a13_stage_broker_epoch'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_broker_manifest_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a13_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND request_key=current_setting(''smarton.a13_stage_broker_request'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a13_late_source','manifest_a13_late_source_revoked','customer_strategy_manifest_a13_plan'] LOOP
 EXECUTE format('CREATE POLICY a13_stage_broker_late_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a13_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a13_stage_broker_job'',true) AND request_key=current_setting(''smarton.a13_stage_broker_request'',true))',tab);
 END LOOP;
 CREATE POLICY a13_stage_broker_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_transport_broker','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a13_stage_broker_actor',true));
 CREATE POLICY a13_stage_broker_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a13_stage_transport_broker','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a13_stage_broker_actor',true)) WITH CHECK(false);
END $p$;
CREATE OR REPLACE FUNCTION snapshot_v1.a13_stage_launch_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_a13_stage_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a13_launch_plan(text,text,text,bigint)','d53e625910278840cee2c2a23fe0a54288d1e9f8867445b83f1aedf7c3621779',false,'v',false),
 ('snapshot_v1.a13_stage_launch_reviewer_acl()','1959dadb51c98bf09ef399c8a1935e59d16a00ea205a680e179a4184a245d959',false,'s',false),
 ('snapshot_v1.approve_stage_a13_launch(text,text,text,bigint,text,text,text,text,timestamptz)','a3111f3b6a8ab176476056485b6f2b167a46e3d683ffe2d59dd0725bda00020d',true,'v',true),
 ('snapshot_v1.revoke_stage_a13_launch(text,text,text,bigint)','e3c7ba5fdfb1128bf769cf8def3b496ad673ca2faf9d1faa509e49ecfe2d4df8',true,'v',true),
 ('snapshot_v1.observe_stage_a13_launch(text,text,text,text,bigint,text,text)','a1f6ff978f9f58c187396e7aecf4004981e54d5961c00d649f4a72f2de1438cf',false,'v',false)
 ) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=13 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd IN ('r','a'))
 AND (SELECT count(*)=4 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND p.polname='a13_stage_broker_exact_read' AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd='r')
 AND (SELECT count(*)=4 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND (SELECT count(*)=3 FROM pg_constraint x WHERE x.contype='u' AND x.conrelid IN ('snapshot_v1.manifest_a13_stage_launch_binding'::regclass,'snapshot_v1.manifest_a13_stage_launch_approval'::regclass,'snapshot_v1.manifest_a13_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='UNIQUE (tenant_id, subject, job_id)');
$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a13_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.a13_stage_launch_prereqs()') AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='f9f3af6bde6f540af10ad9007d5550b309486a3918bcd15158e98d1a2c675949' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND (SELECT count(*) FROM pg_policy x WHERE x.polrelid IN ('snapshot_v1.manifest_a13_late_source'::regclass,'snapshot_v1.manifest_a13_late_source_revoked'::regclass) AND x.polname='late_a13_runtime_read' AND x.polcmd='r' AND x.polpermissive AND x.polroles=ARRAY[to_regrole('snapshot_owner')::oid] AND x.polwithcheck IS NULL)=2 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a13_late_marker(text,text,text)') AND NOT p.prosecdef AND p.provolatile='i' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='5dbd7bfd3e78051c9d30ab1399b6adb35c477c7060a9fe6373c17c64b7709c22' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND count(*)=17 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a13_%' AND a.grantee<>x.proowner) OR (v.sig='snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_manifest_a13_owner')::oid)) OR (v.sig='snapshot_v1.revoke_manifest_a13_late_source(text,text,text)' AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid))))),false)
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
 ('snapshot_v1.manifest_a13_attempt_fence()','94548c110012ee97d92d3eff00b969876b64245c62f11ea06efa320aac7283a2',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
CREATE FUNCTION snapshot_v1.a13_stage_broker_disable_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'stage broker disable owner only' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_a13_stage_broker:'||NEW.tenant_id||':'||NEW.job_id,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_broker_disable_lock() FROM PUBLIC;
CREATE TRIGGER a13_stage_broker_disable_lock BEFORE INSERT ON snapshot_v1.manifest_a13_stage_broker_disabled FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a13_stage_broker_disable_lock();
CREATE FUNCTION snapshot_v1.a13_stage_broker_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a13_stage_transport_broker'
 AND EXISTS(SELECT FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a13_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_broker_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a13_stage_broker_metadata_authority(t text,s text,j text,ep bigint) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a13_stage_broker_binding%ROWTYPE;a snapshot_v1.manifest_a13_stage_launch_approval%ROWTYPE;o snapshot_v1.manifest_a13_stage_launch_observed%ROWTYPE;
 m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a13_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;w jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a13_stage_transport_broker','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a13_stage_broker_job',j,true);PERFORM set_config('smarton.a13_stage_broker_epoch',ep::text,true);
 PERFORM set_config('smarton.a13_stage_launch_job',j,true);PERFORM set_config('smarton.a13_stage_launch_epoch',ep::text,true);PERFORM set_config('smarton.late_a13_job',j,true);PERFORM set_config('smarton.manifest_a13_runtime_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a13_stage_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A13');
 IF NOT FOUND OR session_user='customer_strategy_a13_stage_transport_broker' AND b.broker_login<>session_user OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_stage_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a13_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A13');
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_a13_stage_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.attempt_id,x.request_sha,x.payload_sha,x.source_sha)=(t,s,j,ep,a.attempt_id,a.request_sha,a.payload_sha,a.source_sha);
 IF NOT FOUND OR NOT EXISTS(SELECT FROM snapshot_v1.manifest_a13_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.request_key,x.stage,x.reviewer_actor,x.reviewer_login,x.lease_generation)=(t,s,j,ep,a.request_key,'A13',a.reviewer_actor,'customer_strategy_a13_stage_launch_reviewer',a.lease_generation)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a13_stage_broker_request',a.request_key,true);PERFORM set_config('smarton.a13_stage_launch_request',a.request_key,true);PERFORM set_config('smarton.manifest_a13_runtime_plan',a.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(a.request_key,'A13') IS DISTINCT FROM j OR b.broker_actor IN (s,m.owner_actor,m.operator_actor,a.reviewer_actor,a.worker_actor)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A13';
 IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a13_late_marker(t,s,a.request_key) OR (w->>'provider',w->>'model',w->>'config_sha',w->>'credential_ref',(w->>'credential_generation')::bigint) IS DISTINCT FROM (a.provider,a.model,a.configuration_sha,a.credential_ref,a.credential_generation) OR a.cap_micro>(w->>'cap_micro')::bigint THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.manifest_a13_late_source x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.owner_actor,x.execution_plan_sha,x.source_sha)=(t,s,j,a.request_key,m.owner_actor,a.plan_sha,a.source_sha);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_late_source_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,a.request_key)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.execution_plan_sha)=(t,s,j,a.request_key,a.plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') OR (p.execution_plan->'provider'->>'request_sha256',p.execution_plan->'provider'->>'payload_sha256') IS DISTINCT FROM (a.request_sha,a.payload_sha) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a13_stage_broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a13_stage_broker_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('broker_actor',b.broker_actor,'launch_sha',encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'plan_sha',a.plan_sha,'source_sha',a.source_sha,'request_sha',a.request_sha,'payload_sha',a.payload_sha,'attempt_id',a.attempt_id,'worker_actor',a.worker_actor,'generation',a.lease_generation,'expires_at',floor(extract(epoch FROM least(a.expires_at,m.expires_at)))::bigint);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_broker_metadata_authority(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.request_stage_a13_broker(t text,s text,j text,ep bigint,expected_launch text,expected_plan text,expected_source text,expected_request text,expected_payload text,challenge_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;
BEGIN
 IF NOT snapshot_v1.a13_stage_broker_acl() OR snapshot_v1.a13_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 OR challenge_sha IS NULL OR challenge_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a13_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 q:=snapshot_v1.a13_stage_broker_metadata_authority(t,s,j,ep);
 IF q IS NULL OR (expected_launch,expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha') OR expires>to_timestamp((q->>'expires_at')::bigint) OR expires<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a13_stage_broker_request(tenant_id,subject,job_id,epoch,broker_actor,stage,challenge_sha,launch_sha,plan_sha,source_sha,request_sha,payload_sha,attempt_id,worker_actor,lease_generation,expires_at)
 VALUES(t,s,j,ep,q->>'broker_actor','A13',challenge_sha,expected_launch,expected_plan,expected_source,expected_request,expected_payload,q->>'attempt_id',q->>'worker_actor',(q->>'generation')::bigint,expires) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_stage_a13_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.consume_stage_a13_broker(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;r snapshot_v1.manifest_a13_stage_broker_request%ROWTYPE;a snapshot_v1.manifest_a13_stage_launch_approval%ROWTYPE;p jsonb;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.a13_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR g IS DISTINCT FROM 1::bigint OR expected_epoch IS NULL OR expected_epoch<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a13_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');q:=snapshot_v1.a13_stage_broker_metadata_authority(t,s,j,expected_epoch);
 IF q IS NULL OR (q->>'worker_actor',(q->>'generation')::bigint) IS DISTINCT FROM (worker,g) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_a13_stage_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.stage)=(t,s,j,expected_epoch,h,'A13');
 IF NOT FOUND OR (r.broker_actor,r.launch_sha,r.plan_sha,r.source_sha,r.request_sha,r.payload_sha,r.attempt_id,r.worker_actor,r.lease_generation) IS DISTINCT FROM (q->>'broker_actor',q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha',q->>'attempt_id',worker,g)
 OR r.expires_at<=clock_timestamp() OR r.expires_at>to_timestamp((q->>'expires_at')::bigint) OR EXISTS(SELECT FROM snapshot_v1.manifest_a13_stage_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a13_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a13_launch_plan(t,s,j,expected_epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR snapshot_v1.manifest_a13_runtime_current(t,s,j,worker,g,r.request_sha) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.attempt_current_row(t,s,j,worker,g)) OR r.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a13_stage_broker_consumed(tenant_id,subject,job_id,epoch,challenge_sha,attempt_id) VALUES(t,s,j,expected_epoch,h,r.attempt_id) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_stage_a13_broker(text,text,text,text,bigint,bigint,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a13_stage_transport_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_stage_a13_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) TO customer_strategy_a13_stage_transport_broker;
CREATE FUNCTION snapshot_v1.a13_stage_broker_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_a13_stage_broker_binding','manifest_a13_stage_broker_disabled','manifest_a13_stage_broker_request','manifest_a13_stage_broker_consumed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'a13_stage_broker_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_broker_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a13_stage_broker_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.a13_stage_launch_prereqs() IS TRUE AND snapshot_v1.broker_metadata_prerequisites() IS TRUE AND snapshot_v1.broker_wire_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE AND snapshot_v1.manifest_transport_catalog() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND (v.grant_role<>'customer_strategy_a13_stage_transport_broker' OR has_function_privilege('customer_strategy_a13_stage_transport_broker',p.oid,'EXECUTE'))),false)
 FROM (VALUES
 ('snapshot_v1.a13_stage_broker_disable_lock()','1612b98925c8084abfdc6f4c02380f1fcd71648f05ef8df5b375b13d519726c7',true,'v','none'),
 ('snapshot_v1.a13_stage_broker_acl()','fa5ed684c3db051fce7dc4b07f2e44991d756830b00d9fabd57d2c3b238f3a17',false,'s','none'),
 ('snapshot_v1.a13_stage_broker_metadata_authority(text,text,text,bigint)','21147a74d63276e9241184112082e0174eb48131ca3100f469ccd4eabd177881',false,'v','none'),
 ('snapshot_v1.request_stage_a13_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','e45a09df23c9b258a64c4996d25d3b6c8978f1ea836d64221eb88b0c00d93cdc',true,'v','customer_strategy_a13_stage_transport_broker'),
 ('snapshot_v1.consume_stage_a13_broker(text,text,text,text,bigint,bigint,bytea)','53cd72a86eb4270725ebd4017d2265e0dbce10ff7cefe7cc797c7062c4c0164c',true,'v','role_attempt_runtime'),
 ('snapshot_v1.a13_stage_broker_catalog_fingerprint()','770befc4b43a4cf4b4b6516d2c03025b20d344b11a4623d81c6cc0e7c586ae1f',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a13_stage_broker_binding'::regclass,'snapshot_v1.manifest_a13_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a13_stage_broker_request'::regclass,'snapshot_v1.manifest_a13_stage_broker_consumed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=4 FROM pg_constraint c WHERE c.contype='p' AND c.conrelid IN ('snapshot_v1.manifest_a13_stage_broker_binding'::regclass,'snapshot_v1.manifest_a13_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a13_stage_broker_request'::regclass,'snapshot_v1.manifest_a13_stage_broker_consumed'::regclass) AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_a13_stage_broker_disabled'::regclass AND t.tgname='a13_stage_broker_disable_lock' AND t.tgfoid=to_regprocedure('snapshot_v1.a13_stage_broker_disable_lock()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0)
 AND snapshot_v1.a13_stage_broker_catalog_fingerprint() IS NOT DISTINCT FROM 'fcd7259607c119d9dcd50330d8286e84496cb2333b6f0a9b65d8a2ef547bc064';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a13_stage_broker_prereqs() FROM PUBLIC;
DO $post$ BEGIN IF snapshot_v1.a13_stage_broker_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A13 broker exact review prerequisites fingerprint=%',snapshot_v1.a13_stage_broker_catalog_fingerprint();END IF;END $post$;

COMMIT;
