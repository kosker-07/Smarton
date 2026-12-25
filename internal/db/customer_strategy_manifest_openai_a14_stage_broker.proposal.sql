-- Review-only A14 per-job metadata request/consume. No dispatch, key, wire, receipt, or UNKNOWN claims.
-- Independent broker login; canonical consume remains ungranted by default, only disposable review exercises explicit grant.
BEGIN;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_a14_stage_transport_broker' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'A14 stage broker role prerequisites';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF NOT snapshot_v1.a14_stage_launch_prereqs() OR NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.stage_a13_wire_prereqs() OR NOT snapshot_v1.managed_a13_response_prereqs()
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.a14_stage_launch_prereqs()','bb70572c6f9e7cf936bb4ba2e129059ab88add543e3c25b1a8a108d8090e7c9e'),
 ('snapshot_v1.manifest_a14_derivation_pins()','48b38e275b9d92c4b30befcf588bb42874f206420d27a638e918bb86620be076'),
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df'),
 ('snapshot_v1.manifest_a14_attempt_fence()','eb12c8cfa13760336c3f84ee5169430638f5e2aea9d63d9316eb55f1d6e4cc9b')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>4 THEN RAISE EXCEPTION 'A14 broker exact prior launch';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a14_stage_broker_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL CHECK(epoch>0),
 stage text NOT NULL CHECK(stage='A14'),broker_login name NOT NULL CHECK(broker_login='customer_strategy_a14_stage_transport_broker'),broker_actor snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_launch_binding(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,broker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),CHECK(broker_actor<>subject));
CREATE TABLE snapshot_v1.manifest_a14_stage_broker_disabled(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 disabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_broker_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a14_stage_broker_request(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 broker_actor snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage='A14'),challenge_sha text NOT NULL UNIQUE CHECK(challenge_sha~'^[a-f0-9]{64}$'),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),worker_actor snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL CHECK(lease_generation=1),
 expires_at timestamptz NOT NULL,requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_broker_binding(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_launch_observed(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_a14_stage_broker_consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 challenge_sha text NOT NULL CHECK(challenge_sha~'^[a-f0-9]{64}$'),attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id,epoch),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_broker_request(tenant_id,subject,job_id,epoch));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a14_stage_broker_binding','manifest_a14_stage_broker_disabled','manifest_a14_stage_broker_request','manifest_a14_stage_broker_consumed'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY a14_stage_broker_row_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_a14_stage_transport_broker'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_broker_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY a14_stage_broker_binding_offline_read ON snapshot_v1.manifest_a14_stage_broker_binding FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner');
 FOREACH tab IN ARRAY ARRAY['manifest_a14_stage_broker_binding','manifest_a14_stage_broker_disabled'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_broker_offline_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_broker_epoch'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a14_stage_broker_request'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_broker_metadata_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_a14_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_broker_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY a14_stage_broker_consume_insert ON snapshot_v1.manifest_a14_stage_broker_consumed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_broker_job',true) AND epoch::text=current_setting('smarton.a14_stage_broker_epoch',true));
 FOREACH tab IN ARRAY ARRAY['manifest_a14_stage_launch_binding','manifest_a14_stage_launch_approval','manifest_a14_stage_launch_revoked','manifest_a14_stage_launch_observed'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_broker_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a14_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_broker_epoch'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_broker_manifest_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a14_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND request_key=current_setting(''smarton.a14_stage_broker_request'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_a14_late_source','manifest_a14_late_source_revoked','customer_strategy_manifest_a14_plan'] LOOP
 EXECUTE format('CREATE POLICY a14_stage_broker_late_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_a14_stage_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND request_key=current_setting(''smarton.a14_stage_broker_request'',true))',tab);
 END LOOP;
 CREATE POLICY a14_stage_broker_map_read ON snapshot_v1.customer_strategy_run_job FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_a14_stage_transport_broker' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_key=current_setting('smarton.a14_stage_broker_job',true) AND request_key=current_setting('smarton.a14_stage_broker_request',true));
 CREATE POLICY a14_stage_broker_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_transport_broker','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a14_stage_broker_actor',true));
 CREATE POLICY a14_stage_broker_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_a14_stage_transport_broker','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.a14_stage_broker_actor',true)) WITH CHECK(false);
END $p$;
CREATE OR REPLACE FUNCTION snapshot_v1.a14_stage_launch_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_a14_stage_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a14_launch_plan(text,text,text,bigint)','1a600175fe6121b66ce39b4b2724dcaf57b7dd8cd152d54f864aff812211f69f',false,'v',false),
 ('snapshot_v1.a14_stage_launch_reviewer_acl()','0b74bd585f06e431aa4e8a5f8a9e2b0a0625a62287652d8c3bed82f61b892851',false,'s',false),
 ('snapshot_v1.approve_stage_a14_launch(text,text,text,bigint,text,text,text,text,timestamptz)','a70b98825c39186cfd350a065d6b22a32b2bc3bfb542c613dd551132b0a8db23',true,'v',true),
 ('snapshot_v1.revoke_stage_a14_launch(text,text,text,bigint)','45316b8d859b6177b5cdce0fdb072076168bf6a8cc4394eb3b25e4b8f9750b59',true,'v',true),
 ('snapshot_v1.observe_stage_a14_launch(text,text,text,text,bigint,text,text)','ade4ce66f9d05c4a50be9b8fafde2853f9bab467ccdbf73907dd8f4c56f3cd77',false,'v',false)
 ) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=13 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd IN ('r','a'))
 AND (SELECT count(*)=4 FROM pg_policy p WHERE p.polrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND p.polname='a14_stage_broker_exact_read' AND p.polroles=ARRAY[(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')]::oid[] AND p.polpermissive AND p.polcmd='r')
 AND (SELECT count(*)=4 FROM pg_constraint x WHERE x.contype='p' AND x.conrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_revoked'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND (SELECT count(*)=3 FROM pg_constraint x WHERE x.contype='u' AND x.conrelid IN ('snapshot_v1.manifest_a14_stage_launch_binding'::regclass,'snapshot_v1.manifest_a14_stage_launch_approval'::regclass,'snapshot_v1.manifest_a14_stage_launch_observed'::regclass) AND pg_get_constraintdef(x.oid)='UNIQUE (tenant_id, subject, job_id)');
$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a14_derivation_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.a14_stage_launch_prereqs()') AND NOT p.prosecdef AND p.provolatile='s' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='d336e4c384e60d362ea52c6128b5b304a3bb097e1c4fbd745730e8ec0c136993' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) AND EXISTS(SELECT FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.customer_strategy_manifest_a14_plan'::regclass AND x.tgname='manifest_a14_late_plan_fence' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_a14_late_plan_fence()') AND x.tgtype=7 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0) AND count(*)=21 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a14_%' AND a.grantee<>x.proowner)))),false)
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
 ('snapshot_v1.manifest_a14_attempt_fence()','eb12c8cfa13760336c3f84ee5169430638f5e2aea9d63d9316eb55f1d6e4cc9b',true),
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
 IF strict_stage IS NOT NULL AND (strict_stage NOT IN ('A01','A02','A13','A14') OR strict_stage IS DISTINCT FROM st OR strict_request IS NULL OR strict_request!~'^[a-f0-9]{64}
CREATE FUNCTION snapshot_v1.a14_stage_broker_disable_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'stage broker disable owner only' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||NEW.tenant_id||':'||NEW.job_id,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_disable_lock() FROM PUBLIC;
CREATE TRIGGER a14_stage_broker_disable_lock BEFORE INSERT ON snapshot_v1.manifest_a14_stage_broker_disabled FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a14_stage_broker_disable_lock();
CREATE FUNCTION snapshot_v1.a14_stage_broker_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a14_stage_transport_broker'
 AND EXISTS(SELECT FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(t text,s text,j text,ep bigint) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_broker_binding%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;o snapshot_v1.manifest_a14_stage_launch_observed%ROWTYPE;
 m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a14_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;w jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a14_stage_transport_broker','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_broker_job',j,true);PERFORM set_config('smarton.a14_stage_broker_epoch',ep::text,true);
 PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);PERFORM set_config('smarton.late_a14_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR session_user='customer_strategy_a14_stage_transport_broker' AND b.broker_login<>session_user OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_a14_stage_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.attempt_id,x.request_sha,x.payload_sha,x.source_sha)=(t,s,j,ep,a.attempt_id,a.request_sha,a.payload_sha,a.source_sha);
 IF NOT FOUND OR NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.request_key,x.stage,x.reviewer_actor,x.reviewer_login,x.lease_generation)=(t,s,j,ep,a.request_key,'A14',a.reviewer_actor,'customer_strategy_a14_stage_launch_reviewer',a.lease_generation)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_request',a.request_key,true);PERFORM set_config('smarton.a14_stage_launch_request',a.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',a.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(a.request_key,'A14') IS DISTINCT FROM j OR b.broker_actor IN (s,m.owner_actor,m.operator_actor,a.reviewer_actor,a.worker_actor)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key)) THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,a.request_key,j,'A14')) THEN RETURN NULL;END IF;
 w:=m.envelope->'A14';
 IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,a.request_key) OR (w->>'provider',w->>'model',w->>'config_sha',w->>'credential_ref',(w->>'credential_generation')::bigint) IS DISTINCT FROM (a.provider,a.model,a.configuration_sha,a.credential_ref,a.credential_generation) OR a.cap_micro>(w->>'cap_micro')::bigint THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.owner_actor,x.execution_plan_sha,x.source_sha)=(t,s,j,a.request_key,m.owner_actor,a.plan_sha,a.source_sha);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,a.request_key)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.execution_plan_sha)=(t,s,j,a.request_key,a.plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') OR (p.execution_plan->'provider'->>'request_sha256',p.execution_plan->'provider'->>'payload_sha256') IS DISTINCT FROM (a.request_sha,a.payload_sha) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('broker_actor',b.broker_actor,'launch_sha',encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'plan_sha',a.plan_sha,'source_sha',a.source_sha,'request_sha',a.request_sha,'payload_sha',a.payload_sha,'attempt_id',a.attempt_id,'worker_actor',a.worker_actor,'generation',a.lease_generation,'expires_at',floor(extract(epoch FROM least(a.expires_at,m.expires_at)))::bigint);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.request_stage_a14_broker(t text,s text,j text,ep bigint,expected_launch text,expected_plan text,expected_source text,expected_request text,expected_payload text,challenge_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;
BEGIN
 IF NOT snapshot_v1.a14_stage_broker_acl() OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 OR challenge_sha IS NULL OR challenge_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,ep);
 IF q IS NULL OR (expected_launch,expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha') OR expires>to_timestamp((q->>'expires_at')::bigint) OR expires<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_request(tenant_id,subject,job_id,epoch,broker_actor,stage,challenge_sha,launch_sha,plan_sha,source_sha,request_sha,payload_sha,attempt_id,worker_actor,lease_generation,expires_at)
 VALUES(t,s,j,ep,q->>'broker_actor','A14',challenge_sha,expected_launch,expected_plan,expected_source,expected_request,expected_payload,q->>'attempt_id',q->>'worker_actor',(q->>'generation')::bigint,expires) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.consume_stage_a14_broker(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;r snapshot_v1.manifest_a14_stage_broker_request%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;p jsonb;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR g IS DISTINCT FROM 1::bigint OR expected_epoch IS NULL OR expected_epoch<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,expected_epoch);
 IF q IS NULL OR (q->>'worker_actor',(q->>'generation')::bigint) IS DISTINCT FROM (worker,g) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_a14_stage_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.stage)=(t,s,j,expected_epoch,h,'A14');
 IF NOT FOUND OR (r.broker_actor,r.launch_sha,r.plan_sha,r.source_sha,r.request_sha,r.payload_sha,r.attempt_id,r.worker_actor,r.lease_generation) IS DISTINCT FROM (q->>'broker_actor',q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha',q->>'attempt_id',worker,g)
 OR r.expires_at<=clock_timestamp() OR r.expires_at>to_timestamp((q->>'expires_at')::bigint) OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a14_launch_plan(t,s,j,expected_epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR snapshot_v1.manifest_a14_runtime_current(t,s,j,worker,g,r.request_sha) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.attempt_current_row(t,s,j,worker,g)) OR r.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_consumed(tenant_id,subject,job_id,epoch,challenge_sha,attempt_id) VALUES(t,s,j,expected_epoch,h,r.attempt_id) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a14_stage_transport_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) TO customer_strategy_a14_stage_transport_broker;
CREATE FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_a14_stage_broker_binding','manifest_a14_stage_broker_disabled','manifest_a14_stage_broker_request','manifest_a14_stage_broker_consumed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'a14_stage_broker_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.a14_stage_launch_prereqs() IS TRUE AND snapshot_v1.broker_metadata_prerequisites() IS TRUE AND snapshot_v1.broker_wire_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE AND snapshot_v1.manifest_transport_catalog() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND (v.grant_role<>'customer_strategy_a14_stage_transport_broker' OR has_function_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'EXECUTE'))),false)
 FROM (VALUES
 ('snapshot_v1.a14_stage_broker_disable_lock()','4caeb91bfddb7d7a0c2251096b90582fbf2c87e4dd13f3d0cf72bd182deec666',true,'v','none'),
 ('snapshot_v1.a14_stage_broker_acl()','1081887630ad2ca53d64648e56ca34aca086c4cd11f8ab68ec10c80abf3eb60e',false,'s','none'),
 ('snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint)','c33428857e6caefc56eb476d22e1e5f0bace9648732dcc659cfcc4b981904b9a',false,'v','none'),
 ('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','f219e0181c2b7e87ab321389afeb1f5da9deb951adede246699a8199db01af38',true,'v','customer_strategy_a14_stage_transport_broker'),
 ('snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea)','f28bd5a841b6e5b6c1f8e8a4a20ef9f9740aca3c0b6a1f3853e526f65f170a55',true,'v','role_attempt_runtime'),
 ('snapshot_v1.a14_stage_broker_catalog_fingerprint()','8a294c88131fd37503ea609b34c90c291caf45e54a93e87699d1abc92437ad89',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=4 FROM pg_constraint c WHERE c.contype='p' AND c.conrelid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_a14_stage_broker_disabled'::regclass AND t.tgname='a14_stage_broker_disable_lock' AND t.tgfoid=to_regprocedure('snapshot_v1.a14_stage_broker_disable_lock()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0)
 AND snapshot_v1.a14_stage_broker_catalog_fingerprint() IS NOT DISTINCT FROM '0000000000000000000000000000000000000000000000000000000000000000';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_prereqs() FROM PUBLIC;
DO $post$ BEGIN IF snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A14 broker exact review prerequisites fingerprint=%',snapshot_v1.a14_stage_broker_catalog_fingerprint();END IF;END $post$;

COMMIT;
) THEN RETURN false;END IF;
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
 IF NOT FOUND OR mapping IS DISTINCT FROM m.request_key OR m.envelope->st->>'model' IS DISTINCT FROM model_name OR m.envelope->st->>'provider' IS DISTINCT FROM 'openai' OR model_name IS NULL OR model_name !~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}
CREATE FUNCTION snapshot_v1.a14_stage_broker_disable_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'stage broker disable owner only' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||NEW.tenant_id||':'||NEW.job_id,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_disable_lock() FROM PUBLIC;
CREATE TRIGGER a14_stage_broker_disable_lock BEFORE INSERT ON snapshot_v1.manifest_a14_stage_broker_disabled FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a14_stage_broker_disable_lock();
CREATE FUNCTION snapshot_v1.a14_stage_broker_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a14_stage_transport_broker'
 AND EXISTS(SELECT FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(t text,s text,j text,ep bigint) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_broker_binding%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;o snapshot_v1.manifest_a14_stage_launch_observed%ROWTYPE;
 m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a14_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;w jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a14_stage_transport_broker','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_broker_job',j,true);PERFORM set_config('smarton.a14_stage_broker_epoch',ep::text,true);
 PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);PERFORM set_config('smarton.late_a14_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR session_user='customer_strategy_a14_stage_transport_broker' AND b.broker_login<>session_user OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_a14_stage_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.attempt_id,x.request_sha,x.payload_sha,x.source_sha)=(t,s,j,ep,a.attempt_id,a.request_sha,a.payload_sha,a.source_sha);
 IF NOT FOUND OR NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.request_key,x.stage,x.reviewer_actor,x.reviewer_login,x.lease_generation)=(t,s,j,ep,a.request_key,'A14',a.reviewer_actor,'customer_strategy_a14_stage_launch_reviewer',a.lease_generation)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_request',a.request_key,true);PERFORM set_config('smarton.a14_stage_launch_request',a.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',a.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(a.request_key,'A14') IS DISTINCT FROM j OR b.broker_actor IN (s,m.owner_actor,m.operator_actor,a.reviewer_actor,a.worker_actor)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A14';
 IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,a.request_key) OR (w->>'provider',w->>'model',w->>'config_sha',w->>'credential_ref',(w->>'credential_generation')::bigint) IS DISTINCT FROM (a.provider,a.model,a.configuration_sha,a.credential_ref,a.credential_generation) OR a.cap_micro>(w->>'cap_micro')::bigint THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.owner_actor,x.execution_plan_sha,x.source_sha)=(t,s,j,a.request_key,m.owner_actor,a.plan_sha,a.source_sha);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,a.request_key)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.execution_plan_sha)=(t,s,j,a.request_key,a.plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') OR (p.execution_plan->'provider'->>'request_sha256',p.execution_plan->'provider'->>'payload_sha256') IS DISTINCT FROM (a.request_sha,a.payload_sha) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('broker_actor',b.broker_actor,'launch_sha',encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'plan_sha',a.plan_sha,'source_sha',a.source_sha,'request_sha',a.request_sha,'payload_sha',a.payload_sha,'attempt_id',a.attempt_id,'worker_actor',a.worker_actor,'generation',a.lease_generation,'expires_at',floor(extract(epoch FROM least(a.expires_at,m.expires_at)))::bigint);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.request_stage_a14_broker(t text,s text,j text,ep bigint,expected_launch text,expected_plan text,expected_source text,expected_request text,expected_payload text,challenge_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;
BEGIN
 IF NOT snapshot_v1.a14_stage_broker_acl() OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 OR challenge_sha IS NULL OR challenge_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,ep);
 IF q IS NULL OR (expected_launch,expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha') OR expires>to_timestamp((q->>'expires_at')::bigint) OR expires<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_request(tenant_id,subject,job_id,epoch,broker_actor,stage,challenge_sha,launch_sha,plan_sha,source_sha,request_sha,payload_sha,attempt_id,worker_actor,lease_generation,expires_at)
 VALUES(t,s,j,ep,q->>'broker_actor','A14',challenge_sha,expected_launch,expected_plan,expected_source,expected_request,expected_payload,q->>'attempt_id',q->>'worker_actor',(q->>'generation')::bigint,expires) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.consume_stage_a14_broker(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;r snapshot_v1.manifest_a14_stage_broker_request%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;p jsonb;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR g IS DISTINCT FROM 1::bigint OR expected_epoch IS NULL OR expected_epoch<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,expected_epoch);
 IF q IS NULL OR (q->>'worker_actor',(q->>'generation')::bigint) IS DISTINCT FROM (worker,g) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_a14_stage_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.stage)=(t,s,j,expected_epoch,h,'A14');
 IF NOT FOUND OR (r.broker_actor,r.launch_sha,r.plan_sha,r.source_sha,r.request_sha,r.payload_sha,r.attempt_id,r.worker_actor,r.lease_generation) IS DISTINCT FROM (q->>'broker_actor',q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha',q->>'attempt_id',worker,g)
 OR r.expires_at<=clock_timestamp() OR r.expires_at>to_timestamp((q->>'expires_at')::bigint) OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a14_launch_plan(t,s,j,expected_epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR snapshot_v1.manifest_a14_runtime_current(t,s,j,worker,g,r.request_sha) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.attempt_current_row(t,s,j,worker,g)) OR r.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_consumed(tenant_id,subject,job_id,epoch,challenge_sha,attempt_id) VALUES(t,s,j,expected_epoch,h,r.attempt_id) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a14_stage_transport_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) TO customer_strategy_a14_stage_transport_broker;
CREATE FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_a14_stage_broker_binding','manifest_a14_stage_broker_disabled','manifest_a14_stage_broker_request','manifest_a14_stage_broker_consumed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'a14_stage_broker_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.a14_stage_launch_prereqs() IS TRUE AND snapshot_v1.broker_metadata_prerequisites() IS TRUE AND snapshot_v1.broker_wire_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE AND snapshot_v1.manifest_transport_catalog() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND (v.grant_role<>'customer_strategy_a14_stage_transport_broker' OR has_function_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'EXECUTE'))),false)
 FROM (VALUES
 ('snapshot_v1.a14_stage_broker_disable_lock()','1612b98925c8084abfdc6f4c02380f1fcd71648f05ef8df5b375b13d519726c7',true,'v','none'),
 ('snapshot_v1.a14_stage_broker_acl()','fa5ed684c3db051fce7dc4b07f2e44991d756830b00d9fabd57d2c3b238f3a17',false,'s','none'),
 ('snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint)','21147a74d63276e9241184112082e0174eb48131ca3100f469ccd4eabd177881',false,'v','none'),
 ('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','e45a09df23c9b258a64c4996d25d3b6c8978f1ea836d64221eb88b0c00d93cdc',true,'v','customer_strategy_a14_stage_transport_broker'),
 ('snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea)','53cd72a86eb4270725ebd4017d2265e0dbce10ff7cefe7cc797c7062c4c0164c',true,'v','role_attempt_runtime'),
 ('snapshot_v1.a14_stage_broker_catalog_fingerprint()','770befc4b43a4cf4b4b6516d2c03025b20d344b11a4623d81c6cc0e7c586ae1f',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=4 FROM pg_constraint c WHERE c.contype='p' AND c.conrelid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_a14_stage_broker_disabled'::regclass AND t.tgname='a14_stage_broker_disable_lock' AND t.tgfoid=to_regprocedure('snapshot_v1.a14_stage_broker_disable_lock()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0)
 AND snapshot_v1.a14_stage_broker_catalog_fingerprint() IS NOT DISTINCT FROM '0000000000000000000000000000000000000000000000000000000000000000';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_prereqs() FROM PUBLIC;
DO $post$ BEGIN IF snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A14 broker exact review prerequisites fingerprint=%',snapshot_v1.a14_stage_broker_catalog_fingerprint();END IF;END $post$;

COMMIT;
 OR model_name LIKE 'gpt-fixture%' THEN RETURN false;END IF;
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
   ('snapshot_v1.manifest_a14_derivation_pins()','181e05e89080d2572f05e0206e4dc2533bcd5b9593a6915864afadee388e15b9'),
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
 IF NOT FOUND OR exact_request IS NULL OR exact_request!~'^[a-f0-9]{64}
CREATE FUNCTION snapshot_v1.a14_stage_broker_disable_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'stage broker disable owner only' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||NEW.tenant_id||':'||NEW.job_id,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_disable_lock() FROM PUBLIC;
CREATE TRIGGER a14_stage_broker_disable_lock BEFORE INSERT ON snapshot_v1.manifest_a14_stage_broker_disabled FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a14_stage_broker_disable_lock();
CREATE FUNCTION snapshot_v1.a14_stage_broker_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a14_stage_transport_broker'
 AND EXISTS(SELECT FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(t text,s text,j text,ep bigint) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_broker_binding%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;o snapshot_v1.manifest_a14_stage_launch_observed%ROWTYPE;
 m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a14_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;w jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a14_stage_transport_broker','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_broker_job',j,true);PERFORM set_config('smarton.a14_stage_broker_epoch',ep::text,true);
 PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);PERFORM set_config('smarton.late_a14_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR session_user='customer_strategy_a14_stage_transport_broker' AND b.broker_login<>session_user OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_a14_stage_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.attempt_id,x.request_sha,x.payload_sha,x.source_sha)=(t,s,j,ep,a.attempt_id,a.request_sha,a.payload_sha,a.source_sha);
 IF NOT FOUND OR NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.request_key,x.stage,x.reviewer_actor,x.reviewer_login,x.lease_generation)=(t,s,j,ep,a.request_key,'A14',a.reviewer_actor,'customer_strategy_a14_stage_launch_reviewer',a.lease_generation)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_request',a.request_key,true);PERFORM set_config('smarton.a14_stage_launch_request',a.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',a.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(a.request_key,'A14') IS DISTINCT FROM j OR b.broker_actor IN (s,m.owner_actor,m.operator_actor,a.reviewer_actor,a.worker_actor)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A14';
 IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,a.request_key) OR (w->>'provider',w->>'model',w->>'config_sha',w->>'credential_ref',(w->>'credential_generation')::bigint) IS DISTINCT FROM (a.provider,a.model,a.configuration_sha,a.credential_ref,a.credential_generation) OR a.cap_micro>(w->>'cap_micro')::bigint THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.owner_actor,x.execution_plan_sha,x.source_sha)=(t,s,j,a.request_key,m.owner_actor,a.plan_sha,a.source_sha);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,a.request_key)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.execution_plan_sha)=(t,s,j,a.request_key,a.plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') OR (p.execution_plan->'provider'->>'request_sha256',p.execution_plan->'provider'->>'payload_sha256') IS DISTINCT FROM (a.request_sha,a.payload_sha) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('broker_actor',b.broker_actor,'launch_sha',encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'plan_sha',a.plan_sha,'source_sha',a.source_sha,'request_sha',a.request_sha,'payload_sha',a.payload_sha,'attempt_id',a.attempt_id,'worker_actor',a.worker_actor,'generation',a.lease_generation,'expires_at',floor(extract(epoch FROM least(a.expires_at,m.expires_at)))::bigint);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.request_stage_a14_broker(t text,s text,j text,ep bigint,expected_launch text,expected_plan text,expected_source text,expected_request text,expected_payload text,challenge_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;
BEGIN
 IF NOT snapshot_v1.a14_stage_broker_acl() OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 OR challenge_sha IS NULL OR challenge_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,ep);
 IF q IS NULL OR (expected_launch,expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha') OR expires>to_timestamp((q->>'expires_at')::bigint) OR expires<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_request(tenant_id,subject,job_id,epoch,broker_actor,stage,challenge_sha,launch_sha,plan_sha,source_sha,request_sha,payload_sha,attempt_id,worker_actor,lease_generation,expires_at)
 VALUES(t,s,j,ep,q->>'broker_actor','A14',challenge_sha,expected_launch,expected_plan,expected_source,expected_request,expected_payload,q->>'attempt_id',q->>'worker_actor',(q->>'generation')::bigint,expires) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.consume_stage_a14_broker(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;r snapshot_v1.manifest_a14_stage_broker_request%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;p jsonb;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR g IS DISTINCT FROM 1::bigint OR expected_epoch IS NULL OR expected_epoch<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,expected_epoch);
 IF q IS NULL OR (q->>'worker_actor',(q->>'generation')::bigint) IS DISTINCT FROM (worker,g) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_a14_stage_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.stage)=(t,s,j,expected_epoch,h,'A14');
 IF NOT FOUND OR (r.broker_actor,r.launch_sha,r.plan_sha,r.source_sha,r.request_sha,r.payload_sha,r.attempt_id,r.worker_actor,r.lease_generation) IS DISTINCT FROM (q->>'broker_actor',q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha',q->>'attempt_id',worker,g)
 OR r.expires_at<=clock_timestamp() OR r.expires_at>to_timestamp((q->>'expires_at')::bigint) OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a14_launch_plan(t,s,j,expected_epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR snapshot_v1.manifest_a14_runtime_current(t,s,j,worker,g,r.request_sha) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.attempt_current_row(t,s,j,worker,g)) OR r.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_consumed(tenant_id,subject,job_id,epoch,challenge_sha,attempt_id) VALUES(t,s,j,expected_epoch,h,r.attempt_id) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a14_stage_transport_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) TO customer_strategy_a14_stage_transport_broker;
CREATE FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_a14_stage_broker_binding','manifest_a14_stage_broker_disabled','manifest_a14_stage_broker_request','manifest_a14_stage_broker_consumed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'a14_stage_broker_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.a14_stage_launch_prereqs() IS TRUE AND snapshot_v1.broker_metadata_prerequisites() IS TRUE AND snapshot_v1.broker_wire_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE AND snapshot_v1.manifest_transport_catalog() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND (v.grant_role<>'customer_strategy_a14_stage_transport_broker' OR has_function_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'EXECUTE'))),false)
 FROM (VALUES
 ('snapshot_v1.a14_stage_broker_disable_lock()','1612b98925c8084abfdc6f4c02380f1fcd71648f05ef8df5b375b13d519726c7',true,'v','none'),
 ('snapshot_v1.a14_stage_broker_acl()','fa5ed684c3db051fce7dc4b07f2e44991d756830b00d9fabd57d2c3b238f3a17',false,'s','none'),
 ('snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint)','21147a74d63276e9241184112082e0174eb48131ca3100f469ccd4eabd177881',false,'v','none'),
 ('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','e45a09df23c9b258a64c4996d25d3b6c8978f1ea836d64221eb88b0c00d93cdc',true,'v','customer_strategy_a14_stage_transport_broker'),
 ('snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea)','53cd72a86eb4270725ebd4017d2265e0dbce10ff7cefe7cc797c7062c4c0164c',true,'v','role_attempt_runtime'),
 ('snapshot_v1.a14_stage_broker_catalog_fingerprint()','770befc4b43a4cf4b4b6516d2c03025b20d344b11a4623d81c6cc0e7c586ae1f',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=4 FROM pg_constraint c WHERE c.contype='p' AND c.conrelid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_a14_stage_broker_disabled'::regclass AND t.tgname='a14_stage_broker_disable_lock' AND t.tgfoid=to_regprocedure('snapshot_v1.a14_stage_broker_disable_lock()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0)
 AND snapshot_v1.a14_stage_broker_catalog_fingerprint() IS NOT DISTINCT FROM '0000000000000000000000000000000000000000000000000000000000000000';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_prereqs() FROM PUBLIC;
DO $post$ BEGIN IF snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A14 broker exact review prerequisites fingerprint=%',snapshot_v1.a14_stage_broker_catalog_fingerprint();END IF;END $post$;

COMMIT;
 OR (strict_stage IS NOT NULL AND strict_request IS DISTINCT FROM exact_request) THEN RETURN false;END IF;
 CASE st
 WHEN 'A01' THEN current_ok:=snapshot_v1.manifest_a01_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A02' THEN current_ok:=snapshot_v1.manifest_a02_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A13' THEN current_ok:=snapshot_v1.manifest_a13_runtime_current(t,s,j,w,g,exact_request);
 WHEN 'A14' THEN current_ok:=snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,exact_request);
 END CASE;
 RETURN current_ok IS TRUE;
END;$f$;
CREATE FUNCTION snapshot_v1.a14_stage_broker_disable_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'stage broker disable owner only' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||NEW.tenant_id||':'||NEW.job_id,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_disable_lock() FROM PUBLIC;
CREATE TRIGGER a14_stage_broker_disable_lock BEFORE INSERT ON snapshot_v1.manifest_a14_stage_broker_disabled FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a14_stage_broker_disable_lock();
CREATE FUNCTION snapshot_v1.a14_stage_broker_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_a14_stage_transport_broker'
 AND EXISTS(SELECT FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(t text,s text,j text,ep bigint) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a14_stage_broker_binding%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;o snapshot_v1.manifest_a14_stage_launch_observed%ROWTYPE;
 m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.manifest_a14_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;w jsonb;
BEGIN
 IF session_user NOT IN ('customer_strategy_a14_stage_transport_broker','role_attempt_runtime') OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_broker_job',j,true);PERFORM set_config('smarton.a14_stage_broker_epoch',ep::text,true);
 PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);PERFORM set_config('smarton.late_a14_job',j,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR session_user='customer_strategy_a14_stage_transport_broker' AND b.broker_login<>session_user OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep)) THEN RETURN NULL;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_a14_stage_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.attempt_id,x.request_sha,x.payload_sha,x.source_sha)=(t,s,j,ep,a.attempt_id,a.request_sha,a.payload_sha,a.source_sha);
 IF NOT FOUND OR NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.request_key,x.stage,x.reviewer_actor,x.reviewer_login,x.lease_generation)=(t,s,j,ep,a.request_key,'A14',a.reviewer_actor,'customer_strategy_a14_stage_launch_reviewer',a.lease_generation)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_request',a.request_key,true);PERFORM set_config('smarton.a14_stage_launch_request',a.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_plan',a.request_key,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() OR snapshot_v1.customer_strategy_stage_key(a.request_key,'A14') IS DISTINCT FROM j OR b.broker_actor IN (s,m.owner_actor,m.operator_actor,a.reviewer_actor,a.worker_actor)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.request_key)) THEN RETURN NULL;END IF;
 w:=m.envelope->'A14';
 IF w->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a14_late_marker(t,s,a.request_key) OR (w->>'provider',w->>'model',w->>'config_sha',w->>'credential_ref',(w->>'credential_generation')::bigint) IS DISTINCT FROM (a.provider,a.model,a.configuration_sha,a.credential_ref,a.credential_generation) OR a.cap_micro>(w->>'cap_micro')::bigint THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.manifest_a14_late_source x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.owner_actor,x.execution_plan_sha,x.source_sha)=(t,s,j,a.request_key,m.owner_actor,a.plan_sha,a.source_sha);
 IF NOT FOUND OR l.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(w::text,'UTF8')),'hex') OR l.source_sha IS NOT DISTINCT FROM w->>'source_version_sha'
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_late_source_revoked x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key)=(t,s,j,a.request_key)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id,x.request_key,x.execution_plan_sha)=(t,s,j,a.request_key,a.plan_sha);
 IF NOT FOUND OR p.execution_plan_sha IS DISTINCT FROM encode(sha256(convert_to(p.execution_plan::text,'UTF8')),'hex') OR (p.execution_plan->'provider'->>'request_sha256',p.execution_plan->'provider'->>'payload_sha256') IS DISTINCT FROM (a.request_sha,a.payload_sha) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.a14_stage_broker_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('broker_actor',b.broker_actor,'launch_sha',encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'plan_sha',a.plan_sha,'source_sha',a.source_sha,'request_sha',a.request_sha,'payload_sha',a.payload_sha,'attempt_id',a.attempt_id,'worker_actor',a.worker_actor,'generation',a.lease_generation,'expires_at',floor(extract(epoch FROM least(a.expires_at,m.expires_at)))::bigint);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.request_stage_a14_broker(t text,s text,j text,ep bigint,expected_launch text,expected_plan text,expected_source text,expected_request text,expected_payload text,challenge_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;
BEGIN
 IF NOT snapshot_v1.a14_stage_broker_acl() OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR t IS NULL OR s IS NULL OR j IS NULL OR ep IS NULL OR ep<1 OR challenge_sha IS NULL OR challenge_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,ep);
 IF q IS NULL OR (expected_launch,expected_plan,expected_source,expected_request,expected_payload) IS DISTINCT FROM (q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha') OR expires>to_timestamp((q->>'expires_at')::bigint) OR expires<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_request(tenant_id,subject,job_id,epoch,broker_actor,stage,challenge_sha,launch_sha,plan_sha,source_sha,request_sha,payload_sha,attempt_id,worker_actor,lease_generation,expires_at)
 VALUES(t,s,j,ep,q->>'broker_actor','A14',challenge_sha,expected_launch,expected_plan,expected_source,expected_request,expected_payload,q->>'attempt_id',q->>'worker_actor',(q->>'generation')::bigint,expires) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.consume_stage_a14_broker(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;r snapshot_v1.manifest_a14_stage_broker_request%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;p jsonb;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR g IS DISTINCT FROM 1::bigint OR expected_epoch IS NULL OR expected_epoch<1 THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,expected_epoch);
 IF q IS NULL OR (q->>'worker_actor',(q->>'generation')::bigint) IS DISTINCT FROM (worker,g) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_a14_stage_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.stage)=(t,s,j,expected_epoch,h,'A14');
 IF NOT FOUND OR (r.broker_actor,r.launch_sha,r.plan_sha,r.source_sha,r.request_sha,r.payload_sha,r.attempt_id,r.worker_actor,r.lease_generation) IS DISTINCT FROM (q->>'broker_actor',q->>'launch_sha',q->>'plan_sha',q->>'source_sha',q->>'request_sha',q->>'payload_sha',q->>'attempt_id',worker,g)
 OR r.expires_at<=clock_timestamp() OR r.expires_at>to_timestamp((q->>'expires_at')::bigint) OR EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.stage_a14_launch_plan(t,s,j,expected_epoch);
 IF p IS NULL OR p->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint,p->>'worker_actor',(p->>'generation')::bigint,p->>'attempt_id')
 OR snapshot_v1.manifest_a14_runtime_current(t,s,j,worker,g,r.request_sha) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.attempt_current_row(t,s,j,worker,g)) OR r.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a14_stage_broker_consumed(tenant_id,subject,job_id,epoch,challenge_sha,attempt_id) VALUES(t,s,j,expected_epoch,h,r.attempt_id) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a14_stage_transport_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz) TO customer_strategy_a14_stage_transport_broker;
CREATE FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_a14_stage_broker_binding','manifest_a14_stage_broker_disabled','manifest_a14_stage_broker_request','manifest_a14_stage_broker_consumed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'a14_stage_broker_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.a14_stage_broker_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.a14_stage_launch_prereqs() IS TRUE AND snapshot_v1.broker_metadata_prerequisites() IS TRUE AND snapshot_v1.broker_wire_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE AND snapshot_v1.manifest_transport_catalog() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND (v.grant_role<>'customer_strategy_a14_stage_transport_broker' OR has_function_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'EXECUTE'))),false)
 FROM (VALUES
 ('snapshot_v1.a14_stage_broker_disable_lock()','1612b98925c8084abfdc6f4c02380f1fcd71648f05ef8df5b375b13d519726c7',true,'v','none'),
 ('snapshot_v1.a14_stage_broker_acl()','fa5ed684c3db051fce7dc4b07f2e44991d756830b00d9fabd57d2c3b238f3a17',false,'s','none'),
 ('snapshot_v1.a14_stage_broker_metadata_authority(text,text,text,bigint)','21147a74d63276e9241184112082e0174eb48131ca3100f469ccd4eabd177881',false,'v','none'),
 ('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','e45a09df23c9b258a64c4996d25d3b6c8978f1ea836d64221eb88b0c00d93cdc',true,'v','customer_strategy_a14_stage_transport_broker'),
 ('snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea)','53cd72a86eb4270725ebd4017d2265e0dbce10ff7cefe7cc797c7062c4c0164c',true,'v','role_attempt_runtime'),
 ('snapshot_v1.a14_stage_broker_catalog_fingerprint()','770befc4b43a4cf4b4b6516d2c03025b20d344b11a4623d81c6cc0e7c586ae1f',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=4 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=4 FROM pg_constraint c WHERE c.contype='p' AND c.conrelid IN ('snapshot_v1.manifest_a14_stage_broker_binding'::regclass,'snapshot_v1.manifest_a14_stage_broker_disabled'::regclass,'snapshot_v1.manifest_a14_stage_broker_request'::regclass,'snapshot_v1.manifest_a14_stage_broker_consumed'::regclass) AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_a14_stage_broker_disabled'::regclass AND t.tgname='a14_stage_broker_disable_lock' AND t.tgfoid=to_regprocedure('snapshot_v1.a14_stage_broker_disable_lock()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0)
 AND snapshot_v1.a14_stage_broker_catalog_fingerprint() IS NOT DISTINCT FROM '0000000000000000000000000000000000000000000000000000000000000000';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_stage_broker_prereqs() FROM PUBLIC;
DO $post$ BEGIN IF snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'A14 broker exact review prerequisites fingerprint=%',snapshot_v1.a14_stage_broker_catalog_fingerprint();END IF;END $post$;

COMMIT;
