-- Default-OFF BROKER METADATA ONLY. Existing shared/stage dispatch denies stay exact.
-- Dedicated broker login requests a hash of a private random capability. Original
-- canonical runtime session must prove pre-existing current authority atomically.
-- Consumer remains private: NO production worker/runtime EXECUTE, key or send grant.
BEGIN;
DO $p$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='customer_strategy_transport_broker' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'broker metadata role prerequisite';END IF;END $p$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.broker_metadata_prerequisites() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND (NOT v.reviewer_grant OR has_function_privilege('customer_strategy_launch_reviewer',p.oid,'EXECUTE')) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.reviewer_grant AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='customer_strategy_launch_reviewer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 AND snapshot_v1.manifest_launch_prerequisites()
 AND EXISTS(SELECT 1 FROM pg_trigger x WHERE x.tgrelid='snapshot_v1.role_attempt'::regclass AND x.tgname='zz_manifest_launch_observe_presend' AND x.tgfoid=to_regprocedure('snapshot_v1.manifest_launch_observe_presend()') AND x.tgtype=17 AND x.tgenabled='O' AND NOT x.tgisinternal AND x.tgconstraint=0 AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=x.tgrelid AND attname='state' AND NOT attisdropped))
 FROM (VALUES ('snapshot_v1.manifest_launch_prerequisites()','3d2046f4e717866174ba7a0e68776de3cd74a7905d70dc2d31714a54aa6ba88a',false,'s',false),
('snapshot_v1.manifest_launch_plan(text,text,text,text)','803f4785439c38992de911a772d2e73114024e67e72671aa2eebee40a7e4d49e',false,'v',false),
('snapshot_v1.manifest_launch_reviewer_acl()','7af978255c93950a806ab8971797efa76d5293fe33ea0a12503eec8fe242f38a',false,'s',false),
('snapshot_v1.approve_manifest_launch(text,text,text,timestamptz)','2df37586a513b4b178df68aa03f8889d676794aea86bfddb2ea77ac93f01d6fc',true,'v',true),
('snapshot_v1.revoke_manifest_launch()','c3122eabd401fcf3109333bf69c0c480d465d659d51fec7487491bf87bfe5cae',true,'v',true),
('snapshot_v1.manifest_launch_observe_presend()','b3f402777dd0580086fa2d33ea6565a3100b0b15210076bf829dd21fc02531e3',true,'v',false)) v(sig,digest,definer,volatility,reviewer_grant) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=p.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_metadata_prerequisites() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.broker_metadata_prerequisites() THEN RAISE EXCEPTION 'broker exact launch/deny prerequisites differ';END IF;END $p$;

CREATE TABLE snapshot_v1.manifest_broker_binding(
 broker_login name PRIMARY KEY CHECK(broker_login='customer_strategy_transport_broker'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14')),broker_actor snapshot_v1.label NOT NULL,epoch bigint NOT NULL CHECK(epoch>0),
 UNIQUE(tenant_id,subject,job_id,epoch),FOREIGN KEY(tenant_id,broker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.manifest_broker_disabled(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,disabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,epoch),FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_broker_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_broker_request(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 broker_actor snapshot_v1.label NOT NULL,stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14')),challenge_sha text NOT NULL UNIQUE CHECK(challenge_sha~'^[a-f0-9]{64}$'),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),plan_sha text NOT NULL,request_sha text NOT NULL,payload_sha text NOT NULL,attempt_id text NOT NULL,
 expires_at timestamptz NOT NULL,requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id),FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_broker_binding(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id));
-- This is only a one-shot metadata record. It never permits network bytes or key release.
CREATE TABLE snapshot_v1.manifest_broker_consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,challenge_sha text NOT NULL,attempt_id text NOT NULL,consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id),FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_broker_request(tenant_id,subject,job_id));
CREATE TABLE snapshot_v1.manifest_broker_unknown(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,challenge_sha text NOT NULL,recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id),FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_broker_consumed(tenant_id,subject,job_id));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_broker_binding','manifest_broker_disabled','manifest_broker_request','manifest_broker_consumed','manifest_broker_unknown'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 END LOOP;
 CREATE POLICY broker_binding_read ON snapshot_v1.manifest_broker_binding FOR SELECT TO snapshot_owner USING(session_user=broker_login OR session_user='snapshot_owner' OR (session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true)));
 CREATE POLICY broker_binding_insert ON snapshot_v1.manifest_broker_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true));
 CREATE POLICY broker_disabled_insert ON snapshot_v1.manifest_broker_disabled FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true));
 FOREACH tab IN ARRAY ARRAY['manifest_broker_disabled','manifest_broker_request','manifest_broker_consumed','manifest_broker_unknown'] LOOP
 EXECUTE format('CREATE POLICY broker_metadata_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_transport_broker'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.broker_job'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_broker_request','manifest_broker_unknown'] LOOP
 EXECUTE format('CREATE POLICY broker_metadata_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.broker_job'',true))',tab);
 END LOOP;
 CREATE POLICY broker_metadata_consume ON snapshot_v1.manifest_broker_consumed FOR INSERT TO snapshot_owner WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
 FOREACH tab IN ARRAY ARRAY['manifest_launch_approval','manifest_launch_observed','manifest_launch_revoked'] LOOP
 EXECUTE format('CREATE POLICY broker_launch_metadata_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_transport_broker'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.broker_job'',true))',tab);
 END LOOP;
 CREATE POLICY broker_actor_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_transport_broker','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.broker_actor',true));
 CREATE POLICY broker_actor_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_transport_broker','role_attempt_runtime') AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.broker_actor',true)) WITH CHECK(false);
END $p$;
CREATE FUNCTION snapshot_v1.broker_disable_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'broker independent disable required' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('manifest_broker:'||NEW.tenant_id||':'||NEW.job_id,0));RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_disable_lock() FROM PUBLIC;
CREATE TRIGGER broker_disable_lock BEFORE INSERT ON snapshot_v1.manifest_broker_disabled FOR EACH ROW EXECUTE FUNCTION snapshot_v1.broker_disable_lock();
CREATE FUNCTION snapshot_v1.broker_metadata_acl() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_transport_broker' AND has_function_privilege(session_user,'snapshot_v1.request_broker_launch(bigint,text,text,text,text,timestamptz)','EXECUTE') AND has_function_privilege(session_user,'snapshot_v1.broker_mark_unknown(bigint,text)','EXECUTE') AND has_function_privilege(session_user,'snapshot_v1.attest_broker_launch(text,text,text,bigint,text,text,text,text,timestamptz)','EXECUTE') AND EXISTS(SELECT 1 FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_broker_launch(bigint,text,text,text,text,timestamptz)'),to_regprocedure('snapshot_v1.broker_mark_unknown(bigint,text)'),to_regprocedure('snapshot_v1.attest_broker_launch(text,text,text,bigint,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT 1 FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,p.oid,'DELETE,TRUNCATE,TRIGGER')));
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_metadata_acl() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.attest_broker_launch(t text,s text,j text,expected_epoch bigint,expected_launch_sha text,expected_plan_sha text,expected_request_sha text,expected_payload_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_broker_binding%ROWTYPE;a snapshot_v1.manifest_launch_approval%ROWTYPE;
BEGIN
 -- Metadata startup only: no request, consume, provider or credential grant.
 -- Current stage/hold/source validation stays with the private canonical callback.
 IF NOT snapshot_v1.broker_metadata_acl() OR NOT snapshot_v1.broker_metadata_prerequisites() OR NOT snapshot_v1.recovery_is_open()
 OR expected_launch_sha IS NULL OR expected_launch_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_binding x WHERE x.broker_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.job_id,b.epoch) IS DISTINCT FROM (t,s,j,expected_epoch) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',b.tenant_id,true);PERFORM set_config('smarton.request_subject',b.subject,true);
 PERFORM set_config('smarton.broker_job',b.job_id,true);PERFORM set_config('smarton.broker_actor',b.broker_actor,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||b.tenant_id||':'||b.job_id,0))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||b.tenant_id||':'||b.job_id,0)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,b.epoch))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_request x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.stage)=(t,s,j,b.stage);
 IF NOT FOUND OR (a.plan_sha,a.request_sha,a.payload_sha) IS DISTINCT FROM (expected_plan_sha,expected_request_sha,expected_payload_sha)
 OR expected_launch_sha IS DISTINCT FROM encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex')
 OR a.expires_at<expires OR a.expires_at<=clock_timestamp() OR b.broker_actor IN (b.subject,a.reviewer_actor) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 RETURN expires>clock_timestamp() AND EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha,x.payload_sha)=(t,s,j,a.request_sha,a.payload_sha));
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.attest_broker_launch(text,text,text,bigint,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.request_broker_launch(expected_epoch bigint,expected_plan_sha text,expected_request_sha text,expected_payload_sha text,challenge_sha text,expires timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_broker_binding%ROWTYPE;a snapshot_v1.manifest_launch_approval%ROWTYPE;o snapshot_v1.manifest_launch_observed%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.broker_metadata_acl() OR NOT snapshot_v1.broker_metadata_prerequisites() OR NOT snapshot_v1.recovery_is_open() OR challenge_sha IS NULL OR challenge_sha!~'^[a-f0-9]{64}$' OR expires IS NULL OR expires<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_binding x WHERE x.broker_login=session_user;IF NOT FOUND OR b.epoch IS DISTINCT FROM expected_epoch THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',b.tenant_id,true);PERFORM set_config('smarton.request_subject',b.subject,true);PERFORM set_config('smarton.broker_job',b.job_id,true);PERFORM set_config('smarton.broker_actor',b.broker_actor,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||b.tenant_id||':'||b.job_id,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||b.tenant_id||':'||b.job_id,0)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(b.tenant_id,b.subject,b.job_id,b.epoch)) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(b.tenant_id,b.subject,b.job_id)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.stage)=(b.tenant_id,b.subject,b.job_id,b.stage);
 IF NOT FOUND OR (a.plan_sha,a.request_sha,a.payload_sha) IS DISTINCT FROM (expected_plan_sha,expected_request_sha,expected_payload_sha) OR a.expires_at<expires OR b.broker_actor IN (b.subject,a.reviewer_actor) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(b.tenant_id,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha,x.payload_sha)=(b.tenant_id,b.subject,b.job_id,a.request_sha,a.payload_sha);
 IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_broker_request VALUES(b.tenant_id,b.subject,b.job_id,b.epoch,b.broker_actor,b.stage,challenge_sha,encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),a.plan_sha,a.request_sha,a.payload_sha,o.attempt_id,expires,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_broker_launch(bigint,text,text,text,text,timestamptz) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.broker_consume_launch(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_broker_binding%ROWTYPE;a snapshot_v1.manifest_launch_approval%ROWTYPE;o snapshot_v1.manifest_launch_observed%ROWTYPE;r snapshot_v1.manifest_broker_request%ROWTYPE;attempt snapshot_v1.role_attempt%ROWTYPE;p jsonb;ok boolean;h text;
BEGIN
 -- No direct worker grant in this proposal. A future reviewed broker-exclusive
 -- callback must own the canonical session; it is NOT a TLS attestation.
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0'
 OR NOT snapshot_v1.broker_metadata_prerequisites() OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.broker_job',j,true);PERFORM set_config('smarton.launch_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.broker_actor,x.stage)=(t,s,j,expected_epoch,h,b.broker_actor,b.stage);
 IF NOT FOUND OR r.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.stage)=(t,s,j,b.stage);
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR r.expires_at>a.expires_at OR r.launch_sha IS DISTINCT FROM encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') OR (r.plan_sha,r.request_sha,r.payload_sha) IS DISTINCT FROM (a.plan_sha,a.request_sha,a.payload_sha) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.stage,x.reviewer_actor)=(t,s,j,b.stage,a.reviewer_actor) AND x.reviewer_login='customer_strategy_launch_reviewer') THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.manifest_launch_observed x WHERE (x.tenant_id,x.subject,x.job_id,x.attempt_id,x.request_sha,x.payload_sha)=(t,s,j,r.attempt_id,r.request_sha,r.payload_sha);
 IF NOT FOUND THEN RETURN false;END IF;
 p:=snapshot_v1.manifest_launch_plan(t,s,j,b.stage);
 IF p IS NULL OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro)
 IS DISTINCT FROM (p->>'request_key',p->>'plan_sha',p->>'source_sha',p->>'request_sha',p->>'payload_sha',p->>'configuration_sha',p->>'credential_ref',(p->>'credential_generation')::bigint,p->>'provider',p->>'model',(p->>'cap_micro')::bigint)
 OR b.broker_actor IN (s,a.reviewer_actor,p->>'owner_actor',p->>'operator_actor',p->>'worker_actor') OR (p->>'generation')::bigint IS DISTINCT FROM g OR p->>'worker_actor' IS DISTINCT FROM worker THEN RETURN false;END IF;
 PERFORM set_config('smarton.broker_actor',b.broker_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,b.broker_actor,'customer_strategy_transport_broker',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.launch_actor',a.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership x WHERE (x.tenant_id,x.subject,x.member_role,x.active)=(t,a.reviewer_actor,'customer_strategy_launch_approver',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO attempt FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.lease_generation,x.attempt_id,x.request_sha256,x.state)=(t,s,j,worker,g,r.attempt_id,r.request_sha,'PRESEND') FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 CASE b.stage
 WHEN 'A01' THEN ok:=snapshot_v1.manifest_a01_runtime_current(t,s,j,worker,g,r.request_sha);
 WHEN 'A02' THEN ok:=snapshot_v1.manifest_a02_runtime_current(t,s,j,worker,g,r.request_sha);
 WHEN 'A13' THEN ok:=snapshot_v1.manifest_a13_runtime_current(t,s,j,worker,g,r.request_sha);
 WHEN 'A14' THEN ok:=snapshot_v1.manifest_a14_runtime_current(t,s,j,worker,g,r.request_sha);
 END CASE;
 IF ok IS DISTINCT FROM true OR r.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 -- Runtime validator holds current canonical owner/source/hold/key locks until
 -- this exact single-use record commits; never an authorization for bytes.
 INSERT INTO snapshot_v1.manifest_broker_consumed VALUES(t,s,j,expected_epoch,h,r.attempt_id,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.broker_mark_unknown(expected_epoch bigint,challenge_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_broker_binding%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.broker_metadata_acl() OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_binding x WHERE x.broker_login=session_user;IF NOT FOUND OR b.epoch IS DISTINCT FROM expected_epoch THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',b.tenant_id,true);PERFORM set_config('smarton.request_subject',b.subject,true);PERFORM set_config('smarton.broker_job',b.job_id,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||b.tenant_id||':'||b.job_id,0)) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha)=(b.tenant_id,b.subject,b.job_id,b.epoch,broker_mark_unknown.challenge_sha)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_broker_unknown VALUES(b.tenant_id,b.subject,b.job_id,b.epoch,challenge_sha,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_mark_unknown(bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_transport_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_broker_launch(bigint,text,text,text,text,timestamptz),snapshot_v1.broker_mark_unknown(bigint,text),snapshot_v1.attest_broker_launch(text,text,text,bigint,text,text,text,text,timestamptz) TO customer_strategy_transport_broker;
COMMIT;
