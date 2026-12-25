-- Review-only candidate durable prewire admission and postcommit private revalidation.
-- No production privileges or provider endpoints; actual loopback proof separate.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN IF snapshot_v1.broker_metadata_prerequisites() IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.broker_dispatch_scope_current(text,text,text,text,bigint,text,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='ebec18ee6096b8eda7278782f9bf15165856e91eb8b1eae2794a182a95cb732a') THEN RAISE EXCEPTION 'exact dispatch profile prerequisite';END IF;END $p$;
CREATE TABLE snapshot_v1.manifest_broker_wire_admission(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 epoch bigint NOT NULL CHECK(epoch>0),worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 attempt_id text NOT NULL,request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),credential_ref text NOT NULL,credential_generation bigint NOT NULL CHECK(credential_generation>0),
 model text NOT NULL,challenge_sha text NOT NULL CHECK(challenge_sha~'^[a-f0-9]{64}$'),correlation text NOT NULL CHECK(correlation~'^smarton-review-[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL,transaction_id xid8 NOT NULL,state text NOT NULL CHECK(state='MAY_HAVE_SENT'),admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(correlation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_broker_dispatch_scope(tenant_id,subject,job_id)
);
ALTER TABLE snapshot_v1.manifest_broker_wire_admission ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_broker_wire_admission FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_broker_wire_admission FROM PUBLIC;
CREATE POLICY broker_wire_admission_read ON snapshot_v1.manifest_broker_wire_admission FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
CREATE POLICY broker_wire_admission_insert ON snapshot_v1.manifest_broker_wire_admission FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
CREATE FUNCTION snapshot_v1.broker_wire_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_broker_send_enable','manifest_broker_dispatch_scope','manifest_broker_wire_admission') AND c.relkind='r'),
 pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<default>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||r.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM rel r JOIN pg_policy p ON p.polrelid=r.oid
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 UNION ALL SELECT 'internal-trigger|'||r.relname||'|'||c.conname||'|'||t.tgtype||'|'||t.tgenabled::text||'|'||t.tgdeferrable||'|'||t.tginitdeferred FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid JOIN pg_constraint c ON c.oid=t.tgconstraint WHERE t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
CREATE FUNCTION snapshot_v1.broker_admit_wire(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.manifest_launch_approval%ROWTYPE;b snapshot_v1.manifest_broker_request%ROWTYPE;e snapshot_v1.manifest_broker_send_enable%ROWTYPE;d snapshot_v1.production_dispatch%ROWTYPE;h text;
BEGIN
 IF snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.broker_consumed_current(t,s,j,w,g,ep,challenge,r,p,m) IS DISTINCT FROM true OR snapshot_v1.broker_dispatch_scope_current(t,s,j,w,g,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.stage)=(t,s,j,'A01');IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO e FROM snapshot_v1.manifest_broker_send_enable x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO d FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.configuration_sha256)=(t,s,j,r,p,a.configuration_sha);IF NOT FOUND THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');
 INSERT INTO snapshot_v1.manifest_broker_wire_admission(tenant_id,subject,job_id,epoch,worker_actor,generation,attempt_id,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,model,challenge_sha,correlation,expires_at,transaction_id,state)
 VALUES(t,s,j,ep,w,g,b.attempt_id,r,p,a.configuration_sha,a.credential_ref,a.credential_generation,m,h,'smarton-review-'||encode(sha256(convert_to('openai-loopback-review-v1','UTF8')||decode('00','hex')||decode(r,'hex')),'hex'),least(e.expires_at,b.expires_at,a.expires_at),pg_current_xact_id(),'MAY_HAVE_SENT') ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.broker_committed_wire_current(t text,s text,j text,worker text,g bigint,expected_epoch bigint,challenge bytea,expected_request text,expected_payload text,expected_model text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_broker_binding%ROWTYPE;a snapshot_v1.manifest_launch_approval%ROWTYPE;o snapshot_v1.manifest_launch_observed%ROWTYPE;r snapshot_v1.manifest_broker_request%ROWTYPE;attempt snapshot_v1.role_attempt%ROWTYPE;p jsonb;ok boolean;h text;
BEGIN
 -- Private postcommit witness: durable admission must predate this transaction.
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0'
 OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.broker_job',j,true);PERFORM set_config('smarton.launch_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_broker_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch);IF NOT FOUND OR b.stage IS DISTINCT FROM 'A01' THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.manifest_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.broker_actor,x.stage)=(t,s,j,expected_epoch,h,b.broker_actor,b.stage);
 IF NOT FOUND OR r.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_disabled x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,expected_epoch)) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_consumed x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.attempt_id)=(t,s,j,expected_epoch,h,r.attempt_id)) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_launch_revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.stage)=(t,s,j,b.stage);
 IF NOT FOUND OR a.provider IS DISTINCT FROM 'openai' OR a.model IS DISTINCT FROM expected_model OR (r.request_sha,r.payload_sha) IS DISTINCT FROM (expected_request,expected_payload) OR a.expires_at<=clock_timestamp() OR r.expires_at>a.expires_at OR r.launch_sha IS DISTINCT FROM encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') OR (r.plan_sha,r.request_sha,r.payload_sha) IS DISTINCT FROM (a.plan_sha,a.request_sha,a.payload_sha) THEN RETURN false;END IF;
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
 ok:=snapshot_v1.manifest_a01_runtime_current(t,s,j,worker,g,r.request_sha);
 IF ok IS DISTINCT FROM true OR r.expires_at<=clock_timestamp() OR NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,s,j,worker,g)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.manifest_broker_send_enable e JOIN snapshot_v1.manifest_broker_dispatch_scope x USING(tenant_id,subject,job_id,epoch)
 JOIN snapshot_v1.manifest_broker_wire_admission z USING(tenant_id,subject,job_id,epoch)
 JOIN snapshot_v1.production_dispatch d USING(tenant_id,subject,job_id)
 WHERE (e.tenant_id,e.subject,e.job_id,e.epoch)=(t,s,j,expected_epoch) AND e.stage='A01' AND e.launch_sha=r.launch_sha
 AND e.expires_at>clock_timestamp() AND z.expires_at<=e.expires_at AND z.expires_at>clock_timestamp()
 AND x.transaction_id=z.transaction_id AND z.transaction_id<>pg_current_xact_id() AND z.challenge_sha=h AND z.attempt_id=r.attempt_id
 AND (x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model)=(worker,g,expected_request,expected_payload,expected_model)
 AND (z.worker_actor,z.generation,z.request_sha,z.payload_sha,z.model,z.configuration_sha,z.credential_ref,z.credential_generation)=(worker,g,expected_request,expected_payload,expected_model,a.configuration_sha,a.credential_ref,a.credential_generation)
 AND (d.request_sha256,d.payload_sha256,d.configuration_sha256)=(expected_request,expected_payload,a.configuration_sha)
 AND z.state='MAY_HAVE_SENT' FOR SHARE OF e NOWAIT;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.broker_finish_wire_unknown(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.role_attempt%ROWTYPE;z snapshot_v1.manifest_broker_wire_admission%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.broker_job',j,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO z FROM snapshot_v1.manifest_broker_wire_admission x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model,x.challenge_sha)=(t,s,j,ep,w,g,r,p,m,encode(sha256(challenge),'hex')) AND x.transaction_id<>pg_current_xact_id() AND x.state='MAY_HAVE_SENT';
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.lease_generation,x.attempt_id,x.request_sha256,x.state)=(t,s,j,w,g,z.attempt_id,r,'PRESEND');
 IF NOT FOUND THEN RETURN false;END IF;
 RETURN snapshot_v1.finish_role_attempt(t,s,j,w,g,a.attempt_id,a.reservation_id,a.authority_sha256,r,'UNKNOWN_EXTERNAL',NULL,NULL,NULL,NULL,NULL) IS NOT DISTINCT FROM 'UNKNOWN_EXTERNAL';
END;$f$;
CREATE FUNCTION snapshot_v1.broker_wire_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.broker_metadata_prerequisites() IS TRUE
 AND (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grantable AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.attempt_current_row(text,text,text,text,bigint)','d3540784d99654df06997a7025dfb7045973b217f2a93c9622bc1b549ff6a0ff',false,'v',false),
 ('snapshot_v1.broker_wire_catalog_fingerprint()','fa1beebf4eb781a7741a9bda6bc300ba4c82bb0910124b069a2d6aae3867f145',false,'s',false),
 ('snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','ec0d0ece9bcf70ba59c4cb5e0420d49c648116231f0ac33a311679a02fe0d449',true,'v',true),
 ('snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','688f1196379c29e77e2f6ef2f100e7a97d57b5b4eddd008b7b7b9322f1aad9e3',true,'v',true),
 ('snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)','92374d82c0e77c15137aa1abd382aa35ccfa3c09a60d9ee4190ab79771b61f75',true,'v',true)
 ) v(sig,digest,definer,volatility,grantable) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=3 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_broker_send_enable'::regclass,'snapshot_v1.manifest_broker_dispatch_scope'::regclass,'snapshot_v1.manifest_broker_wire_admission'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND snapshot_v1.broker_wire_catalog_fingerprint() IS NOT DISTINCT FROM '19da56c10dc8c16df987c89834827ae30420e17fad285732a531772a26c64bbf';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_wire_catalog_fingerprint(),snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.broker_wire_prereqs() FROM PUBLIC;
DO $p$ BEGIN IF snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'wire review prerequisites fingerprint=% metadata=% canonical=%',snapshot_v1.broker_wire_catalog_fingerprint(),snapshot_v1.broker_metadata_prerequisites(),(SELECT jsonb_build_object('digest',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),'acl',p.proacl,'owner',pg_get_userbyid(p.proowner),'definer',p.prosecdef,'volatile',p.provolatile,'config',p.proconfig) FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.attempt_current_row(text,text,text,text,bigint)'));END IF;END $p$;
COMMIT;
