-- Review-only A14 distinct owner-enable, same-XID dispatch and durable pre-wire admission.
-- This is a prospective overlay. Canonical transport remains stopped until the exact
-- composed catalog is independently verified; no production grants are installed here.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN IF snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'exact A14 stage broker prerequisite';END IF;END $pre$;
CREATE TABLE snapshot_v1.manifest_stage_a14_send_enable(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL CHECK(epoch>0),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id), FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_broker_binding(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_stage_a14_dispatch_scope(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,epoch bigint NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),model text NOT NULL,
 transaction_id xid8 NOT NULL,armed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),UNIQUE(tenant_id,subject,job_id,epoch),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_a14_stage_broker_consumed(tenant_id,subject,job_id,epoch));
CREATE TABLE snapshot_v1.manifest_stage_a14_wire_admission(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 epoch bigint NOT NULL CHECK(epoch>0),worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 attempt_id text NOT NULL CHECK(attempt_id~'^[a-f0-9]{32}$'),request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),credential_ref text NOT NULL,credential_generation bigint NOT NULL CHECK(credential_generation>0),
 model text NOT NULL,challenge_sha text NOT NULL CHECK(challenge_sha~'^[a-f0-9]{64}$'),correlation text NOT NULL CHECK(correlation~'^smarton-review-[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL,transaction_id xid8 NOT NULL,state text NOT NULL CHECK(state='MAY_HAVE_SENT'),admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(correlation),
 FOREIGN KEY(tenant_id,subject,job_id,epoch) REFERENCES snapshot_v1.manifest_stage_a14_dispatch_scope(tenant_id,subject,job_id,epoch));
DO $pol$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_stage_a14_send_enable','manifest_stage_a14_dispatch_scope','manifest_stage_a14_wire_admission'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY stage_a14_wire_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''role_attempt_runtime'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_broker_epoch'',true))',tab);
 END LOOP;
 CREATE POLICY stage_a14_wire_enable_insert ON snapshot_v1.manifest_stage_a14_send_enable FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_broker_job',true) AND epoch::text=current_setting('smarton.a14_stage_broker_epoch',true));
 CREATE POLICY stage_a14_wire_enable_delete ON snapshot_v1.manifest_stage_a14_send_enable FOR DELETE TO snapshot_owner USING(session_user='snapshot_owner' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_broker_job',true) AND epoch::text=current_setting('smarton.a14_stage_broker_epoch',true));
 CREATE POLICY stage_a14_wire_enable_lock ON snapshot_v1.manifest_stage_a14_send_enable FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_broker_job',true) AND epoch::text=current_setting('smarton.a14_stage_broker_epoch',true)) WITH CHECK(false);
 FOREACH tab IN ARRAY ARRAY['manifest_stage_a14_dispatch_scope','manifest_stage_a14_wire_admission'] LOOP
 EXECUTE format('CREATE POLICY stage_a14_wire_append ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''role_attempt_runtime'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.a14_stage_broker_job'',true) AND epoch::text=current_setting(''smarton.a14_stage_broker_epoch'',true))',tab);
 END LOOP;
END $pol$;
CREATE FUNCTION snapshot_v1.stage_a14_wire_authority(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text)
 RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;b snapshot_v1.manifest_a14_stage_broker_request%ROWTYPE;a snapshot_v1.manifest_a14_stage_launch_approval%ROWTYPE;e snapshot_v1.manifest_stage_a14_send_enable%ROWTYPE;v jsonb;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR g IS DISTINCT FROM 1::bigint OR ep IS NULL OR ep<1 OR octet_length(challenge) IS DISTINCT FROM 32 OR r IS NULL OR p IS NULL OR m IS NULL OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_launch:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN NULL;END IF;
 h:=encode(sha256(challenge),'hex');q:=snapshot_v1.a14_stage_broker_metadata_authority(t,s,j,ep);
 IF q IS NULL OR (q->>'worker_actor',(q->>'generation')::bigint,q->>'request_sha',q->>'payload_sha') IS DISTINCT FROM (w,g,r,p) THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.manifest_a14_stage_broker_request x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.challenge_sha,x.stage)=(t,s,j,ep,h,'A14');
 IF NOT FOUND OR (b.broker_actor,b.launch_sha,b.plan_sha,b.source_sha,b.request_sha,b.payload_sha,b.attempt_id,b.worker_actor,b.lease_generation) IS DISTINCT FROM (q->>'broker_actor',q->>'launch_sha',q->>'plan_sha',q->>'source_sha',r,p,q->>'attempt_id',w,g) OR b.expires_at<=clock_timestamp() OR b.expires_at>to_timestamp((q->>'expires_at')::bigint) OR NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_consumed c WHERE (c.tenant_id,c.subject,c.job_id,c.epoch,c.challenge_sha,c.attempt_id)=(t,s,j,ep,h,b.attempt_id)) THEN RETURN NULL;END IF;
 SELECT * INTO a FROM snapshot_v1.manifest_a14_stage_launch_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.stage)=(t,s,j,ep,'A14');
 IF NOT FOUND OR a.provider IS DISTINCT FROM 'openai' OR a.model IS DISTINCT FROM m OR a.expires_at<=clock_timestamp() THEN RETURN NULL;END IF;
 SELECT * INTO e FROM snapshot_v1.manifest_stage_a14_send_enable x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep) FOR SHARE NOWAIT;
 IF NOT FOUND OR e.launch_sha IS DISTINCT FROM b.launch_sha OR e.expires_at<=clock_timestamp() OR e.expires_at>b.expires_at THEN RETURN NULL;END IF;
 v:=snapshot_v1.stage_a14_launch_plan(t,s,j,ep);
 IF v IS NULL OR v->>'attempt_state' IS DISTINCT FROM 'PRESEND' OR (a.request_key,a.plan_sha,a.source_sha,a.request_sha,a.payload_sha,a.configuration_sha,a.credential_ref,a.credential_generation,a.provider,a.model,a.cap_micro,a.worker_actor,a.lease_generation,a.attempt_id) IS DISTINCT FROM (v->>'request_key',v->>'plan_sha',v->>'source_sha',v->>'request_sha',v->>'payload_sha',v->>'configuration_sha',v->>'credential_ref',(v->>'credential_generation')::bigint,v->>'provider',v->>'model',(v->>'cap_micro')::bigint,v->>'worker_actor',(v->>'generation')::bigint,v->>'attempt_id') OR snapshot_v1.manifest_a14_runtime_current(t,s,j,w,g,r) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.attempt_current_row(t,s,j,w,g)) THEN RETURN NULL;END IF;
 RETURN q||jsonb_build_object('configuration_sha',a.configuration_sha,'credential_ref',a.credential_ref,'credential_generation',a.credential_generation,'expires_at',floor(extract(epoch FROM least(e.expires_at,b.expires_at,a.expires_at)))::bigint);
END;$f$;
CREATE FUNCTION snapshot_v1.stage_a14_arm_dispatch(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;
BEGIN
 IF snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 -- Consume the one-shot challenge inside this very transaction. A prior consumption cannot arm.
 IF snapshot_v1.consume_stage_a14_broker(t,s,j,w,g,ep,challenge) IS DISTINCT FROM true THEN RETURN false;END IF;
 q:=snapshot_v1.stage_a14_wire_authority(t,s,j,w,g,ep,challenge,r,p,m); IF q IS NULL THEN RAISE EXCEPTION 'stage wire authority unavailable after consume' USING ERRCODE='42501';END IF;
 INSERT INTO snapshot_v1.manifest_stage_a14_dispatch_scope(tenant_id,subject,job_id,epoch,worker_actor,generation,request_sha,payload_sha,model,transaction_id) VALUES(t,s,j,ep,w,g,r,p,m,pg_current_xact_id()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.stage_a14_dispatch_scope_current(t text,s text,j text,w text,g bigint,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ep bigint;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR pg_current_xact_id_if_assigned() IS NULL OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 IF coalesce(current_setting('smarton.a14_stage_broker_epoch',true),'')!~'^[0-9]{1,18}$' THEN RETURN false;END IF;
 ep:=current_setting('smarton.a14_stage_broker_epoch',true)::bigint;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_broker_job',j,true);PERFORM set_config('smarton.a14_stage_launch_job',j,true);PERFORM set_config('smarton.a14_stage_launch_epoch',ep::text,true);
 RETURN EXISTS(SELECT FROM snapshot_v1.manifest_stage_a14_dispatch_scope x JOIN snapshot_v1.manifest_stage_a14_send_enable e USING(tenant_id,subject,job_id,epoch) JOIN snapshot_v1.manifest_a14_stage_broker_request q USING(tenant_id,subject,job_id,epoch) JOIN snapshot_v1.manifest_a14_stage_broker_consumed c USING(tenant_id,subject,job_id,epoch) JOIN snapshot_v1.manifest_a14_stage_launch_approval a USING(tenant_id,subject,job_id,epoch) WHERE (x.tenant_id,x.subject,x.job_id,x.epoch)=(t,s,j,ep) AND x.transaction_id=pg_current_xact_id_if_assigned() AND q.stage='A14' AND a.stage='A14' AND a.provider='openai' AND a.model=x.model AND q.launch_sha=e.launch_sha AND q.launch_sha=encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') AND q.challenge_sha=c.challenge_sha AND q.attempt_id=c.attempt_id AND e.expires_at>clock_timestamp() AND e.expires_at<=q.expires_at AND q.expires_at<=a.expires_at AND a.expires_at>clock_timestamp() AND (q.request_sha,q.payload_sha,a.request_sha,a.payload_sha)=(x.request_sha,x.payload_sha,x.request_sha,x.payload_sha) AND (q.worker_actor,q.lease_generation)=(x.worker_actor,x.generation) AND x.worker_actor=current_setting('smarton.attempt_worker',true) AND (w IS NULL OR x.worker_actor=w) AND (g IS NULL OR x.generation=g) AND (r IS NULL OR x.request_sha=r) AND (p IS NULL OR x.payload_sha=p) AND (m IS NULL OR x.model=m) AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_broker_disabled d WHERE (d.tenant_id,d.subject,d.job_id,d.epoch)=(t,s,j,ep)) AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_a14_stage_launch_revoked d WHERE (d.tenant_id,d.subject,d.job_id,d.epoch)=(t,s,j,ep)));
END;$f$;
CREATE FUNCTION snapshot_v1.stage_a14_admit_wire(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;h text;
BEGIN
 IF snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 q:=snapshot_v1.stage_a14_wire_authority(t,s,j,w,g,ep,challenge,r,p,m);IF q IS NULL OR snapshot_v1.stage_a14_dispatch_scope_current(t,s,j,w,g,r,p,m) IS DISTINCT FROM true OR NOT EXISTS(SELECT FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.configuration_sha256)=(t,s,j,r,p,q->>'configuration_sha')) THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');
 INSERT INTO snapshot_v1.manifest_stage_a14_wire_admission(tenant_id,subject,job_id,epoch,worker_actor,generation,attempt_id,request_sha,payload_sha,configuration_sha,credential_ref,credential_generation,model,challenge_sha,correlation,expires_at,transaction_id,state)
 VALUES(t,s,j,ep,w,g,q->>'attempt_id',r,p,q->>'configuration_sha',q->>'credential_ref',(q->>'credential_generation')::bigint,m,h,'smarton-review-'||encode(sha256(convert_to('openai-loopback-review-v1','UTF8')||decode('00','hex')||decode(r,'hex')),'hex'),to_timestamp((q->>'expires_at')::bigint),pg_current_xact_id(),'MAY_HAVE_SENT') ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.stage_a14_committed_wire_current(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q jsonb;h text;
BEGIN
 IF snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 q:=snapshot_v1.stage_a14_wire_authority(t,s,j,w,g,ep,challenge,r,p,m);IF q IS NULL THEN RETURN false;END IF;
 h:=encode(sha256(challenge),'hex');
 RETURN EXISTS(SELECT FROM snapshot_v1.manifest_stage_a14_wire_admission z JOIN snapshot_v1.manifest_stage_a14_dispatch_scope x USING(tenant_id,subject,job_id,epoch) JOIN snapshot_v1.production_dispatch d USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.epoch,z.worker_actor,z.generation,z.attempt_id,z.request_sha,z.payload_sha,z.model,z.challenge_sha)=(t,s,j,ep,w,g,q->>'attempt_id',r,p,m,h)
 AND (z.configuration_sha,z.credential_ref,z.credential_generation)=(q->>'configuration_sha',q->>'credential_ref',(q->>'credential_generation')::bigint)
 AND (d.request_sha256,d.payload_sha256,d.configuration_sha256)=(r,p,q->>'configuration_sha') AND (x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model)=(w,g,r,p,m)
 AND x.transaction_id=z.transaction_id AND z.transaction_id<>pg_current_xact_id() AND z.expires_at>clock_timestamp() AND z.expires_at<=to_timestamp((q->>'expires_at')::bigint) AND z.state='MAY_HAVE_SENT');
END;$f$;
CREATE FUNCTION snapshot_v1.stage_a14_finish_wire_unknown(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE z snapshot_v1.manifest_stage_a14_wire_admission%ROWTYPE;a snapshot_v1.role_attempt%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR octet_length(challenge) IS DISTINCT FROM 32 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' OR snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.a14_stage_broker_job',j,true);PERFORM set_config('smarton.a14_stage_broker_epoch',ep::text,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0)) THEN RETURN false;END IF;
 SELECT * INTO z FROM snapshot_v1.manifest_stage_a14_wire_admission x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model,x.challenge_sha)=(t,s,j,ep,w,g,r,p,m,encode(sha256(challenge),'hex')) AND x.transaction_id<>pg_current_xact_id() AND x.state='MAY_HAVE_SENT';
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.lease_generation,x.attempt_id,x.request_sha256,x.state)=(t,s,j,w,g,z.attempt_id,r,'PRESEND');
 IF NOT FOUND THEN RETURN false;END IF;
 RETURN snapshot_v1.finish_role_attempt(t,s,j,w,g,a.attempt_id,a.reservation_id,a.authority_sha256,r,'UNKNOWN_EXTERNAL',NULL,NULL,NULL,NULL,NULL) IS NOT DISTINCT FROM 'UNKNOWN_EXTERNAL';
END;$f$;
CREATE FUNCTION snapshot_v1.stage_a14_wire_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_stage_a14_send_enable','manifest_stage_a14_dispatch_scope','manifest_stage_a14_wire_admission') AND c.relkind='r'),
 pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<default>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||r.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM rel r JOIN pg_policy p ON p.polrelid=r.oid
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 UNION ALL SELECT 'internal-trigger|'||r.relname||'|'||c.conname||'|'||t.tgtype||'|'||t.tgenabled::text||'|'||t.tgdeferrable||'|'||t.tginitdeferred FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid JOIN pg_constraint c ON c.oid=t.tgconstraint WHERE t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
CREATE FUNCTION snapshot_v1.stage_a14_wire_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.a14_stage_broker_prereqs() IS TRUE
 AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname='customer_strategy_a14_stage_transport_broker' AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a14_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege('customer_strategy_a14_stage_transport_broker',p.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.a14_stage_broker_prereqs()') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='03fee87ca81dcc3c2ceda00f073dd4a85fdeaf0f0a87f4265b96217b21a3016e')
 AND (SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grantable AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a14_wire_authority(text,text,text,text,bigint,bigint,bytea,text,text,text)','f894732aa289160e985ee407ab231e37b34612df36dadcbbb2735c401c51b75b',false,'v',false),
 ('snapshot_v1.stage_a14_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','918397f952e9559e0e48ec5afaaf4fe1d4ef7a71300db6571835489e8cd0721a',true,'v',false),
 ('snapshot_v1.stage_a14_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','0c3e7ff00aee7182e4bfec2549179caf1d3cb068f214304f14a39b263084cbc6',false,'v',false),
 ('snapshot_v1.stage_a14_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','3cf4f2b2f84fc9a78ed9bb506b94df5be06e35b5fb04a11d4353c21b14a1afa8',true,'v',false),
 ('snapshot_v1.stage_a14_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','c85dd7d6c5dc029e4db7c6e02bcc4ba183653456fbfe3ea256f0597ab259ece6',true,'v',false),
 ('snapshot_v1.stage_a14_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)','fe0ba93f2310e50a812f1f79e3837fa77d8de7c144244bea2075f4215f4fdb95',true,'v',false),
 ('snapshot_v1.stage_a14_wire_catalog_fingerprint()','c132a40e6b0c61917bed02b752532e6b7052e335253822b07e5fb9979698147a',false,'s',false)
 ) v(sig,digest,definer,volatility,grantable) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=3 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_a14_send_enable'::regclass,'snapshot_v1.manifest_stage_a14_dispatch_scope'::regclass,'snapshot_v1.manifest_stage_a14_wire_admission'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND snapshot_v1.stage_a14_wire_catalog_fingerprint() IS NOT DISTINCT FROM 'c83412daaa0c7512f617e18fd6c201b2e3c3bd32e57a74ef365f0bdd0f2271cf';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a14_wire_authority(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a14_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a14_dispatch_scope_current(text,text,text,text,bigint,text,text,text),snapshot_v1.stage_a14_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a14_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a14_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a14_wire_catalog_fingerprint(),snapshot_v1.stage_a14_wire_prereqs() FROM PUBLIC;
-- No execution grants; no canonical transport changes. Exact default-dormant profile.
DO $post$ BEGIN IF snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'exact A14 stage-wire prerequisites fingerprint=%',snapshot_v1.stage_a14_wire_catalog_fingerprint();END IF;END $post$;
COMMIT;
