-- Fictional-only diagnostic overlay. Not a product migration.
-- Does not change normal provider send fence or issue a canonical provider permit.
-- Separate bound transport/reviewer logins can record only fictional diagnostic evidence.
BEGIN;
DO $pre$ BEGIN
 IF current_database()<>'smarton_w07_service' OR current_user<>'smarton_ci'
 OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper)
 OR (SELECT count(*) FROM pg_roles x WHERE rolname IN ('customer_strategy_a01_fixture_transport','customer_strategy_a01_fixture_reviewer') AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=x.oid OR am.roleid=x.oid))<>2 THEN RAISE EXCEPTION 'fictional A01 isolated prerequisites';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.customer_strategy_a01_fixture_permission(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 tenant_id snapshot_v1.label NOT NULL CHECK(tenant_id='Lale'),subject snapshot_v1.label NOT NULL CHECK(subject='Okur'),request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL,plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),
 tls_peer_sha text NOT NULL CHECK(tls_peer_sha~'^[a-f0-9]{64}$'),expires_at timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest_a01_prepared(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_manifest_a01_prepared(tenant_id,subject,job_id));
CREATE TABLE snapshot_v1.customer_strategy_a01_fixture_event(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 kind text NOT NULL CHECK(kind IN ('CONSUMED','PRESEND','RESULT','ACCEPTED','UNKNOWN')),data jsonb NOT NULL,digest text NOT NULL CHECK(digest=encode(sha256(convert_to(data::text,'UTF8')),'hex')),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(tenant_id,subject,request_key,kind),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest_a01_prepared(tenant_id,subject,request_key));
ALTER TABLE snapshot_v1.customer_strategy_a01_fixture_permission ENABLE ROW LEVEL SECURITY;ALTER TABLE snapshot_v1.customer_strategy_a01_fixture_permission FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_a01_fixture_event ENABLE ROW LEVEL SECURITY;ALTER TABLE snapshot_v1.customer_strategy_a01_fixture_event FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_a01_fixture_permission,snapshot_v1.customer_strategy_a01_fixture_event FROM PUBLIC;
CREATE POLICY fixture_a01_permission_read ON snapshot_v1.customer_strategy_a01_fixture_permission FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','customer_strategy_a01_fixture_transport','customer_strategy_a01_fixture_reviewer'));
CREATE POLICY fixture_a01_permission_offline ON snapshot_v1.customer_strategy_a01_fixture_permission FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY fixture_a01_event_read ON snapshot_v1.customer_strategy_a01_fixture_event FOR SELECT TO snapshot_owner USING(session_user IN ('customer_strategy_a01_fixture_transport','customer_strategy_a01_fixture_reviewer') AND tenant_id='Lale' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),''));
CREATE POLICY fixture_a01_event_insert ON snapshot_v1.customer_strategy_a01_fixture_event FOR INSERT TO snapshot_owner WITH CHECK(tenant_id='Lale' AND subject='Okur' AND request_key=nullif(current_setting('smarton.fixture_root',true),'') AND ((session_user='customer_strategy_a01_fixture_transport' AND kind IN ('CONSUMED','PRESEND','RESULT','UNKNOWN')) OR (session_user='customer_strategy_a01_fixture_reviewer' AND kind='ACCEPTED')));
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_a01_prepared','customer_strategy_manifest_used','customer_strategy_manifest_revoked','customer_strategy_principal','customer_strategy_limit','membership','queue_grant','queue_job','a01_public_approval','a01_public_snapshot','a01_public_revocation','a01_hold_approval','a01_hold_binding','role_attempt_grant','role_attempt','production_provider_approval','deepseek_approval','production_dispatch','deepseek_dispatch_binding','deepseek_presend','reservation','outbox','deepseek_vault','deepseek_execution_configuration'] LOOP
 EXECUTE format('CREATE POLICY fixture_a01_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_a01_fixture_transport'',''customer_strategy_a01_fixture_reviewer'') AND tenant_id=''Lale'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','membership','queue_grant','queue_job','role_attempt_grant','role_attempt','production_provider_approval','deepseek_approval','reservation','outbox','deepseek_vault','deepseek_execution_configuration'] LOOP
 EXECUTE format('CREATE POLICY fixture_a01_scope_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN (''customer_strategy_a01_fixture_transport'',''customer_strategy_a01_fixture_reviewer'') AND tenant_id=''Lale'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
END $p$;

CREATE FUNCTION snapshot_v1.fixture_a01_source_proof(t text,s text,j text,g snapshot_v1.role_attempt_grant) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a snapshot_v1.a01_public_approval%ROWTYPE;v snapshot_v1.a01_public_snapshot%ROWTYPE;ids text[];rid text;seen text[]:=ARRAY[]::text[];
 rows_value jsonb:='[]'::jsonb;digests jsonb:='[]'::jsonb;captured bigint;n bigint;stop bigint:=253402300799;
BEGIN
 IF session_user NOT IN ('customer_strategy_a01_fixture_transport','customer_strategy_a01_fixture_reviewer') THEN RETURN NULL;END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a01_public_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,1);
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL;END IF;
 FOREACH rid IN ARRAY ids LOOP
  PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
  SELECT * INTO a FROM snapshot_v1.a01_public_approval x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid);
  IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
   IS DISTINCT FROM (j,g.worker_actor,1::bigint,g.scope_grant_id,g.scope_generation,g.role_job_sha256,'deepseek'::text)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid)) THEN RETURN NULL;END IF;
  SELECT * INTO v FROM snapshot_v1.a01_public_snapshot x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid);
  IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 OR a.kind=ANY(seen) THEN RETURN NULL;END IF;
  captured:=(convert_from(v.content,'UTF8')::jsonb->>'capturedAtUtcEpoch')::bigint;
  n:=floor(extract(epoch FROM clock_timestamp()));
  IF captured IS NULL OR captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN NULL;END IF;
  stop:=least(stop,a.consent_until,captured+604800);seen:=array_append(seen,a.kind);
  rows_value:=rows_value||jsonb_build_array(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at));
  digests:=digests||to_jsonb(a.normalized_sha256);
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(seen) AND 'lawful_ad_library_observations'=ANY(seen)) OR stop<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('sha',encode(sha256(convert_to(rows_value::text,'UTF8')),'hex'),'digests',digests,'expires',stop);
END;$f$;
CREATE FUNCTION snapshot_v1.fixture_a01_current(t text,s text,k text,j text) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE f snapshot_v1.customer_strategy_a01_fixture_permission%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 p snapshot_v1.customer_strategy_manifest_a01_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;
 pa snapshot_v1.production_provider_approval%ROWTYPE;da snapshot_v1.deepseek_approval%ROWTYPE;cfg snapshot_v1.deepseek_execution_configuration%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 res snapshot_v1.reservation%ROWTYPE;ob snapshot_v1.outbox%ROWTYPE;proof jsonb;w jsonb;plan_provider jsonb;stop bigint;grant_json jsonb;
BEGIN
 IF current_database()<>'smarton_w07_service' OR session_user NOT IN ('customer_strategy_a01_fixture_transport','customer_strategy_a01_fixture_reviewer') OR t IS DISTINCT FROM 'Lale' OR s IS DISTINCT FROM 'Okur' OR k IS NULL OR j IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN NULL;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc fn JOIN pg_namespace ns ON ns.oid=fn.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND
  NOT((session_user='customer_strategy_a01_fixture_transport' AND fn.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.issue_fixture_a01_permit(text,text,text,text,text,text,boolean)')::oid,to_regprocedure('snapshot_v1.record_fixture_a01_result(text,text,text,text,jsonb)')::oid,to_regprocedure('snapshot_v1.mark_fixture_a01_unknown(text,text,text,text,text,text)')::oid])) OR
  (session_user='customer_strategy_a01_fixture_reviewer' AND fn.oid=to_regprocedure('snapshot_v1.accept_fixture_a01_result(text,text,text,text,text)')::oid)) AND has_function_privilege(session_user,fn.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN NULL;END IF;
 SELECT * INTO f FROM snapshot_v1.customer_strategy_a01_fixture_permission x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND OR f.expires_at<=clock_timestamp() THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.fixture_root',k,true);
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind)=(t,s,k,'UNKNOWN')) THEN RETURN NULL;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR m.expires_at<=clock_timestamp() THEN RETURN NULL;END IF;
 w:=m.envelope->'A01';
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(t,s,k,j,f.plan_sha);
 IF NOT FOUND OR w->>'execution_plan_sha' IS DISTINCT FROM f.plan_sha OR w->>'provider'<>'deepseek' OR w->>'model'<>'deepseek-flash' THEN RETURN NULL;END IF;
 plan_provider:=p.execution_plan->'provider';
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,1) FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.fixture_only OR NOT g.kill_switch_clear OR NOT g.inputs_reviewed OR g.role<>'A01' OR g.model<>'deepseek-flash' THEN RETURN NULL;END IF;
 SELECT jsonb_object_agg(z.key,z.value) INTO grant_json FROM jsonb_each(to_jsonb(g)) z WHERE p.execution_plan->'grant'?z.key;
 IF grant_json IS DISTINCT FROM p.execution_plan->'grant' THEN RETURN NULL;END IF;
 -- The fifth identity is the independently scoped fixture reviewer, not the producer or operator.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN NULL;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A01') OR (x.subject=f.reviewer_actor AND x.member_role='artifact_reviewer_A15')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A01') OR (x.subject=f.reviewer_actor AND x.member_role='artifact_reviewer_A15')))<>5 THEN RETURN NULL;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN NULL;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind)=(t,s,k,'UNKNOWN')) THEN RETURN NULL;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,'A01')) THEN RETURN NULL;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN NULL;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='RUNNING' AND x.generation=1 AND x.lease_owner=g.worker_actor FOR SHARE;
 IF NOT FOUND OR job.lease_until IS NULL OR job.lease_until<>to_timestamp(g.lease_until) THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.authority_sha256,x.request_sha256,x.state)=(t,s,j,1,g.worker_actor,g.authority_sha256,plan_provider->>'request_sha256','PRESEND') FOR SHARE) THEN RETURN NULL;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,1) FOR SHARE;
 IF NOT FOUND OR NOT pa.active OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.owner_cap_microusd,pa.approved_input_tokens) IS DISTINCT FROM (g.authority_sha256,g.model,plan_provider->>'request_sha256',plan_provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.reserved_microusd,g.max_input_tokens)
 OR pa.input_rate_microusd_per_million<>300000 OR pa.output_rate_microusd_per_million<>1200000 THEN RETURN NULL;END IF;
 SELECT * INTO da FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,1) FOR SHARE;
 IF NOT FOUND OR NOT da.active OR da.credential_generation<>(w->>'credential_generation')::bigint OR to_jsonb(da.evidence_sha256) IS DISTINCT FROM plan_provider->'evidence_sha256' THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=da.credential_generation FOR SHARE) THEN RETURN NULL;END IF;
 SELECT * INTO cfg FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=t AND x.configuration_sha256=pa.configuration_sha256 AND x.active FOR SHARE;
 IF NOT FOUND OR cfg.rate_version<>'deepseek-peak-2026-12-24' THEN RETURN NULL;END IF;
 proof:=snapshot_v1.fixture_a01_source_proof(t,s,j,g);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha' OR (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(proof->'digests') x) IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM unnest(da.evidence_sha256) x) THEN RETURN NULL;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,k,'A01',g.reserved_microusd))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a01_hold_approval a JOIN snapshot_v1.a01_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE (a.tenant_id,a.subject,a.job_id,a.generation,a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.authority_sha,a.reservation_id,a.amount*10000,a.model,a.config_sha,a.credential_ref,a.grant_expiry,a.reservation_expiry,a.lease_until)
 =(t,s,j,1,g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)) THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN NULL;END IF;
 SELECT * INTO res FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE;
 IF NOT FOUND OR (res.kind,res.currency,res.period_start,res.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,g.reserved_microusd/10000) THEN RETURN NULL;END IF;
 SELECT * INTO ob FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE;IF NOT FOUND OR ob.state<>'HELD' THEN RETURN NULL;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.deepseek_dispatch_binding x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.deepseek_presend x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN NULL;END IF;
 stop:=least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,(proof->>'expires')::bigint,floor(extract(epoch FROM least(f.expires_at,m.expires_at,q.expires_at,l.valid_until,job.deadline,pa.expires_at,da.expires_at,cfg.expires_at)))::bigint);
 IF stop<=extract(epoch FROM clock_timestamp())+1 OR g.reserved_microusd>(w->>'cap_micro')::bigint THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('scope',jsonb_build_object('database',current_database(),'tenant',t,'subject',s,'request_key',k,'job_key',j,'owner_plan_sha256',f.plan_sha,'tls_peer_sha256',f.tls_peer_sha,'mode','FICTIONAL_LOOPBACK_A01'),
 'request_sha256',pa.request_sha256,'payload_sha256',pa.payload_sha256,'configuration_sha256',pa.configuration_sha256,'deadline',stop,'approved_input_tokens',pa.approved_input_tokens,'owner_cap_microusd',pa.owner_cap_microusd,'evidence_sha256',to_jsonb(da.evidence_sha256),'tokenizer_sha256',cfg.tokenizer_sha256,'pricing_sha256',cfg.pricing_sha256,'mode','FICTIONAL_LOOPBACK_A01');
END;$f$;
CREATE FUNCTION snapshot_v1.issue_fixture_a01_permit(t text,s text,k text,j text,request_hash text,payload_hash text,presend boolean) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p jsonb;event_kind text;prior jsonb;
BEGIN
 IF session_user<>'customer_strategy_a01_fixture_transport' OR presend IS NULL THEN RETURN NULL;END IF;
 p:=snapshot_v1.fixture_a01_current(t,s,k,j);
 IF p IS NULL OR p->>'request_sha256' IS DISTINCT FROM request_hash OR p->>'payload_sha256' IS DISTINCT FROM payload_hash THEN RETURN NULL;END IF;
 IF presend THEN
  SELECT x.data INTO prior FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind)=(t,s,k,'CONSUMED');
  IF NOT FOUND OR prior IS DISTINCT FROM p THEN RETURN NULL;END IF;event_kind:='PRESEND';
 ELSE event_kind:='CONSUMED';END IF;
 INSERT INTO snapshot_v1.customer_strategy_a01_fixture_event(tenant_id,subject,request_key,kind,data,digest) VALUES(t,s,k,event_kind,p,encode(sha256(convert_to(p::text,'UTF8')),'hex')) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN p;
END;$f$;
CREATE FUNCTION snapshot_v1.record_fixture_a01_result(t text,s text,k text,j text,e jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p jsonb;prior jsonb;inp bigint;outp bigint;cost bigint;
BEGIN
 IF session_user<>'customer_strategy_a01_fixture_transport' OR e IS NULL OR jsonb_typeof(e)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(e))<>13 THEN RETURN false;END IF;
 p:=snapshot_v1.fixture_a01_current(t,s,k,j);IF p IS NULL THEN RETURN false;END IF;
 SELECT x.data INTO prior FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind)=(t,s,k,'PRESEND');
 IF NOT FOUND OR prior IS DISTINCT FROM p OR (e->>'request_sha256',e->>'payload_sha256',e->>'configuration_sha256',e->>'tokenizer_sha256',e->>'pricing_sha256',e->>'model',e->>'rate_version') IS DISTINCT FROM (p->>'request_sha256',p->>'payload_sha256',p->>'configuration_sha256',p->>'tokenizer_sha256',p->>'pricing_sha256','deepseek-flash'::text,'deepseek-peak-2026-12-24'::text)
 OR coalesce(e->>'response_id_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(e->>'response_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(e->>'reply_sha256','')!~'^[a-f0-9]{64}$'
 OR coalesce(e->>'input_tokens','')!~'^[1-9][0-9]{0,6}$' OR coalesce(e->>'output_tokens','')!~'^[1-9][0-9]{0,3}$' OR coalesce(e->>'upper_bound_microusd','')!~'^[1-9][0-9]{0,8}$' THEN RETURN false;END IF;
 inp:=(e->>'input_tokens')::bigint;outp:=(e->>'output_tokens')::bigint;cost:=(e->>'upper_bound_microusd')::bigint;
 IF inp>(p->>'approved_input_tokens')::bigint OR outp>4096 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_grant a WHERE (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(t,s,j,1) AND a.max_output_tokens>=outp) OR inp+outp>1048576 OR cost<>ceil((inp::numeric*300000+outp::numeric*1200000)/1000000) OR cost>(p->>'owner_cap_microusd')::bigint THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_a01_fixture_event(tenant_id,subject,request_key,kind,data,digest) VALUES(t,s,k,'RESULT',e,encode(sha256(convert_to(e::text,'UTF8')),'hex')) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
-- Terminal unresolved receipt is allowed even if authority was revoked or expired after bytes may have been sent.
-- It never issues a permit or reopens the one-shot event. Current fixture result/acceptance checks refuse it permanently.
CREATE FUNCTION snapshot_v1.mark_fixture_a01_unknown(t text,s text,k text,j text,request_hash text,payload_hash text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_a01_fixture_permission%ROWTYPE;prior jsonb;d jsonb;
BEGIN
 IF current_database()<>'smarton_w07_service' OR session_user<>'customer_strategy_a01_fixture_transport' OR t IS DISTINCT FROM 'Lale' OR s IS DISTINCT FROM 'Okur' OR k IS NULL OR j IS NULL OR request_hash IS NULL OR payload_hash IS NULL THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_a01_fixture_permission x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.fixture_root',k,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT x.data INTO prior FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind)=(t,s,k,'PRESEND');
 IF NOT FOUND OR prior->>'request_sha256' IS DISTINCT FROM request_hash OR prior->>'payload_sha256' IS DISTINCT FROM payload_hash
 OR prior->'scope'->>'owner_plan_sha256' IS DISTINCT FROM b.plan_sha
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND x.kind IN ('RESULT','ACCEPTED','UNKNOWN')) THEN RETURN false;END IF;
 d:=jsonb_build_object('request_sha256',request_hash,'payload_sha256',payload_hash,'status','UNKNOWN_EXTERNAL','reason','POSSIBLY_SENT_NO_VERIFIED_RESULT','diagnostic_only',true);
 INSERT INTO snapshot_v1.customer_strategy_a01_fixture_event(tenant_id,subject,request_key,kind,data,digest) VALUES(t,s,k,'UNKNOWN',d,encode(sha256(convert_to(d::text,'UTF8')),'hex')) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.accept_fixture_a01_result(t text,s text,k text,j text,result_digest text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p jsonb;prior jsonb;d jsonb;actor text;
BEGIN
 IF session_user<>'customer_strategy_a01_fixture_reviewer' OR result_digest IS NULL OR result_digest!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 p:=snapshot_v1.fixture_a01_current(t,s,k,j);IF p IS NULL THEN RETURN false;END IF;
 SELECT x.data INTO prior FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind)=(t,s,k,'PRESEND');
 IF NOT FOUND OR prior IS DISTINCT FROM p OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_a01_fixture_event x WHERE (x.tenant_id,x.subject,x.request_key,x.kind,x.digest)=(t,s,k,'RESULT',result_digest)) THEN RETURN false;END IF;
 SELECT x.reviewer_actor INTO actor FROM snapshot_v1.customer_strategy_a01_fixture_permission x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 d:=jsonb_build_object('result_digest',result_digest,'reviewer_actor',actor,'diagnostic_only',true);
 INSERT INTO snapshot_v1.customer_strategy_a01_fixture_event(tenant_id,subject,request_key,kind,data,digest) VALUES(t,s,k,'ACCEPTED',d,encode(sha256(convert_to(d::text,'UTF8')),'hex')) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.fixture_a01_source_proof(text,text,text,snapshot_v1.role_attempt_grant),snapshot_v1.fixture_a01_current(text,text,text,text),snapshot_v1.issue_fixture_a01_permit(text,text,text,text,text,text,boolean),snapshot_v1.record_fixture_a01_result(text,text,text,text,jsonb),snapshot_v1.mark_fixture_a01_unknown(text,text,text,text,text,text),snapshot_v1.accept_fixture_a01_result(text,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_a01_fixture_transport,customer_strategy_a01_fixture_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.issue_fixture_a01_permit(text,text,text,text,text,text,boolean),snapshot_v1.record_fixture_a01_result(text,text,text,text,jsonb),snapshot_v1.mark_fixture_a01_unknown(text,text,text,text,text,text) TO customer_strategy_a01_fixture_transport;
GRANT EXECUTE ON FUNCTION snapshot_v1.accept_fixture_a01_result(text,text,text,text,text) TO customer_strategy_a01_fixture_reviewer;
COMMIT;
