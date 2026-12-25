-- Review-only second-wave exact response proof and private draft promotion.
-- No grant/attempt creation, provider dispatch, billing, publish, customer
-- projection or previous first-four function replacement. Missing observation
-- hook or offline reviewer binding holds every output.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.specialist_reviewed_output') IS NOT NULL
 OR to_regclass('snapshot_v1.customer_strategy_specialist_job') IS NULL
 OR (SELECT count(*) FROM pg_roles r WHERE rolname IN ('specialist_response_reviewer','specialist_draft_promoter') AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>2
 THEN RAISE EXCEPTION 'specialist output prerequisites';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_is_mapped(text,text,text)') AND p.prosrc=$pin$
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key)=(t,s,j)
               AND j=snapshot_v1.specialist_stage_key(x.request_key,x.role));
END $pin$ AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RAISE EXCEPTION 'specialist output DAG predecessor drift';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)') AND p.prosrc=$pin$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,snapshot_v1.specialist_stage_key(m.request_key,'A06'),'A06','A06_fact_checked_copy'));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $pin$ AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) THEN RAISE EXCEPTION 'specialist output DAG predecessor drift';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;

-- Only the two exact DAG private helpers gain the new definer session names;
-- existing customer START, first four role contracts/receipts and ACLs intact.
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_is_mapped(t text,s text,j text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime','specialist_response_reviewer','specialist_draft_promoter') OR
    t IS NULL OR s IS NULL OR j IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key)=(t,s,j)
               AND j=snapshot_v1.specialist_stage_key(x.request_key,x.role));
END $f$;

CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_current(t text,s text,j text,role_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime','specialist_response_reviewer','specialist_draft_promoter') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,snapshot_v1.specialist_stage_key(m.request_key,'A06'),'A06','A06_fact_checked_copy'));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $f$;

CREATE TABLE snapshot_v1.specialist_output_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation=1),worker_actor snapshot_v1.label NOT NULL,
 reviewer_actor snapshot_v1.label NOT NULL,expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),CHECK(reviewer_actor<>worker_actor AND reviewer_actor<>subject),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_specialist_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,reviewer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.specialist_reviewed_output(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation=1),worker_actor snapshot_v1.label NOT NULL,reviewer_actor snapshot_v1.label NOT NULL,
 role text NOT NULL CHECK(role IN ('A03','A06','A07','A08','A09','A10','A11','A12')),
 request_sha256 text NOT NULL CHECK(request_sha256~'^[a-f0-9]{64}$'),
 payload_sha256 text NOT NULL CHECK(payload_sha256~'^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256~'^[a-f0-9]{64}$'),
 response_id_sha256 text NOT NULL CHECK(response_id_sha256~'^[a-f0-9]{64}$'),
 response_sha256 text NOT NULL CHECK(response_sha256~'^[a-f0-9]{64}$'),
 reply_sha256 text NOT NULL CHECK(reply_sha256~'^[a-f0-9]{64}$'),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256~'^[a-f0-9]{64}$'),
 input_tokens bigint NOT NULL CHECK(input_tokens>0),output_tokens bigint NOT NULL CHECK(output_tokens>0),
 cost_microusd bigint NOT NULL CHECK(cost_microusd>=0),
 state text NOT NULL CHECK(state IN ('REVIEW_PENDING','BLOCKED')), reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.specialist_output_binding(tenant_id,subject,job_id,lease_generation),
 CHECK(reviewer_actor<>worker_actor AND reviewer_actor<>subject)
);
CREATE FUNCTION snapshot_v1.specialist_output_kind(st text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT CASE st WHEN 'A03' THEN 'A03_social_calendar' WHEN 'A06' THEN 'A06_copy_reference_plan'
  WHEN 'A07' THEN 'A07_seo_audit' WHEN 'A08' THEN 'A08_aso_audit' WHEN 'A09' THEN 'A09_geo_audit'
  WHEN 'A10' THEN 'A10_referral_proposal' WHEN 'A11' THEN 'draft_apple_ads_media_plan'
  WHEN 'A12' THEN 'draft_adult_facing_partnership_shortlist' END
$f$;
DO $rls$
DECLARE tab text;who text:='session_user IN (''specialist_response_reviewer'',''specialist_draft_promoter'')';
 ts text:='tenant_id=nullif(current_setting(''smarton.specialist_tenant'',true),'''')';
 ss text:=ts||' AND subject=nullif(current_setting(''smarton.specialist_subject'',true),'''')';
 os text:='tenant_id=nullif(current_setting(''smarton.specialist_output_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_output_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_output_job'',true),'''')';
BEGIN
 FOREACH tab IN ARRAY ARRAY['specialist_output_binding','specialist_reviewed_output'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  EXECUTE format('CREATE POLICY specialist_output_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND (%s OR session_user=''snapshot_owner''))',tab,os,who);
 END LOOP;
 CREATE POLICY specialist_output_enroll ON snapshot_v1.specialist_output_binding FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.specialist_output_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_output_subject',true),'') AND job_id=nullif(current_setting('smarton.specialist_output_job',true),''));
 CREATE POLICY specialist_output_review_add ON snapshot_v1.specialist_reviewed_output FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='specialist_response_reviewer' AND tenant_id=nullif(current_setting('smarton.specialist_output_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_output_subject',true),'') AND job_id=nullif(current_setting('smarton.specialist_output_job',true),''));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_specialist_policy','customer_strategy_specialist_revocation','customer_strategy_specialist_job','customer_strategy_run','customer_strategy_run_job','customer_strategy_end','queue_job','queue_grant'] LOOP
  EXECUTE format('CREATE POLICY specialist_output_dag_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,ss,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run_policy','customer_strategy_limit','customer_strategy_principal','membership'] LOOP
  EXECUTE format('CREATE POLICY specialist_output_dag_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,ts,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','customer_strategy_principal'] LOOP
  EXECUTE format('CREATE POLICY specialist_output_dag_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s AND %s) WITH CHECK(false)',tab,ts,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['queue_grant','queue_job'] LOOP
  EXECUTE format('CREATE POLICY specialist_output_dag_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s AND %s) WITH CHECK(false)',tab,ss,who);
 END LOOP;
 CREATE POLICY specialist_output_artifact_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
  USING(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND job_subject=nullif(current_setting('smarton.specialist_subject',true),'') AND session_user IN ('specialist_response_reviewer','specialist_draft_promoter'));
 FOREACH tab IN ARRAY ARRAY['role_attempt_grant','role_attempt','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt'] LOOP
  EXECUTE format('CREATE POLICY specialist_output_authority_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,os,who);
  IF tab IN ('role_attempt_grant','role_attempt','production_provider_approval') THEN
   EXECUTE format('CREATE POLICY specialist_output_authority_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s AND %s) WITH CHECK(false)',tab,os,who);
  END IF;
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['reservation','outbox'] LOOP
  EXECUTE format('CREATE POLICY specialist_output_money_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''specialist_response_reviewer'',''specialist_draft_promoter'') AND tenant_id=nullif(current_setting(''smarton.specialist_output_tenant'',true),'''') AND request_key=nullif(current_setting(''smarton.specialist_output_reservation'',true),''''))',tab);
  EXECUTE format('CREATE POLICY specialist_output_money_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN (''specialist_response_reviewer'',''specialist_draft_promoter'') AND tenant_id=nullif(current_setting(''smarton.specialist_output_tenant'',true),'''') AND request_key=nullif(current_setting(''smarton.specialist_output_reservation'',true),'''')) WITH CHECK(false)',tab);
 END LOOP;
 CREATE POLICY specialist_output_money_read ON snapshot_v1.budget FOR SELECT TO snapshot_owner
  USING(session_user IN ('specialist_response_reviewer','specialist_draft_promoter') AND tenant_id=nullif(current_setting('smarton.specialist_output_tenant',true),''));
 CREATE POLICY specialist_output_money_lock ON snapshot_v1.budget FOR UPDATE TO snapshot_owner
  USING(session_user IN ('specialist_response_reviewer','specialist_draft_promoter') AND tenant_id=nullif(current_setting('smarton.specialist_output_tenant',true),'')) WITH CHECK(false);
 CREATE POLICY specialist_output_queue_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
  USING(session_user='specialist_draft_promoter' AND state='RUNNING' AND generation=1
   AND (tenant_id,subject,request_key)=(nullif(current_setting('smarton.specialist_output_tenant',true),''),nullif(current_setting('smarton.specialist_output_subject',true),''),nullif(current_setting('smarton.specialist_output_job',true),'')))
  WITH CHECK(session_user='specialist_draft_promoter' AND state='REVIEW_PENDING' AND generation=1
   AND (tenant_id,subject,request_key)=(nullif(current_setting('smarton.specialist_output_tenant',true),''),nullif(current_setting('smarton.specialist_output_subject',true),''),nullif(current_setting('smarton.specialist_output_job',true),'')));
 CREATE POLICY specialist_output_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='specialist_draft_promoter' AND state='REVIEW_PENDING' AND
   (tenant_id,subject,request_key)=(nullif(current_setting('smarton.specialist_output_tenant',true),''),nullif(current_setting('smarton.specialist_output_subject',true),''),nullif(current_setting('smarton.specialist_output_job',true),'')));
 CREATE POLICY specialist_output_draft_insert ON snapshot_v1.artifact_receipt FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='specialist_draft_promoter' AND provenance='AGENT_ARTIFACT' AND generation=1 AND actor_role IN ('A03','A06','A07','A08','A09','A10','A11','A12')
   AND kind=snapshot_v1.specialist_output_kind(actor_role) AND (tenant_id,job_subject,job_key)=(nullif(current_setting('smarton.specialist_output_tenant',true),''),nullif(current_setting('smarton.specialist_output_subject',true),''),nullif(current_setting('smarton.specialist_output_job',true),'')));
END $rls$;

CREATE FUNCTION snapshot_v1.specialist_output_scope(t text,s text,j text) RETURNS void LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.specialist_output_tenant',coalesce(t,''),true);
 PERFORM set_config('smarton.specialist_output_subject',coalesce(s,''),true);
 PERFORM set_config('smarton.specialist_output_job',coalesce(j,''),true);
 PERFORM snapshot_v1.specialist_scope(t,s);
END $f$;

-- The exact current broker observation is independently persisted by the
-- protected broker, not invented from a model result. Missing hook/table
-- or wrong owner => deny, not a fallback to legacy provider dispatch.
CREATE FUNCTION snapshot_v1.specialist_output_observation(t text,s text,j text,w text,g bigint,req text,pay text,config text,rid text,resp text,reply text,norm text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE hook oid;ok boolean; observed boolean;
BEGIN
 hook:=to_regprocedure('snapshot_v1.specialist_broker_observation_current(text,text,text,text,bigint,text,text,text,text)');
 IF hook IS NULL OR NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('snapshot_v1.specialist_broker_observation') AND c.relkind='r'
 AND pg_get_userbyid(c.relowner)='snapshot_owner' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee=0))
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=hook AND p.prorettype='boolean'::regtype AND pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))
 THEN RETURN false;END IF;
 EXECUTE 'SELECT snapshot_v1.specialist_broker_observation_current($1,$2,$3,$4,$5,$6,$7,$8,$9)' INTO ok USING t,s,j,w,g,req,pay,resp,norm;
 IF ok IS DISTINCT FROM true THEN RETURN false;END IF;
 EXECUTE 'SELECT EXISTS(SELECT 1 FROM snapshot_v1.specialist_broker_observation x WHERE
  (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.request_sha256,x.payload_sha256,x.configuration_sha256,
   x.response_id_sha256,x.response_sha256,x.reply_sha256,x.normalized_sha256,x.input_tokens,x.output_tokens,x.cost_microusd)
  =($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15))' INTO observed USING t,s,j,g,w,req,pay,config,rid,resp,reply,norm,inp,outp,cost;
 RETURN observed IS TRUE;
END $f$;

CREATE FUNCTION snapshot_v1.specialist_output_current(t text,s text,j text,w text,g bigint,st text,reviewer text,req text,pay text,config text,
 rid text,resp text,reply text,norm text,inp bigint,outp bigint,cost bigint,attempt_state text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_output_binding%ROWTYPE; a snapshot_v1.role_attempt%ROWTYPE;gr snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;h snapshot_v1.reservation%ROWTYPE;instant timestamptz;
BEGIN
 IF session_user NOT IN ('specialist_response_reviewer','specialist_draft_promoter') OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS DISTINCT FROM 1::bigint
 OR snapshot_v1.specialist_output_kind(st) IS NULL OR reviewer IS NULL OR reviewer=w OR reviewer=s
 OR EXISTS(SELECT 1 FROM unnest(ARRAY[req,pay,config,rid,resp,reply,norm]) v WHERE v IS NULL OR v!~'^[a-f0-9]{64}$')
 OR inp IS NULL OR outp IS NULL OR cost IS NULL OR inp<=0 OR outp<=0 OR cost<0 OR attempt_state NOT IN ('PRESEND','REVIEW_PENDING')
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_output_scope(t,s,j);
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 IF NOT snapshot_v1.specialist_job_current(t,s,j,st) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.specialist_output_binding x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.reviewer_actor)=(t,s,j,g,w,reviewer);
 IF NOT FOUND OR b.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject)=(t,reviewer) AND m.active AND m.member_role='artifact_evidence' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject)=(t,w) AND m.active AND m.member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO gr FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor)=(t,s,j,g,w) FOR SHARE;
 IF NOT FOUND OR gr.role<>st OR gr.policy_version<>'specialist-draft-v1' OR gr.fixture_only OR NOT gr.active OR NOT gr.kill_switch_clear OR NOT gr.inputs_reviewed
 OR inp>gr.max_input_tokens OR outp>gr.max_output_tokens OR cost>gr.reserved_microusd THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_output_reservation',gr.reservation_id,true);
 SELECT * INTO h FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,gr.reservation_id) FOR SHARE;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>gr.reserved_microusd::numeric THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.budget x WHERE (x.tenant_id,x.kind,x.period_start,x.currency)=(t,h.kind,h.period_start,h.currency) AND x.held>=h.amount FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,gr.reservation_id) AND x.state='HELD' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,g) FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>gr.authority_sha256 OR p.model<>gr.model OR (p.request_sha256,p.payload_sha256,p.configuration_sha256) IS DISTINCT FROM (req,pay,config)
 OR inp>p.approved_input_tokens OR cost>p.owner_cap_microusd THEN RETURN false;END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor)=(t,s,j,g,w) FOR SHARE;
 IF NOT FOUND OR (a.request_sha256,a.authority_sha256,a.reservation_id,a.idempotency_key) IS DISTINCT FROM (req,gr.authority_sha256,gr.reservation_id,gr.idempotency_key)
 OR a.state<>attempt_state OR a.presend_at IS NULL THEN RETURN false;END IF;
 IF attempt_state='REVIEW_PENDING' THEN
  IF a.finished_at IS NULL OR (a.output_sha256,a.raw_reply_sha256,a.input_tokens,a.output_tokens,a.cost_microusd) IS DISTINCT FROM (norm,reply,inp,outp,cost)
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
   WHERE (d.tenant_id,d.subject,d.job_id,d.request_sha256,d.payload_sha256,d.configuration_sha256)=(t,s,j,req,pay,config)
    AND (u.response_id_sha256,u.response_sha256,u.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)=(rid,resp,reply,inp,outp,cost))
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.request_sha256,x.output_sha256,x.stage,x.state)=(t,s,j,g,w,req,norm,'PRECOMMIT','REVIEW_PENDING'))
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.request_sha256,x.output_sha256,x.stage,x.state)=(t,s,j,g,w,req,norm,'FINISH','REVIEW_PENDING'))
  THEN RETURN false;END IF;
 END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR SHARE;
 IF NOT FOUND OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner IS DISTINCT FROM w OR
  floor(extract(epoch FROM q.lease_until))<>gr.lease_until OR floor(extract(epoch FROM q.deadline))<>gr.deadline THEN RETURN false;END IF;
 IF NOT snapshot_v1.specialist_output_observation(t,s,j,w,g,req,pay,config,rid,resp,reply,norm,inp,outp,cost) THEN RETURN false;END IF;
 instant:=clock_timestamp();
 RETURN instant<least(q.lease_until,q.deadline,p.expires_at,b.expires_at,to_timestamp(gr.grant_expires_at),to_timestamp(gr.reservation_expires_at));
END $f$;

CREATE FUNCTION snapshot_v1.record_specialist_response_review(t text,s text,j text,w text,g bigint,st text,reviewer text,req text,pay text,config text,rid text,resp text,reply text,norm text,inp bigint,outp bigint,cost bigint,state_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'specialist_response_reviewer' OR state_value NOT IN ('REVIEW_PENDING','BLOCKED')
 OR NOT snapshot_v1.specialist_output_current(t,s,j,w,g,st,reviewer,req,pay,config,rid,resp,reply,norm,inp,outp,cost,'PRESEND') THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.specialist_reviewed_output(tenant_id,subject,job_id,lease_generation,worker_actor,reviewer_actor,role,request_sha256,payload_sha256,
 configuration_sha256,response_id_sha256,response_sha256,reply_sha256,normalized_sha256,input_tokens,output_tokens,cost_microusd,state)
 VALUES(t,s,j,g,w,reviewer,st,req,pay,config,rid,resp,reply,norm,inp,outp,cost,state_value) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 IF NOT snapshot_v1.specialist_output_current(t,s,j,w,g,st,reviewer,req,pay,config,rid,resp,reply,norm,inp,outp,cost,'PRESEND') THEN RAISE EXCEPTION 'specialist review fence expired';END IF;
 RETURN true;
END $f$;

CREATE FUNCTION snapshot_v1.promote_specialist_draft(t text,s text,j text,w text,g bigint,norm text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE r snapshot_v1.specialist_reviewed_output%ROWTYPE;next_rev bigint; receipt_value text;
BEGIN
 IF session_user<>'specialist_draft_promoter' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS DISTINCT FROM 1::bigint OR norm IS NULL OR norm!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_output_scope(t,s,j);
 PERFORM set_config('smarton.tenant',t,true); -- existing private artifact audit
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 SELECT * INTO r FROM snapshot_v1.specialist_reviewed_output x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.normalized_sha256)=(t,s,j,g,w,norm);
 IF NOT FOUND OR r.state<>'REVIEW_PENDING' OR NOT snapshot_v1.specialist_output_current(t,s,j,w,g,r.role,r.reviewer_actor,r.request_sha256,r.payload_sha256,r.configuration_sha256,r.response_id_sha256,r.response_sha256,r.reply_sha256,norm,r.input_tokens,r.output_tokens,r.cost_microusd,'REVIEW_PENDING') THEN RETURN false;END IF;
 receipt_value:='draft-'||norm;
 BEGIN
  -- No canonical bytes/logs stored here: the separately provisioned private
  -- promoter verifies durable exact bytes before invoking this function.
  UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',revision=revision+1,producer=w,draft_sha256=norm,lease_owner=NULL,lease_until=NULL
   WHERE (tenant_id,subject,request_key,generation,lease_owner,state)=(t,s,j,g,w,'RUNNING') RETURNING revision INTO next_rev;
  IF NOT FOUND THEN RAISE EXCEPTION 'specialist promotion fenced' USING ERRCODE='P0002';END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,j,next_rev,'REVIEW_PENDING');
  INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
   VALUES(t,receipt_value,s,j,g,snapshot_v1.specialist_output_kind(r.role),norm,'AGENT_ARTIFACT',w,r.role);
  PERFORM snapshot_v1.artifact_log(t,w,j,receipt_value,'draft','registered');
  -- Original attempt clock and locked authority remain current across the
  -- atomic mutation; no role/provider/usage or spend mutation is made here.
  IF NOT snapshot_v1.specialist_job_current(t,s,j,r.role) OR NOT snapshot_v1.recovery_is_open()
   OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_grant x JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation)
    JOIN snapshot_v1.specialist_output_binding b USING(tenant_id,subject,job_id,lease_generation)
    WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,g)
     AND clock_timestamp()<least(to_timestamp(x.lease_until),to_timestamp(x.deadline),to_timestamp(x.grant_expires_at),to_timestamp(x.reservation_expires_at),p.expires_at,b.expires_at))
  THEN RAISE EXCEPTION 'specialist promotion fenced' USING ERRCODE='P0002';END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN false;
 END;
 RETURN true;
END $f$;
REVOKE ALL ON FUNCTION snapshot_v1.specialist_output_kind(text),snapshot_v1.specialist_output_scope(text,text,text),
 snapshot_v1.specialist_output_observation(text,text,text,text,bigint,text,text,text,text,text,text,text,bigint,bigint,bigint),
 snapshot_v1.specialist_output_current(text,text,text,text,bigint,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint,text),
 snapshot_v1.record_specialist_response_review(text,text,text,text,bigint,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint,text),
 snapshot_v1.promote_specialist_draft(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO specialist_response_reviewer,specialist_draft_promoter;
GRANT EXECUTE ON FUNCTION snapshot_v1.record_specialist_response_review(text,text,text,text,bigint,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint,text) TO specialist_response_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.promote_specialist_draft(text,text,text,text,bigint,text) TO specialist_draft_promoter;
COMMIT;
