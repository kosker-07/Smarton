-- Review-only: optional second wave after the canonical five-job strategy.
-- No changes to existing five-map, request/start/dispatch bodies, budget,
-- provider approval, execution or vault. No feature is enabled by installation.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_specialist_job') IS NOT NULL
 OR to_regclass('snapshot_v1.customer_strategy_run_job') IS NULL
 OR to_regclass('snapshot_v1.artifact_receipt') IS NULL
 OR to_regprocedure('snapshot_v1.customer_strategy_actor(text)') IS NULL
 OR (SELECT count(*) FROM pg_roles r WHERE rolname IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner') AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>2
 OR to_regclass('snapshot_v1.production_dispatch') IS NULL
 OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE request_key LIKE 'sp1-%')
 THEN RAISE EXCEPTION 'specialist DAG prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;

CREATE TABLE snapshot_v1.customer_strategy_specialist_policy(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, request_key snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL, gm_sha256 text NOT NULL CHECK(gm_sha256~'^[a-f0-9]{64}$'),
 gm_review_id text NOT NULL, approved_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,request_key), CHECK(expires_at>approved_at),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_run(tenant_id,subject,request_key)
);
CREATE TABLE snapshot_v1.customer_strategy_specialist_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 revoked_by snapshot_v1.label NOT NULL, revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_specialist_policy(tenant_id,subject,request_key)
);
CREATE TABLE snapshot_v1.customer_strategy_specialist_job(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 role text NOT NULL CHECK(role IN ('A03','A06','A07','A08','A09','A10','A11','A12')),job_key snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,request_key,role),UNIQUE(tenant_id,subject,job_key),
 CHECK(request_key~'^[a-f0-9]{48}$' AND job_key='sp1-'||request_key||'-'||role),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_specialist_policy(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_key) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key)
);

-- Fixed helper calls only, never raw role table rights. Scope is a separate
-- transaction-local context; the helpers set it from the exact input tuple.
DO $rls$
DECLARE tab text; who text:='session_user IN (''customer_strategy_specialist_owner'',''customer_strategy_specialist_planner'',''queue_runtime'',''queue_reviewer'',''role_attempt_runtime'')';
 tenant_scope text:='tenant_id=nullif(current_setting(''smarton.specialist_tenant'',true),'''')';
 person_scope text:=tenant_scope||' AND subject=nullif(current_setting(''smarton.specialist_subject'',true),'''')';
BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_specialist_policy','customer_strategy_specialist_revocation','customer_strategy_specialist_job'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  EXECUTE format('CREATE POLICY specialist_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,person_scope,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run','customer_strategy_run_job','customer_strategy_end','queue_job','queue_grant'] LOOP
  EXECUTE format('CREATE POLICY specialist_bound_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,person_scope,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run_policy','customer_strategy_limit','customer_strategy_principal','membership'] LOOP
  EXECUTE format('CREATE POLICY specialist_bound_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,tenant_scope,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','customer_strategy_principal'] LOOP
  EXECUTE format('CREATE POLICY specialist_bound_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s AND %s) WITH CHECK(false)',tab,tenant_scope,who);
 END LOOP;
 CREATE POLICY specialist_bound_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
  USING(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'')
    AND session_user IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime')) WITH CHECK(false);
 CREATE POLICY specialist_bound_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
  USING(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND job_subject=nullif(current_setting('smarton.specialist_subject',true),'')
    AND session_user IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime'));
 -- The two newly provisioned logins map to the already enrolled named
 -- principal; old starter/owner retain exclusive original function ACL.
 CREATE POLICY specialist_principal_self ON snapshot_v1.customer_strategy_principal FOR SELECT TO snapshot_owner
  USING(active AND ((duty='POLICY' AND session_user='customer_strategy_specialist_owner')
    OR (duty='START' AND session_user='customer_strategy_specialist_planner')));
 CREATE POLICY specialist_principal_self_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner
  USING(active AND ((duty='POLICY' AND session_user='customer_strategy_specialist_owner')
    OR (duty='START' AND session_user='customer_strategy_specialist_planner'))) WITH CHECK(false);
 CREATE POLICY specialist_queue_add ON snapshot_v1.queue_job FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='customer_strategy_specialist_planner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'')
    AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'sp1-%'
    AND state='PLANNED' AND generation=0 AND revision=0 AND producer IS NULL);
 CREATE POLICY specialist_event_add ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='customer_strategy_specialist_planner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'')
    AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'sp1-%' AND state='PLANNED' AND revision=0);
 CREATE POLICY specialist_enable ON snapshot_v1.customer_strategy_specialist_policy FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='customer_strategy_specialist_owner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'')
    AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND owner_actor=nullif(current_setting('smarton.specialist_actor',true),''));
 CREATE POLICY specialist_revoke ON snapshot_v1.customer_strategy_specialist_revocation FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='customer_strategy_specialist_owner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'')
    AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND revoked_by=nullif(current_setting('smarton.specialist_actor',true),''));
 CREATE POLICY specialist_map_add ON snapshot_v1.customer_strategy_specialist_job FOR INSERT TO snapshot_owner
  WITH CHECK(session_user='customer_strategy_specialist_planner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'')
    AND subject=nullif(current_setting('smarton.specialist_subject',true),''));
END $rls$;

CREATE FUNCTION snapshot_v1.specialist_stage_key(k text,r text) RETURNS text LANGUAGE sql IMMUTABLE
 SET search_path=pg_catalog,pg_temp AS $f$
 SELECT CASE WHEN k~'^[a-f0-9]{48}$' AND r IN ('A03','A06','A07','A08','A09','A10','A11','A12') THEN 'sp1-'||k||'-'||r END
$f$;
CREATE FUNCTION snapshot_v1.specialist_scope(t text,s text) RETURNS void LANGUAGE plpgsql VOLATILE
 SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.specialist_tenant',coalesce(t,''),true);
 PERFORM set_config('smarton.specialist_subject',coalesce(s,''),true);
END $f$;

CREATE FUNCTION snapshot_v1.specialist_principal(duty_value text) RETURNS SETOF snapshot_v1.customer_strategy_principal
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF NOT ((duty_value='POLICY' AND session_user='customer_strategy_specialist_owner') OR
         (duty_value='START' AND session_user='customer_strategy_specialist_planner')) THEN RETURN;END IF;
 PERFORM snapshot_v1.specialist_scope(NULL,NULL);
 PERFORM set_config('smarton.specialist_actor','',true);
 SELECT * INTO p FROM snapshot_v1.customer_strategy_principal x WHERE x.duty=duty_value AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 PERFORM snapshot_v1.specialist_scope(p.tenant_id,p.actor);
 PERFORM set_config('smarton.specialist_actor',p.actor,true);
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject)=(p.tenant_id,p.actor)
  AND m.active AND m.member_role=CASE duty_value WHEN 'POLICY' THEN 'customer_strategy_owner' ELSE 'customer_strategy_operator' END FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 RETURN NEXT p;
END $f$;

-- Verify exact immutable accepted output + independent same-generation A15
-- PASS and exact test proof. Role membership is current, not model evidence.
CREATE FUNCTION snapshot_v1.specialist_accepted(t text,s text,j text,r text,k text)
 RETURNS TABLE(digest text,review_id text) LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 RETURN QUERY SELECT a.digest,v.receipt_id
 FROM snapshot_v1.queue_job q
 JOIN snapshot_v1.artifact_receipt a ON (a.tenant_id,a.job_subject,a.job_key,a.generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
 JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
 JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(q.tenant_id,q.subject,q.request_key,q.generation,v.evidence_id)
 JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(q.tenant_id,a.actor_id)
 JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(q.tenant_id,v.actor_id)
 JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(q.tenant_id,e.actor_id)
 WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.state='ACCEPTED' AND q.generation BETWEEN 1 AND 2
  AND a.kind=k AND a.actor_role=r AND a.provenance='AGENT_ARTIFACT' AND a.actor_id=q.producer AND a.digest=q.draft_sha256
  AND v.kind='A15_exact_artifact_verdict' AND v.actor_role='A15' AND v.provenance='INDEPENDENT_VERDICT' AND v.verdict='PASS'
  AND v.actor_id=q.reviewer AND v.actor_id<>a.actor_id AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
  AND e.kind='exact_test_evidence' AND e.actor_role='EVIDENCE' AND e.provenance='VERIFIED_TEST_EVIDENCE'
  AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id
  AND pm.active AND pm.member_role='artifact_producer_'||r AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
 FOR SHARE OF pm,rm,em;
END $f$;

CREATE FUNCTION snapshot_v1.specialist_run_current(t text,s text,k text) RETURNS boolean LANGUAGE plpgsql VOLATILE
 SET search_path=pg_catalog,pg_temp AS $f$
DECLARE u snapshot_v1.customer_strategy_run%ROWTYPE; w snapshot_v1.customer_strategy_run_policy%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE; n integer;
BEGIN
 IF t IS NULL OR s IS NULL OR k IS NULL OR k!~'^[a-f0-9]{48}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role='viewer' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN false;END IF;
 -- Same owner lock as the original START/window function; per-run lock is
 -- taken after this by callers for immutable specialist policy/revocation.
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR u.policy_version IS NULL OR u.minutes IS NULL OR u.deadline<=clock_timestamp() OR u.deadline>q.expires_at THEN RETURN false;END IF;
 SELECT * INTO w FROM snapshot_v1.customer_strategy_run_policy x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR w.version<>u.policy_version OR w.max_minutes<u.minutes OR w.valid_until<u.deadline THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.max_open<=0 OR l.max_day<=0 OR l.valid_until<u.deadline THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p JOIN snapshot_v1.membership m ON (m.tenant_id,m.subject)=(p.tenant_id,p.actor)
  WHERE p.duty='START' AND p.tenant_id=t AND p.actor=u.operator AND p.active AND m.active AND m.member_role='customer_strategy_operator' FOR SHARE OF p,m;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p JOIN snapshot_v1.membership m ON (m.tenant_id,m.subject)=(p.tenant_id,p.actor)
  WHERE p.duty='POLICY' AND p.tenant_id=t AND p.active AND m.active AND m.member_role='customer_strategy_owner' FOR SHARE OF p,m;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(t,s,k)) THEN RETURN false;END IF;
 SELECT count(*) INTO n FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job b
  ON (b.tenant_id,b.subject,b.request_key)=(x.tenant_id,x.subject,x.job_key)
  WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)
   AND x.job_key=snapshot_v1.customer_strategy_stage_key(k,x.stage) AND b.state='ACCEPTED' AND b.deadline=u.deadline;
 RETURN n=5;
END $f$;

CREATE FUNCTION snapshot_v1.specialist_policy_current(t text,s text,k text) RETURNS boolean LANGUAGE plpgsql VOLATILE
 SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_specialist_policy%ROWTYPE; g record;
BEGIN
 IF NOT snapshot_v1.specialist_run_current(t,s,k) THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('specialist-dag:'||t||':'||s||':'||k,0));
 SELECT * INTO p FROM snapshot_v1.customer_strategy_specialist_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR p.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_revocation x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.duty='POLICY' AND x.tenant_id=t AND x.actor=p.owner_actor AND x.active) THEN RETURN false;END IF;
 SELECT * INTO g FROM snapshot_v1.specialist_accepted(t,s,k,'GM','GM_strategy');
 RETURN FOUND AND (g.digest,g.review_id)=(p.gm_sha256,p.gm_review_id);
END $f$;

-- Named independent owner explicitly opts in one accepted run; expiry never
-- extends the original window. No request/body/role list supplied by caller.
CREATE FUNCTION snapshot_v1.approve_customer_strategy_specialists(s text,k text,until_value timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;u snapshot_v1.customer_strategy_run%ROWTYPE;t text;g record;
BEGIN
 IF session_user<>'customer_strategy_specialist_owner' OR until_value IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 t:=p.tenant_id;
 IF NOT snapshot_v1.specialist_run_current(t,s,k) THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('specialist-dag:'||t||':'||s||':'||k,0));
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF until_value<=clock_timestamp() OR until_value>u.deadline OR p.actor=s THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k)) THEN RETURN false;END IF;
 SELECT * INTO g FROM snapshot_v1.specialist_accepted(t,s,k,'GM','GM_strategy');IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_specialist_policy(tenant_id,subject,request_key,owner_actor,gm_sha256,gm_review_id,expires_at)
 VALUES(t,s,k,p.actor,g.digest,g.review_id,until_value);
 RETURN true;
END $f$;

CREATE FUNCTION snapshot_v1.revoke_customer_strategy_specialists(s text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;t text;
BEGIN
 -- Revocation remains possible after the run ends or a customer right is lost.
 IF session_user<>'customer_strategy_specialist_owner' OR s IS NULL OR k IS NULL THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal('POLICY');IF NOT FOUND THEN RETURN false;END IF;t:=p.tenant_id;
 PERFORM snapshot_v1.specialist_scope(t,s);
 PERFORM pg_advisory_xact_lock(hashtextextended('specialist-dag:'||t||':'||s||':'||k,0));
 INSERT INTO snapshot_v1.customer_strategy_specialist_revocation(tenant_id,subject,request_key,revoked_by)
 SELECT t,s,k,p.actor WHERE EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 ON CONFLICT DO NOTHING;
 RETURN FOUND;
END $f$;

CREATE FUNCTION snapshot_v1.plan_customer_strategy_specialists(s text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;u snapshot_v1.customer_strategy_run%ROWTYPE;t text;r text;i integer:=0; n integer;
BEGIN
 IF session_user<>'customer_strategy_specialist_planner' OR NOT snapshot_v1.recovery_is_open() THEN RETURN 'REFUSED';END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal('START');IF NOT FOUND THEN RETURN 'REFUSED';END IF;t:=p.tenant_id;
 IF NOT snapshot_v1.specialist_policy_current(t,s,k) THEN RETURN 'REFUSED';END IF;
 -- Upgrade shared policy lock to exclusive creation lock without relying on
 -- a count from a concurrent transaction; independent serial planning lock.
 PERFORM pg_advisory_xact_lock(hashtextextended('specialist-plan:'||t||':'||s||':'||k,0));
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR u.operator<>p.actor THEN RETURN 'REFUSED';END IF;
 SELECT count(*) INTO n FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF n=8 THEN RETURN 'ALREADY';ELSIF n<>0 THEN RETURN 'REFUSED';END IF;
 -- Created_at is the original run's relative ordering, not a new deadline.
 -- This preserves the existing read-GM-latest behavior after adding roles.
 FOREACH r IN ARRAY ARRAY['A06','A03','A07','A08','A09','A10','A11','A12'] LOOP
  i:=i+1;
  INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,predecessor,created_at,deadline)
  VALUES(t,s,snapshot_v1.specialist_stage_key(k,r),CASE WHEN r='A03' THEN snapshot_v1.specialist_stage_key(k,'A06') ELSE k END,
         u.started_at-(20-i)*interval '1 microsecond',u.deadline);
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state)
  VALUES(t,s,snapshot_v1.specialist_stage_key(k,r),0,'PLANNED');
  INSERT INTO snapshot_v1.customer_strategy_specialist_job(tenant_id,subject,request_key,role,job_key)
  VALUES(t,s,k,r,snapshot_v1.specialist_stage_key(k,r));
 END LOOP;
 IF NOT snapshot_v1.specialist_policy_current(t,s,k) THEN RAISE EXCEPTION 'specialist DAG authority expired';END IF;
 RETURN 'PLANNED';
END $f$;

-- Mapping existence is independent of revocation/expiry: never route a
-- specialist job through legacy authority after its current gate has closed.
CREATE FUNCTION snapshot_v1.specialist_job_is_mapped(t text,s text,j text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key)=(t,s,j)
               AND j=snapshot_v1.specialist_stage_key(x.request_key,x.role));
END $f$;

-- Exact map identity + original accepted dependency. This is metadata only;
-- the separate shared source gate must validate each role's whole RoleJob and
-- source tuple, intended worker, independent approval, hold, vault and attempt.
CREATE FUNCTION snapshot_v1.specialist_job_current(t text,s text,j text,role_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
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
END $f$;

CREATE FUNCTION snapshot_v1.specialist_owner_decision_sha(t text,s text,j text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; p snapshot_v1.customer_strategy_specialist_policy%ROWTYPE;
BEGIN
 IF NOT snapshot_v1.specialist_job_is_mapped(t,s,j) THEN RETURN NULL;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key)=(t,s,j);
 IF NOT FOUND OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_specialist_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN encode(sha256(convert_to(jsonb_build_array('smarton-specialist-owner-decision-v1',p.tenant_id::text,p.subject::text,p.request_key::text,
 p.owner_actor::text,p.gm_sha256,p.gm_review_id,(extract(epoch FROM p.approved_at)*1000000)::bigint,(extract(epoch FROM p.expires_at)*1000000)::bigint)::text,'UTF8')),'hex');
END $f$;

-- The prefix is reserved; no general queue role may create specialist work
-- or advance it on map alone. Missing independent source admission => HOLD.
CREATE FUNCTION snapshot_v1.specialist_queue_guard() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $f$
DECLARE r text; ok boolean; hook oid;
BEGIN
 IF NEW.request_key NOT LIKE 'sp1-%' THEN RETURN NEW;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'customer_strategy_specialist_planner' OR NEW.request_key !~ '^sp1-[a-f0-9]{48}-A(03|06|07|08|09|10|11|12)$'
  THEN RAISE EXCEPTION 'specialist queue reserved key';END IF;RETURN NEW;
 END IF;
 IF NEW.state IS NOT DISTINCT FROM OLD.state THEN
  IF (NEW.generation,NEW.lease_owner,NEW.lease_until,NEW.producer,NEW.reviewer,NEW.draft_sha256,NEW.revision) IS DISTINCT FROM (OLD.generation,OLD.lease_owner,OLD.lease_until,OLD.producer,OLD.reviewer,OLD.draft_sha256,OLD.revision) THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF NEW.state NOT IN ('RUNNING','REVIEW_PENDING','ACCEPTED') THEN RETURN NEW;END IF;
 r:=right(NEW.request_key,3);
 IF NOT snapshot_v1.specialist_job_current(NEW.tenant_id,NEW.subject,NEW.request_key,r) THEN RETURN NULL;END IF;
 IF NEW.state='RUNNING' THEN
  IF OLD.state<>'PLANNED' OR OLD.generation<>0 OR NEW.generation<>1 OR NEW.lease_until>OLD.deadline THEN RETURN NULL;END IF;
  hook:=to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)');
  IF hook IS NULL OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles e ON e.oid=p.proowner WHERE p.oid=hook AND e.rolname='snapshot_owner' AND p.prorettype='boolean'::regtype) THEN RETURN NULL;END IF;
  EXECUTE 'SELECT snapshot_v1.specialist_job_claim_source_current($1,$2,$3,$4,$5)' INTO ok
    USING NEW.tenant_id::text,NEW.subject::text,NEW.request_key::text,r,NEW.lease_owner::text;
  IF ok IS DISTINCT FROM true THEN RETURN NULL;END IF;
 ELSIF NEW.state='ACCEPTED' THEN
  IF OLD.state<>'REVIEW_PENDING' OR NOT EXISTS(
   SELECT 1 FROM snapshot_v1.artifact_receipt a
   JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
   JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
   JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
   JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
   JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
   WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.generation)
    AND a.actor_id=NEW.producer AND a.digest=NEW.draft_sha256 AND a.actor_role=r AND a.provenance='AGENT_ARTIFACT'
    AND v.actor_id=NEW.reviewer AND v.actor_role='A15' AND v.provenance='INDEPENDENT_VERDICT' AND v.kind='A15_exact_artifact_verdict' AND v.verdict='PASS'
    AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
    AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id AND e.actor_role='EVIDENCE' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.kind='exact_test_evidence'
    AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id
    AND pm.active AND pm.member_role='artifact_producer_'||r AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
   FOR SHARE OF pm,rm,em) THEN RETURN NULL;END IF;
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER specialist_queue_guard BEFORE INSERT OR UPDATE ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.specialist_queue_guard();
CREATE FUNCTION snapshot_v1.specialist_direct_dispatch_hold() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NEW.job_id LIKE 'sp1-%' THEN RAISE EXCEPTION 'specialist direct provider dispatch disabled';END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER specialist_direct_dispatch_hold BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.specialist_direct_dispatch_hold();

REVOKE ALL ON FUNCTION snapshot_v1.specialist_stage_key(text,text),snapshot_v1.specialist_scope(text,text),snapshot_v1.specialist_principal(text),snapshot_v1.specialist_accepted(text,text,text,text,text),
 snapshot_v1.specialist_run_current(text,text,text),snapshot_v1.specialist_policy_current(text,text,text),snapshot_v1.specialist_job_current(text,text,text,text),snapshot_v1.specialist_job_is_mapped(text,text,text),snapshot_v1.specialist_owner_decision_sha(text,text,text),
 snapshot_v1.specialist_queue_guard(),snapshot_v1.specialist_direct_dispatch_hold(),
 snapshot_v1.approve_customer_strategy_specialists(text,text,timestamptz),snapshot_v1.revoke_customer_strategy_specialists(text,text),
 snapshot_v1.plan_customer_strategy_specialists(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_specialist_owner,customer_strategy_specialist_planner;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_customer_strategy_specialists(text,text,timestamptz),snapshot_v1.revoke_customer_strategy_specialists(text,text) TO customer_strategy_specialist_owner;
GRANT EXECUTE ON FUNCTION snapshot_v1.plan_customer_strategy_specialists(text,text) TO customer_strategy_specialist_planner;
COMMIT;
