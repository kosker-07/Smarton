-- What becomes of a customer's queued request. Proposal, installed by nobody; no login is created here.
-- It sees only work with a row in customer_strategy_request, for one fixed customer and person per call.
-- The dispatcher closes and names; a second, separate operator login starts one wish once. Nobody here claims or retries work,
-- and nobody holds a provider, budget or key right. Started work needs every existing approval.
-- Its time is the usual five minutes. Only when the owner has set a run window for this customer AND the operator names the minutes for this
-- one wish, the whole run (A01, A02, A13, A14 and the strategy) is created at once with one common, unchangeable end: at most four hours
-- and never beyond the wish, the customer's right, the limit or the window itself. Leases, source freshness and reviews stay as they are.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.step_customer_strategy(text,text)') IS NOT NULL OR to_regclass('snapshot_v1.customer_strategy_end') IS NULL OR to_regprocedure('snapshot_v1.request_customer_strategy(bytea,text)') IS NULL
  OR to_regclass('snapshot_v1.gm_hold_approval') IS NULL OR to_regclass('snapshot_v1.gm_hold_binding') IS NULL
  OR (SELECT count(*) FROM pg_roles r WHERE rolname IN ('customer_strategy_dispatcher','customer_strategy_starter') AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>2 THEN
  RAISE EXCEPTION 'customer strategy dispatch prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
-- The owner's run window. Append only; only the newest version counts, also when it has ended; zero closes.
CREATE TABLE snapshot_v1.customer_strategy_run_policy(
 tenant_id snapshot_v1.label NOT NULL,version integer NOT NULL CHECK(version>0),max_minutes integer NOT NULL CHECK(max_minutes=0 OR max_minutes BETWEEN 6 AND 240),
 set_by snapshot_v1.label NOT NULL,set_at timestamptz NOT NULL DEFAULT clock_timestamp(),valid_until timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,version),CHECK(valid_until>set_at AND valid_until<=set_at+interval '90 days')
);
-- Who started which wish, under which version, until when. Never changed.
CREATE TABLE snapshot_v1.customer_strategy_run(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,operator snapshot_v1.label NOT NULL,
 policy_version integer,minutes integer,started_at timestamptz NOT NULL,deadline timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,request_key),CHECK((policy_version IS NULL)=(minutes IS NULL)),CHECK(operator<>subject),
 CHECK(deadline>started_at AND deadline<=started_at+coalesce(minutes,5)*interval '1 minute'),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_request(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,policy_version) REFERENCES snapshot_v1.customer_strategy_run_policy(tenant_id,version)
);
CREATE TABLE snapshot_v1.customer_strategy_run_job(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_key snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 stage text NOT NULL CHECK(stage IN ('A01','A02','A13','A14','GM')),CHECK((stage='GM')=(job_key=request_key)),
 PRIMARY KEY(tenant_id,subject,job_key),UNIQUE(tenant_id,subject,request_key,stage),
 FOREIGN KEY(tenant_id,subject,job_key) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_run(tenant_id,subject,request_key)
);
DO $rls$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run_policy','customer_strategy_run','customer_strategy_run_job'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  -- Read by the functions below only; no login has a right on these tables. The name is set there and nowhere else.
  EXECUTE format('CREATE POLICY customer_run_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
END $rls$;
CREATE POLICY customer_run_policy_add ON snapshot_v1.customer_strategy_run_policy FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='customer_strategy_limit_admin' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND set_by=nullif(current_setting('smarton.strategy_actor',true),''));
DO $pol$ DECLARE tab text;place constant text:='tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''')';mine constant text:='session_user=''customer_strategy_dispatcher'' AND '||place;anyone constant text:='session_user IN (''customer_strategy_dispatcher'',''customer_strategy_starter'') AND '||place;starter constant text:='session_user=''customer_strategy_starter'' AND '||place; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant','queue_job','customer_strategy_request','customer_strategy_end','gm_hold_approval','gm_hold_binding'] LOOP
  EXECUTE format('CREATE POLICY customer_dispatch_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,anyone);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant'] LOOP
  EXECUTE format('CREATE POLICY customer_dispatch_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',tab,anyone);
 END LOOP;
 -- Untouched work may only be closed.
 EXECUTE format('CREATE POLICY customer_dispatch_close ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(%s AND state=''PLANNED'' AND generation=0) WITH CHECK(%s AND state=''FAILED'' AND generation=0 AND producer IS NULL AND draft_sha256 IS NULL)',mine,mine);
 EXECUTE format('CREATE POLICY customer_dispatch_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''FAILED'')',mine);
 EXECUTE format('CREATE POLICY customer_dispatch_insert ON snapshot_v1.customer_strategy_end FOR INSERT TO snapshot_owner WITH CHECK(%s)',mine);
 -- Only untouched work of a recorded wish: no lease, no producer, no result.
 EXECUTE format('CREATE POLICY customer_start_insert ON snapshot_v1.queue_job FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''PLANNED'' AND revision=0 AND generation=0 AND producer IS NULL)',starter);
 EXECUTE format('CREATE POLICY customer_start_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''PLANNED'' AND revision=0)',starter);
 -- The limit counts all persons of the customer.
 FOREACH tab IN ARRAY ARRAY['customer_strategy_request','customer_strategy_end'] LOOP
  EXECUTE format('CREATE POLICY customer_start_count ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_starter'' AND tenant_id=nullif(current_setting(''smarton.tenant'',true),''''))',tab);
 END LOOP;
 CREATE POLICY customer_start_count ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_starter' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key)));
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run','customer_strategy_run_job'] LOOP
  EXECUTE format('CREATE POLICY customer_start_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s)',tab,starter);
 END LOOP;
END $pol$;
-- A closed GM does not reconcile external uncertainty from its constituent jobs.
-- Allow only the internal request/dispatch functions to inspect their mapped stages, never a direct customer login.
CREATE POLICY customer_unresolved_map ON snapshot_v1.customer_strategy_run_job FOR SELECT TO snapshot_owner
 USING(session_user IN ('customer_strategy_requester','customer_strategy_starter','customer_strategy_dispatcher') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY customer_unresolved_stage ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user IN ('customer_strategy_requester','customer_strategy_starter','customer_strategy_dispatcher') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key)));
CREATE OR REPLACE FUNCTION snapshot_v1.customer_strategy_unresolved(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.queue_job j WHERE j.tenant_id=t AND j.subject=s AND j.request_key=k AND j.state='UNKNOWN_EXTERNAL')
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j
   ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
   JOIN snapshot_v1.queue_job g ON (g.tenant_id,g.subject,g.request_key)=(x.tenant_id,x.subject,x.request_key)
   WHERE x.tenant_id=t AND x.subject=s AND x.request_key=k AND x.stage<>'GM'
   AND (j.state='UNKNOWN_EXTERNAL' OR (g.state='FAILED' AND j.state IN ('RUNNING','RETRY_WAIT'))))
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_unresolved(text,text,text) FROM PUBLIC;
-- The owner's named person sets how long one started run may take at most. It answers the new version, or nothing at all.
CREATE FUNCTION snapshot_v1.set_customer_strategy_run_window(minutes_value integer,until_value timestamptz) RETURNS integer
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE n integer;p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR minutes_value IS NULL OR until_value IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.run_tenant',p.tenant_id,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||p.tenant_id,0));
 SELECT coalesce(max(version),0)+1 INTO n FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=p.tenant_id;
 INSERT INTO snapshot_v1.customer_strategy_run_policy(tenant_id,version,max_minutes,set_by,valid_until) VALUES(p.tenant_id,n,minutes_value,p.actor,until_value);
 RETURN n;
END;$f$;
-- Work outside a run, and a run of the usual five minutes, is not touched by this rule. Otherwise the exact version the run was
-- started under must still be the newest and current one; the owner's change waits until the asking transaction has ended.
CREATE FUNCTION snapshot_v1.customer_strategy_run_open(t text,s text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE u snapshot_v1.customer_strategy_run%ROWTYPE;l snapshot_v1.customer_strategy_run_policy%ROWTYPE;
BEGIN
 PERFORM set_config('smarton.run_tenant',t,true);
 SELECT r.* INTO u FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_run r USING(tenant_id,subject,request_key) WHERE x.tenant_id=t AND x.subject=s AND x.job_key=k;
 IF NOT FOUND OR u.policy_version IS NULL THEN RETURN true;END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=t ORDER BY version DESC LIMIT 1;
 RETURN FOUND AND l.version=u.policy_version AND l.max_minutes>=u.minutes AND l.valid_until>clock_timestamp() AND u.deadline>clock_timestamp();
END;$f$;
-- A claim, a finished draft and an acceptance simply do not happen any more; an unsent request to a provider is refused.
-- Failing and unknown ends stay possible, so nothing is stuck.
CREATE FUNCTION snapshot_v1.customer_strategy_run_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_TABLE_NAME='queue_job' THEN
  IF snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.request_key) THEN RETURN NEW;END IF;
  RETURN NULL;
 END IF;
 IF snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.job_id) THEN RETURN NEW;END IF;
 RAISE EXCEPTION 'customer strategy run window is closed';
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.set_customer_strategy_run_window(integer,timestamptz),snapshot_v1.customer_strategy_run_open(text,text,text),snapshot_v1.customer_strategy_run_guard() FROM PUBLIC;
CREATE TRIGGER customer_strategy_run_guard BEFORE UPDATE ON snapshot_v1.queue_job FOR EACH ROW
 WHEN (NEW.state IN ('RUNNING','REVIEW_PENDING','ACCEPTED') AND NEW.state IS DISTINCT FROM OLD.state) EXECUTE FUNCTION snapshot_v1.customer_strategy_run_guard();
CREATE TRIGGER customer_strategy_run_guard BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.customer_strategy_run_guard();
-- One step for one customer: NONE, EXPIRED, RIGHT_ENDED and STAGE_FAILED (closed now, with every stage nobody has taken), WAITING (a wish, no work yet),
-- STARTED (work without a current approval), READY (an approval
-- for exactly this work exists; the existing GM worker still checks everything itself), WORKING, UNKNOWN (a person must look), CLOSED (not now).
CREATE FUNCTION snapshot_v1.step_customer_strategy(t text,s text) RETURNS TABLE(result text,job_key text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_grant%ROWTYPE;j snapshot_v1.queue_job%ROWTYPE;w snapshot_v1.customer_strategy_request%ROWTYPE;why text;allowed boolean;
BEGIN
 -- recovery_is_open holds its row until this transaction ends: a quarantine waits, or this step does.
 IF session_user<>'customer_strategy_dispatcher' OR t IS NULL OR s IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 'CLOSED'::text,NULL::text;RETURN;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 PERFORM set_config('smarton.run_tenant',t,true);
 -- Always in this order: recovery, person, right, limit. The right's row is the same lock as the customer's click and a second dispatcher.
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role='viewer' FOR SHARE;
 allowed:=FOUND;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR UPDATE;
 allowed:=FOUND AND allowed AND q.active AND q.expires_at>clock_timestamp();
 -- A prior closed run with unresolved work takes precedence over any new work. No retry here.
 SELECT r.* INTO w FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.queue_job g USING(tenant_id,subject,request_key)
  WHERE r.tenant_id=t AND r.subject=s AND g.state='FAILED' AND snapshot_v1.customer_strategy_unresolved(t,s,r.request_key)
  ORDER BY r.requested_at,r.request_key LIMIT 1;
 IF FOUND THEN RETURN QUERY SELECT 'UNKNOWN'::text,w.request_key::text;RETURN;END IF;
 SELECT x.* INTO j FROM snapshot_v1.queue_job x JOIN snapshot_v1.customer_strategy_request r ON (r.tenant_id,r.subject,r.request_key)=(x.tenant_id,x.subject,x.request_key)
  WHERE x.tenant_id=t AND x.subject=s AND x.state='PLANNED' AND x.generation=0 ORDER BY x.created_at,x.request_key LIMIT 1 FOR UPDATE OF x;
 IF FOUND THEN
  why:=CASE WHEN j.deadline<=clock_timestamp() THEN 'EXPIRED' WHEN NOT allowed OR NOT snapshot_v1.customer_strategy_run_open(t,s,j.request_key) THEN 'RIGHT_ENDED'
   WHEN EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (y.tenant_id,y.subject,y.request_key)=(x.tenant_id,x.subject,x.job_key)
    WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j.request_key AND y.state='FAILED') THEN 'STAGE_FAILED' END;
  -- An unknown end of one stage is for a person; it is never closed or tried again here.
  IF why IS NULL AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (y.tenant_id,y.subject,y.request_key)=(x.tenant_id,x.subject,x.job_key)
    WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j.request_key AND y.state='UNKNOWN_EXTERNAL') THEN RETURN QUERY SELECT 'UNKNOWN'::text,j.request_key::text;RETURN;END IF;
  IF why IS NULL THEN
   RETURN QUERY SELECT CASE WHEN EXISTS(SELECT 1 FROM snapshot_v1.gm_hold_approval a JOIN snapshot_v1.gm_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
    WHERE a.tenant_id=t AND a.subject=s AND a.job_id=j.request_key AND a.generation=1 AND least(a.grant_expiry,a.reservation_expiry,a.lease_until)>extract(epoch FROM clock_timestamp())) THEN 'READY' ELSE 'STARTED' END,j.request_key::text;RETURN;
  END IF;
  UPDATE snapshot_v1.queue_job x SET state='FAILED',revision=x.revision+1 WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j.request_key AND x.revision=j.revision;
  IF NOT FOUND THEN RAISE EXCEPTION 'customer request changed';END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,j.request_key,j.revision+1,'FAILED');
  WITH closed AS (UPDATE snapshot_v1.queue_job y SET state='FAILED',revision=y.revision+1 FROM snapshot_v1.customer_strategy_run_job x
    WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j.request_key AND x.stage<>'GM' AND (y.tenant_id,y.subject,y.request_key)=(x.tenant_id,x.subject,x.job_key) AND y.state='PLANNED' AND y.generation=0
    RETURNING y.request_key,y.revision)
   INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) SELECT t,s,c.request_key,c.revision,'FAILED' FROM closed c;
  INSERT INTO snapshot_v1.customer_strategy_end(tenant_id,subject,request_key,reason) VALUES(t,s,j.request_key,why);
  RETURN QUERY SELECT CASE WHEN snapshot_v1.customer_strategy_unresolved(t,s,j.request_key) THEN 'UNKNOWN' ELSE why END,j.request_key::text;RETURN;
 END IF;
 SELECT x.* INTO w FROM snapshot_v1.customer_strategy_request x WHERE x.tenant_id=t AND x.subject=s
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job y WHERE (y.tenant_id,y.subject,y.request_key)=(x.tenant_id,x.subject,x.request_key))
  AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(x.tenant_id,x.subject,x.request_key))
  ORDER BY x.requested_at,x.request_key LIMIT 1;
 IF FOUND THEN
  why:=CASE WHEN w.valid_until<=clock_timestamp() THEN 'EXPIRED' WHEN NOT allowed THEN 'RIGHT_ENDED' END;
  IF why IS NOT NULL THEN INSERT INTO snapshot_v1.customer_strategy_end(tenant_id,subject,request_key,reason) VALUES(t,s,w.request_key,why);END IF;
  RETURN QUERY SELECT coalesce(why,'WAITING'),w.request_key::text;RETURN;
 END IF;
 SELECT x.* INTO j FROM snapshot_v1.queue_job x JOIN snapshot_v1.customer_strategy_request r ON (r.tenant_id,r.subject,r.request_key)=(x.tenant_id,x.subject,x.request_key)
  WHERE x.tenant_id=t AND x.subject=s AND x.state IN ('UNKNOWN_EXTERNAL','RUNNING','RETRY_WAIT','REVIEW_PENDING') ORDER BY (x.state='UNKNOWN_EXTERNAL') DESC,x.created_at LIMIT 1;
 IF FOUND THEN RETURN QUERY SELECT CASE WHEN j.state='UNKNOWN_EXTERNAL' THEN 'UNKNOWN' ELSE 'WORKING' END,j.request_key::text;RETURN;END IF;
 RETURN QUERY SELECT 'NONE'::text,NULL::text;
END;$f$;
-- The key of each stage follows from the wish alone, so everybody who prepares its sources and approvals finds the same work.
CREATE FUNCTION snapshot_v1.customer_strategy_stage_key(key_value text,stage_value text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT CASE WHEN stage_value='GM' THEN key_value WHEN stage_value IS NOT NULL THEN left(encode(sha256(convert_to('customer-strategy-stage-1|'||key_value||'|'||stage_value,'UTF8')),'hex'),48) END
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_stage_key(text,text) FROM PUBLIC;
-- The enrolled operator decided to begin one exact wish. STARTED once; ALREADY (same decision again, also after a lost answer) changes
-- nothing; REFUSED when the wish, a person, a right, the limit or the run window does not allow it. There is no fallback to other minutes.
CREATE FUNCTION snapshot_v1.start_customer_strategy(s text,key_value text,minutes_value integer) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.membership%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;w snapshot_v1.customer_strategy_request%ROWTYPE;
 u snapshot_v1.customer_strategy_run%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;v snapshot_v1.customer_strategy_run_policy%ROWTYPE;t text;instant timestamptz;stop timestamptz;row_value record;
BEGIN
 IF session_user<>'customer_strategy_starter' OR s IS NULL OR key_value IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN 'REFUSED';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('START');IF NOT FOUND THEN RETURN 'REFUSED';END IF;
 t:=p.tenant_id;PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.run_tenant',t,true);
 -- Always in this order: recovery, person, right, limit. A withdrawal that commits first refuses this start; otherwise it waits for it.
 SELECT * INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN 'REFUSED';END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR UPDATE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN 'REFUSED';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO w FROM snapshot_v1.customer_strategy_request x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=key_value;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE e.tenant_id=t AND e.subject=s AND e.request_key=key_value) THEN RETURN 'REFUSED';END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=key_value;
 IF FOUND THEN RETURN CASE WHEN u.operator=p.actor AND u.minutes IS NOT DISTINCT FROM minutes_value THEN 'ALREADY' ELSE 'REFUSED' END;END IF;
 IF w.valid_until<=clock_timestamp() OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=key_value) THEN RETURN 'REFUSED';END IF;
 -- The owner's newest limit decides again now: a wish that waited does not carry an older, wider one.
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.valid_until<=clock_timestamp() OR l.max_open=0 OR l.max_day=0
  OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request r WHERE r.tenant_id=t AND r.subject=s AND r.request_key<>key_value
    AND snapshot_v1.customer_strategy_unresolved(r.tenant_id,r.subject,r.request_key))
  OR (SELECT count(*) FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key) WHERE r.tenant_id=t
   AND (snapshot_v1.customer_strategy_unresolved(r.tenant_id,r.subject,r.request_key) OR
   (NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(r.tenant_id,r.subject,r.request_key))
   AND (j.state IN ('PLANNED','RUNNING','RETRY_WAIT','REVIEW_PENDING') AND j.deadline>clock_timestamp()))))>=l.max_open
  OR (SELECT count(*) FROM snapshot_v1.customer_strategy_request r WHERE r.tenant_id=t AND r.requested_at>clock_timestamp()-interval '24 hours'
   AND (r.requested_at,r.subject::text,r.request_key::text)<(w.requested_at,w.subject::text,w.request_key::text))>=l.max_day THEN RETURN 'REFUSED';END IF;
 instant:=clock_timestamp();
 IF minutes_value IS NULL THEN stop:=instant+interval '5 minutes';
 ELSE
  SELECT * INTO v FROM snapshot_v1.customer_strategy_run_policy x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
  IF NOT FOUND OR v.valid_until<=instant OR minutes_value<6 OR minutes_value>v.max_minutes THEN RETURN 'REFUSED';END IF;
  stop:=least(instant+minutes_value*interval '1 minute',w.valid_until,q.expires_at,l.valid_until,v.valid_until);
  -- Too little is left of one of them: say so instead of starting something that cannot finish.
  IF stop<=instant+interval '5 minutes' THEN RETURN 'REFUSED';END IF;
 END IF;
 INSERT INTO snapshot_v1.customer_strategy_run(tenant_id,subject,request_key,operator,policy_version,minutes,started_at,deadline) VALUES(t,s,key_value,p.actor,v.version,minutes_value,instant,stop);
 -- One after the other, the strategy last: the existing rules for reading and showing a draft take the newest work of a person.
 FOR row_value IN SELECT x.n,x.stage,x.before FROM (VALUES(1,'A01',NULL),(2,'A02','A01'),(3,'A13',NULL),(4,'A14','A13'),(5,'GM',NULL)) x(n,stage,before) WHERE x.stage='GM' OR minutes_value IS NOT NULL ORDER BY x.n LOOP
  INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,predecessor,created_at,deadline)
   VALUES(t,s,snapshot_v1.customer_strategy_stage_key(key_value,row_value.stage),snapshot_v1.customer_strategy_stage_key(key_value,row_value.before),instant-(5-row_value.n)*interval '1 microsecond',stop);
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,snapshot_v1.customer_strategy_stage_key(key_value,row_value.stage),0,'PLANNED');
  INSERT INTO snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key,request_key,stage) VALUES(t,s,snapshot_v1.customer_strategy_stage_key(key_value,row_value.stage),key_value,row_value.stage);
 END LOOP;
 IF q.expires_at<=clock_timestamp() OR l.valid_until<=clock_timestamp() OR w.valid_until<=clock_timestamp() OR (v.version IS NOT NULL AND v.valid_until<=clock_timestamp()) THEN RAISE EXCEPTION 'customer right ended';END IF;
 RETURN 'STARTED';
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.start_customer_strategy(text,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.step_customer_strategy(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_dispatcher,customer_strategy_starter;
GRANT EXECUTE ON FUNCTION snapshot_v1.start_customer_strategy(text,text,integer) TO customer_strategy_starter;
GRANT EXECUTE ON FUNCTION snapshot_v1.step_customer_strategy(text,text) TO customer_strategy_dispatcher;
GRANT EXECUTE ON FUNCTION snapshot_v1.set_customer_strategy_run_window(integer,timestamptz) TO customer_strategy_limit_admin;
COMMIT;
