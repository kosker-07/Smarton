-- What becomes of a customer's queued request. Proposal, installed by nobody; no login is created here.
-- It sees only work with a row in customer_strategy_request, for one fixed customer and person per call.
-- The dispatcher closes and names; a second, separate operator login starts one wish once. Nobody here claims or retries work,
-- and nobody holds a provider, budget or key right. Started work has the usual five minutes and needs every existing approval.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.step_customer_strategy(text,text)') IS NOT NULL OR to_regclass('snapshot_v1.customer_strategy_end') IS NULL OR to_regprocedure('snapshot_v1.request_customer_strategy(bytea,text)') IS NULL
  OR to_regclass('snapshot_v1.gm_hold_approval') IS NULL OR to_regclass('snapshot_v1.gm_hold_binding') IS NULL
  OR (SELECT count(*) FROM pg_roles r WHERE rolname IN ('customer_strategy_dispatcher','customer_strategy_starter') AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>2 THEN
  RAISE EXCEPTION 'customer strategy dispatch prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pol$ DECLARE tab text;place constant text:='tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''')';mine constant text:='session_user=''customer_strategy_dispatcher'' AND '||place;anyone constant text:='session_user IN (''customer_strategy_dispatcher'',''customer_strategy_starter'') AND '||place;starter constant text:='session_user=''customer_strategy_starter'' AND '||place; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant','queue_job','customer_strategy_request','customer_strategy_end','gm_hold_approval','gm_hold_binding'] LOOP
  EXECUTE format('CREATE POLICY customer_dispatch_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,anyone);
 END LOOP;
 EXECUTE format('CREATE POLICY customer_dispatch_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',anyone);
 -- Untouched work may only be closed.
 EXECUTE format('CREATE POLICY customer_dispatch_close ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(%s AND state=''PLANNED'' AND generation=0) WITH CHECK(%s AND state=''FAILED'' AND generation=0 AND producer IS NULL AND draft_sha256 IS NULL)',mine,mine);
 EXECUTE format('CREATE POLICY customer_dispatch_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''FAILED'')',mine);
 EXECUTE format('CREATE POLICY customer_dispatch_insert ON snapshot_v1.customer_strategy_end FOR INSERT TO snapshot_owner WITH CHECK(%s)',mine);
 -- Only untouched work of a recorded wish: no lease, no producer, no result.
 EXECUTE format('CREATE POLICY customer_start_insert ON snapshot_v1.queue_job FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''PLANNED'' AND revision=0 AND generation=0 AND predecessor IS NULL AND producer IS NULL)',starter);
 EXECUTE format('CREATE POLICY customer_start_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''PLANNED'' AND revision=0)',starter);
END $pol$;
-- One step for one customer: NONE, EXPIRED and RIGHT_ENDED (closed now), WAITING (a wish, no work yet),
-- STARTED (work without a current approval), READY (an approval
-- for exactly this work exists; the existing GM worker still checks everything itself), WORKING, UNKNOWN (a person must look), CLOSED (not now).
CREATE FUNCTION snapshot_v1.step_customer_strategy(t text,s text) RETURNS TABLE(result text,job_key text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_grant%ROWTYPE;j snapshot_v1.queue_job%ROWTYPE;w snapshot_v1.customer_strategy_request%ROWTYPE;why text;allowed boolean;
BEGIN
 -- recovery_is_open holds its row until this transaction ends: a quarantine waits, or this step does.
 IF session_user<>'customer_strategy_dispatcher' OR t IS NULL OR s IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 'CLOSED'::text,NULL::text;RETURN;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 -- The same lock as the customer's click and a second dispatcher.
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR UPDATE;
 allowed:=FOUND AND q.active AND q.expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role='viewer');
 SELECT x.* INTO j FROM snapshot_v1.queue_job x JOIN snapshot_v1.customer_strategy_request r ON (r.tenant_id,r.subject,r.request_key)=(x.tenant_id,x.subject,x.request_key)
  WHERE x.tenant_id=t AND x.subject=s AND x.state='PLANNED' AND x.generation=0 ORDER BY x.created_at,x.request_key LIMIT 1 FOR UPDATE OF x;
 IF FOUND THEN
  why:=CASE WHEN j.deadline<=clock_timestamp() THEN 'EXPIRED' WHEN NOT allowed THEN 'RIGHT_ENDED' END;
  IF why IS NULL THEN
   RETURN QUERY SELECT CASE WHEN EXISTS(SELECT 1 FROM snapshot_v1.gm_hold_approval a JOIN snapshot_v1.gm_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
    WHERE a.tenant_id=t AND a.subject=s AND a.job_id=j.request_key AND a.generation=1 AND least(a.grant_expiry,a.reservation_expiry,a.lease_until)>extract(epoch FROM clock_timestamp())) THEN 'READY' ELSE 'STARTED' END,j.request_key::text;RETURN;
  END IF;
  UPDATE snapshot_v1.queue_job x SET state='FAILED',revision=x.revision+1 WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j.request_key AND x.revision=j.revision;
  IF NOT FOUND THEN RAISE EXCEPTION 'customer request changed';END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,j.request_key,j.revision+1,'FAILED');
  INSERT INTO snapshot_v1.customer_strategy_end(tenant_id,subject,request_key,reason) VALUES(t,s,j.request_key,why);
  RETURN QUERY SELECT why,j.request_key::text;RETURN;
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
-- A person decided to begin one exact wish. STARTED once; ALREADY changes nothing; REFUSED when it has ended, ran out or lost its right.
CREATE FUNCTION snapshot_v1.start_customer_strategy(t text,s text,key_value text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_grant%ROWTYPE;w snapshot_v1.customer_strategy_request%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_starter' OR t IS NULL OR s IS NULL OR key_value IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN 'REFUSED';END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 -- The same lock as the click, the closing step and a second start.
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR UPDATE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp()
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role='viewer') THEN RETURN 'REFUSED';END IF;
 SELECT * INTO w FROM snapshot_v1.customer_strategy_request x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=key_value;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE e.tenant_id=t AND e.subject=s AND e.request_key=key_value) THEN RETURN 'REFUSED';END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=key_value) THEN RETURN 'ALREADY';END IF;
 IF w.valid_until<=clock_timestamp() THEN RETURN 'REFUSED';END IF;
 INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,created_at,deadline) VALUES(t,s,key_value,clock_timestamp(),clock_timestamp()+interval '5 minutes');
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,key_value,0,'PLANNED');
 IF q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'customer right ended';END IF;
 RETURN 'STARTED';
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.start_customer_strategy(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.step_customer_strategy(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_dispatcher,customer_strategy_starter;
GRANT EXECUTE ON FUNCTION snapshot_v1.start_customer_strategy(text,text,text) TO customer_strategy_starter;
GRANT EXECUTE ON FUNCTION snapshot_v1.step_customer_strategy(text,text) TO customer_strategy_dispatcher;
COMMIT;
