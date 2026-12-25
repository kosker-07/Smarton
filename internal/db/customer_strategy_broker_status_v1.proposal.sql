-- Review-only customer status overlay, after the exact managed broker proposals.
-- No provider rights, credentials, worker launch, budget change, receipt or draft
-- writer. Metadata-only terminal holds are different from submission ambiguity.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF (SELECT count(*) FROM (VALUES
 ('snapshot_v1.customer_strategy_unresolved(text,text,text)','f40c49cc72a92bc53bb7510a7b39f7320964cb213b6e234ff1c4468e1813a631',false,NULL::text),
 ('snapshot_v1.read_customer_strategy_request(bytea)','fb61e517686240653bd773be57bc73c16038a57af9dbb4e8130e645fffc4c76b',true,'customer_strategy_requester'),
 ('snapshot_v1.step_customer_strategy(text,text)','1debc7856b7f367a846bdad77457ac50c83a98aa03c1526aec95cdeb48949a7b',true,'customer_strategy_dispatcher')
 ) v(sig,digest,definer,reader) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile='v'
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1
 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
  WHERE a.grantee<>p.proowner AND (v.reader IS NULL OR a.grantee<>to_regrole(v.reader)::oid OR a.privilege_type<>'EXECUTE' OR a.is_grantable)))<>3
 OR (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('snapshot_v1.manifest_broker_request'),to_regclass('snapshot_v1.manifest_broker_consumed'),to_regclass('snapshot_v1.manifest_broker_unknown'),to_regclass('snapshot_v1.role_attempt'),to_regclass('snapshot_v1.production_dispatch'))
  AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner')<>5
 THEN RAISE EXCEPTION 'customer broker status exact prerequisites';END IF;
END $p$;


CREATE FUNCTION snapshot_v1.customer_broker_scope(t text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user IN ('customer_strategy_requester','customer_strategy_starter','customer_strategy_dispatcher')
 AND t=nullif(current_setting('smarton.tenant',true),'')
$f$;

CREATE FUNCTION snapshot_v1.customer_strategy_queue_unresolved(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.queue_job j WHERE j.tenant_id=t AND j.subject=s AND j.request_key=k AND j.state='UNKNOWN_EXTERNAL')
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j
   ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
   JOIN snapshot_v1.queue_job g ON (g.tenant_id,g.subject,g.request_key)=(x.tenant_id,x.subject,x.request_key)
   WHERE x.tenant_id=t AND x.subject=s AND x.request_key=k AND x.stage<>'GM'
   AND (j.state='UNKNOWN_EXTERNAL' OR (g.state='FAILED' AND j.state IN ('RUNNING','RETRY_WAIT'))))
$f$;

CREATE FUNCTION snapshot_v1.customer_broker_outcome(t text,s text,k text) RETURNS text
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 WITH mapped AS (
  SELECT x.tenant_id,x.subject,x.job_key,x.stage,j.state FROM snapshot_v1.customer_strategy_run_job x
  JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)
  WHERE snapshot_v1.customer_broker_scope(t) IS TRUE AND (x.tenant_id,x.subject,x.request_key)=(t,s,k)
 ), uncertain AS (
  SELECT m.tenant_id,m.subject,m.job_key
   FROM mapped m JOIN snapshot_v1.manifest_broker_request r ON (r.tenant_id,r.subject,r.job_id,r.stage)=(m.tenant_id,m.subject,m.job_key,m.stage)
   JOIN snapshot_v1.manifest_broker_consumed c ON (c.tenant_id,c.subject,c.job_id,c.epoch,c.challenge_sha,c.attempt_id)=(r.tenant_id,r.subject,r.job_id,r.epoch,r.challenge_sha,r.attempt_id)
   LEFT JOIN snapshot_v1.manifest_broker_unknown u ON (u.tenant_id,u.subject,u.job_id,u.epoch,u.challenge_sha)=(c.tenant_id,c.subject,c.job_id,c.epoch,c.challenge_sha)
   WHERE u.job_id IS NOT NULL OR (r.expires_at<=clock_timestamp() AND m.state<>'ACCEPTED')
 )
 SELECT CASE
 WHEN EXISTS(SELECT 1 FROM mapped m JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id)=(m.tenant_id,m.subject,m.job_key) WHERE a.state='UNKNOWN_EXTERNAL')
  OR EXISTS(SELECT 1 FROM uncertain u JOIN snapshot_v1.production_dispatch d ON (d.tenant_id,d.subject,d.job_id)=(u.tenant_id,u.subject,u.job_key))
 THEN 'UNKNOWN'::text
 WHEN EXISTS(SELECT 1 FROM uncertain) THEN 'CHECK_REQUIRED'::text
 ELSE NULL::text END
$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.customer_strategy_unresolved(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.customer_strategy_queue_unresolved(t,s,k)
 OR snapshot_v1.customer_broker_outcome(t,s,k) IS NOT NULL
$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.read_customer_strategy_request(digest_value bytea) RETURNS TABLE(status integer,state text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;r snapshot_v1.customer_strategy_request%ROWTYPE;j snapshot_v1.queue_job%ROWTYPE;why text;broker_state text;said text:='NONE';
BEGIN
 IF session_user<>'customer_strategy_requester' OR octet_length(digest_value) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,NULL::text;RETURN;END IF;
 PERFORM set_config('smarton.request_session',encode(digest_value,'hex'),true);
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.request_subject','',true);
 SELECT * INTO ss FROM snapshot_v1.customer_session x WHERE x.token_digest=digest_value;
 IF NOT FOUND THEN RETURN QUERY SELECT 401,NULL::text;RETURN;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.request_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session x WHERE x.token_digest=digest_value FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN QUERY SELECT 401,NULL::text;RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,NULL::text;RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.customer_strategy_request x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject ORDER BY snapshot_v1.customer_strategy_unresolved(x.tenant_id,x.subject,x.request_key) DESC,x.requested_at DESC,x.request_key DESC LIMIT 1;
 IF FOUND THEN
  SELECT e.reason INTO why FROM snapshot_v1.customer_strategy_end e WHERE e.tenant_id=ss.tenant_id AND e.subject=ss.subject AND e.request_key=r.request_key;
  SELECT * INTO j FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.request_key=r.request_key;
  -- Work whose time ran out while it ran has an unknown end; only a wish, untouched work or unreviewed work has simply expired.
  broker_state:=snapshot_v1.customer_broker_outcome(r.tenant_id,r.subject,r.request_key);
  said:=CASE WHEN snapshot_v1.customer_strategy_queue_unresolved(r.tenant_id,r.subject,r.request_key) THEN 'UNKNOWN' WHEN broker_state IS NOT NULL THEN broker_state WHEN j.request_key IS NULL THEN coalesce(why,CASE WHEN r.valid_until>clock_timestamp() THEN 'QUEUED' ELSE 'EXPIRED' END)
   WHEN j.state='ACCEPTED' THEN 'READY' WHEN j.state='FAILED' THEN CASE WHEN why='STAGE_FAILED' THEN 'FAILED' ELSE coalesce(why,'FAILED') END
   WHEN j.state='RUNNING' AND j.deadline>clock_timestamp() THEN 'WORKING' WHEN j.state='RETRY_WAIT' AND j.deadline>clock_timestamp() THEN 'WORKING'
   WHEN j.state='PLANNED' THEN CASE WHEN j.deadline>clock_timestamp() THEN 'WORKING' ELSE 'EXPIRED' END
   WHEN j.state='REVIEW_PENDING' THEN CASE WHEN j.deadline>clock_timestamp() THEN 'REVIEW' ELSE 'EXPIRED' END ELSE 'UNKNOWN' END;
 END IF;
 IF ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,NULL::text;RETURN;END IF;
 RETURN QUERY SELECT 200,said;
END;$f$;

CREATE OR REPLACE FUNCTION snapshot_v1.step_customer_strategy(t text,s text) RETURNS TABLE(result text,job_key text)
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
  IF snapshot_v1.customer_strategy_unresolved(t,s,j.request_key) THEN RETURN QUERY SELECT 'UNKNOWN'::text,j.request_key::text;RETURN;END IF;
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
 IF FOUND THEN RETURN QUERY SELECT CASE WHEN snapshot_v1.customer_strategy_unresolved(t,s,j.request_key) THEN 'UNKNOWN' ELSE 'WORKING' END,j.request_key::text;RETURN;END IF;
 RETURN QUERY SELECT 'NONE'::text,NULL::text;
END;$f$;

REVOKE ALL ON FUNCTION snapshot_v1.customer_broker_scope(text),snapshot_v1.customer_broker_outcome(text,text,text),snapshot_v1.customer_strategy_queue_unresolved(text,text,text) FROM PUBLIC;

CREATE POLICY customer_broker_status_read ON snapshot_v1.manifest_broker_request FOR SELECT TO snapshot_owner USING(snapshot_v1.customer_broker_scope(tenant_id::text));

CREATE POLICY customer_broker_status_read ON snapshot_v1.manifest_broker_consumed FOR SELECT TO snapshot_owner USING(snapshot_v1.customer_broker_scope(tenant_id::text));

CREATE POLICY customer_broker_status_read ON snapshot_v1.manifest_broker_unknown FOR SELECT TO snapshot_owner USING(snapshot_v1.customer_broker_scope(tenant_id::text));

CREATE POLICY customer_broker_status_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner USING(snapshot_v1.customer_broker_scope(tenant_id::text));

CREATE POLICY customer_broker_status_read ON snapshot_v1.production_dispatch FOR SELECT TO snapshot_owner USING(snapshot_v1.customer_broker_scope(tenant_id::text));

COMMIT;
