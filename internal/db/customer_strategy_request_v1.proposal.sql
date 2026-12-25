-- A signed-in customer asks for one new strategy draft. This records a wish for at most 24 hours. It creates no queue work:
-- a separate operator login starts it (customer_strategy_dispatch_v1), and only then the usual time of queue work begins.
-- Closed by default: no login is created here and the customer program needs its own two switches.
-- The caller names no tenant, subject or limit; everything comes from the current session row and the owner's limit row.
-- Without a limit row nobody of that customer can ask.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_request') IS NOT NULL OR to_regprocedure('snapshot_v1.read_gm_customer_draft(bytea)') IS NULL
  OR (SELECT count(*) FROM pg_roles r WHERE rolname IN ('customer_strategy_requester','customer_strategy_limit_admin') AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>2 THEN
  RAISE EXCEPTION 'customer strategy request prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
-- What a customer asked for. Started work has the same key in queue_job; work an operator queued otherwise is never counted as theirs.
CREATE TABLE snapshot_v1.customer_strategy_request(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL CHECK(request_key~'^[a-f0-9]{48}$'),
 requested_at timestamptz NOT NULL,valid_until timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,subject,request_key),CHECK(valid_until>requested_at AND valid_until<=requested_at+interval '24 hours')
);
ALTER TABLE snapshot_v1.customer_strategy_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_request FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_request FROM PUBLIC;
-- Why a request ended before any work. The queue itself only knows FAILED.
CREATE TABLE snapshot_v1.customer_strategy_end(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 reason text NOT NULL CHECK(reason IN ('EXPIRED','RIGHT_ENDED','STAGE_FAILED')),ended_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_request(tenant_id,subject,request_key)
);
ALTER TABLE snapshot_v1.customer_strategy_end ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_end FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_end FROM PUBLIC;
-- Who may set the limits (POLICY) and who may start a wish (START): one named person each, for one customer, enrolled offline by the
-- schema owner. A login alone is not enough and no caller names a customer or an operator. Disabled means disabled: there is no way back online.
CREATE TABLE snapshot_v1.customer_strategy_principal(
 duty text PRIMARY KEY CHECK(duty IN ('POLICY','START')),tenant_id snapshot_v1.label NOT NULL,actor snapshot_v1.label NOT NULL,active boolean NOT NULL DEFAULT true,
 FOREIGN KEY(tenant_id,actor) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.customer_strategy_principal ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_principal FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_principal FROM PUBLIC;
CREATE POLICY strategy_principal_read ON snapshot_v1.customer_strategy_principal FOR SELECT TO snapshot_owner
 USING(session_user='snapshot_owner' OR (duty='POLICY' AND session_user='customer_strategy_limit_admin') OR (duty='START' AND session_user='customer_strategy_starter'));
CREATE POLICY strategy_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner
 USING(active AND ((duty='POLICY' AND session_user='customer_strategy_limit_admin') OR (duty='START' AND session_user='customer_strategy_starter'))) WITH CHECK(false);
CREATE POLICY strategy_principal_disable ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner
 USING(session_user='snapshot_owner' AND active) WITH CHECK(session_user='snapshot_owner' AND NOT active);
CREATE POLICY strategy_principal_member ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND member_role IN ('customer_strategy_owner','customer_strategy_operator')
  AND (session_user='snapshot_owner' OR (session_user IN ('customer_strategy_limit_admin','customer_strategy_starter') AND subject=nullif(current_setting('smarton.strategy_actor',true),''))));
CREATE POLICY strategy_principal_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND member_role IN ('customer_strategy_owner','customer_strategy_operator')
  AND session_user IN ('customer_strategy_limit_admin','customer_strategy_starter') AND subject=nullif(current_setting('smarton.strategy_actor',true),'')) WITH CHECK(false);
CREATE POLICY strategy_principal_enroll ON snapshot_v1.customer_strategy_principal FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='snapshot_owner' AND active AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=customer_strategy_principal.tenant_id AND m.subject=customer_strategy_principal.actor AND m.active
   AND m.member_role=CASE duty WHEN 'POLICY' THEN 'customer_strategy_owner' ELSE 'customer_strategy_operator' END));
-- The named person behind the calling login, held until the caller's transaction ends; no row when anything about them has ended.
CREATE FUNCTION snapshot_v1.customer_strategy_actor(duty_value text) RETURNS SETOF snapshot_v1.customer_strategy_principal
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.membership%ROWTYPE;
BEGIN
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.strategy_actor','',true);
 SELECT * INTO p FROM snapshot_v1.customer_strategy_principal x WHERE x.duty=duty_value AND x.active FOR SHARE;
 IF NOT FOUND OR NOT p.active THEN RETURN;END IF;
 PERFORM set_config('smarton.tenant',p.tenant_id,true);PERFORM set_config('smarton.strategy_actor',p.actor,true);
 SELECT * INTO m FROM snapshot_v1.membership x WHERE x.tenant_id=p.tenant_id AND x.subject=p.actor FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>(CASE duty_value WHEN 'POLICY' THEN 'customer_strategy_owner' ELSE 'customer_strategy_operator' END) THEN RETURN;END IF;
 RETURN NEXT p;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_actor(text) FROM PUBLIC;
-- How much one customer may ask, all persons together. The owner's separate login adds versions; only the newest one counts,
-- also when it has ended, and zero closes. Nothing here is a budget: money has its own approvals.
CREATE TABLE snapshot_v1.customer_strategy_limit(
 tenant_id snapshot_v1.label NOT NULL,version integer NOT NULL CHECK(version>0),
 max_open integer NOT NULL CHECK(max_open BETWEEN 0 AND 3),max_day integer NOT NULL CHECK(max_day BETWEEN 0 AND 10),
 set_by snapshot_v1.label NOT NULL,set_at timestamptz NOT NULL DEFAULT clock_timestamp(),valid_until timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,version),CHECK(valid_until>set_at AND valid_until<=set_at+interval '90 days')
);
ALTER TABLE snapshot_v1.customer_strategy_limit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_limit FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_limit FROM PUBLIC;
CREATE POLICY customer_limit_read ON snapshot_v1.customer_strategy_limit FOR SELECT TO snapshot_owner
 USING(session_user IN ('customer_strategy_limit_admin','customer_strategy_requester','customer_strategy_starter') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY customer_limit_add ON snapshot_v1.customer_strategy_limit FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='customer_strategy_limit_admin' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND set_by=nullif(current_setting('smarton.strategy_actor',true),''));
-- Counting for the whole customer needs the marked requests of the other persons, and the state of exactly that work.
CREATE POLICY customer_request_count ON snapshot_v1.customer_strategy_request FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY customer_request_count ON snapshot_v1.customer_strategy_end FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY customer_request_count ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key)));
DO $pol$ DECLARE tab text;mine constant text:='session_user=''customer_strategy_requester'' AND tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''')'; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant','queue_job','customer_strategy_request','customer_strategy_end'] LOOP
  EXECUTE format('CREATE POLICY customer_request_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,mine);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant'] LOOP
  EXECUTE format('CREATE POLICY customer_request_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',tab,mine);
 END LOOP;
 EXECUTE format('CREATE POLICY customer_request_insert ON snapshot_v1.customer_strategy_request FOR INSERT TO snapshot_owner WITH CHECK(%s)',mine);
END $pol$;
CREATE POLICY customer_request_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND encode(token_digest,'hex')=current_setting('smarton.request_session',true));
CREATE POLICY customer_request_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND encode(token_digest,'hex')=current_setting('smarton.request_session',true)) WITH CHECK(false);
CREATE OR REPLACE FUNCTION snapshot_v1.customer_strategy_unresolved(t text,s text,k text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.queue_job j WHERE j.tenant_id=t AND j.subject=s AND j.request_key=k AND j.state='UNKNOWN_EXTERNAL')
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_strategy_unresolved(text,text,text) FROM PUBLIC;
-- 202 recorded, 401 no current session, 403 no current right to ask or no limit set, 409 this key was used, 429 an own request is open or the customer's limit is reached.
CREATE FUNCTION snapshot_v1.request_customer_strategy(digest_value bytea,key_value text) RETURNS integer
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;instant timestamptz;
BEGIN
 IF session_user<>'customer_strategy_requester' OR octet_length(digest_value) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN 401;END IF;
 IF key_value IS NULL OR key_value!~'^[a-f0-9]{48}$' THEN RETURN 403;END IF;
 PERFORM set_config('smarton.request_session',encode(digest_value,'hex'),true);
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.request_subject','',true);
 -- The row can be locked only under its own tenant, so it is found first and then read again locked.
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=digest_value;
 IF NOT FOUND THEN RETURN 401;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.request_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=digest_value FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN 401;END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN 401;END IF;
 -- One person's clicks wait here for each other and for the closing step.
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR UPDATE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN 403;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND request_key=key_value)
  OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND request_key=key_value) THEN RETURN 409;END IF;
 -- All persons of the customer, and a new version of the limit, wait here for each other.
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||ss.tenant_id,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit WHERE tenant_id=ss.tenant_id ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.valid_until<=clock_timestamp() OR l.max_open=0 OR l.max_day=0 THEN RETURN 403;END IF;
 -- Open is a wish nobody has started or ended, work that still may run, and an unknown end for as long as nobody has settled it.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request r LEFT JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key)
   WHERE r.tenant_id=ss.tenant_id AND r.subject=ss.subject AND (snapshot_v1.customer_strategy_unresolved(r.tenant_id,r.subject,r.request_key) OR
    (NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(r.tenant_id,r.subject,r.request_key))
    AND ((j.request_key IS NULL AND r.valid_until>clock_timestamp()) OR (j.state IN ('PLANNED','RUNNING','RETRY_WAIT','REVIEW_PENDING') AND j.deadline>clock_timestamp())))))
  OR (SELECT count(*) FROM snapshot_v1.customer_strategy_request r LEFT JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key)
   WHERE r.tenant_id=ss.tenant_id AND (snapshot_v1.customer_strategy_unresolved(r.tenant_id,r.subject,r.request_key) OR
    (NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(r.tenant_id,r.subject,r.request_key))
    AND ((j.request_key IS NULL AND r.valid_until>clock_timestamp()) OR (j.state IN ('PLANNED','RUNNING','RETRY_WAIT','REVIEW_PENDING') AND j.deadline>clock_timestamp())))))>=l.max_open
  OR (SELECT count(*) FROM snapshot_v1.customer_strategy_request r WHERE r.tenant_id=ss.tenant_id AND r.requested_at>clock_timestamp()-interval '24 hours')>=l.max_day THEN RETURN 429;END IF;
 instant:=clock_timestamp();
 INSERT INTO snapshot_v1.customer_strategy_request(tenant_id,subject,request_key,requested_at,valid_until) VALUES(ss.tenant_id,ss.subject,key_value,instant,instant+interval '24 hours');
 -- A session or grant that ended while waiting leaves nothing behind.
 IF ss.expires_at<=clock_timestamp() OR q.expires_at<=clock_timestamp() OR l.valid_until<=clock_timestamp() THEN RAISE EXCEPTION 'customer request authority ended';END IF;
 RETURN 202;
END;$f$;
-- What became of the customer's latest own request. It changes nothing. 401 as above, otherwise 200 and one word:
-- NONE, QUEUED (waiting for an operator), WORKING (started), REVIEW, READY (accepted; reading the draft has its own rule), EXPIRED, RIGHT_ENDED, FAILED, UNKNOWN.
CREATE FUNCTION snapshot_v1.read_customer_strategy_request(digest_value bytea) RETURNS TABLE(status integer,state text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;r snapshot_v1.customer_strategy_request%ROWTYPE;j snapshot_v1.queue_job%ROWTYPE;why text;said text:='NONE';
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
  said:=CASE WHEN snapshot_v1.customer_strategy_unresolved(r.tenant_id,r.subject,r.request_key) THEN 'UNKNOWN' WHEN j.request_key IS NULL THEN coalesce(why,CASE WHEN r.valid_until>clock_timestamp() THEN 'QUEUED' ELSE 'EXPIRED' END)
   WHEN j.state='ACCEPTED' THEN 'READY' WHEN j.state='FAILED' THEN CASE WHEN why='STAGE_FAILED' THEN 'FAILED' ELSE coalesce(why,'FAILED') END
   WHEN j.state='RUNNING' AND j.deadline>clock_timestamp() THEN 'WORKING' WHEN j.state='RETRY_WAIT' AND j.deadline>clock_timestamp() THEN 'WORKING'
   WHEN j.state='PLANNED' THEN CASE WHEN j.deadline>clock_timestamp() THEN 'WORKING' ELSE 'EXPIRED' END
   WHEN j.state='REVIEW_PENDING' THEN CASE WHEN j.deadline>clock_timestamp() THEN 'REVIEW' ELSE 'EXPIRED' END ELSE 'UNKNOWN' END;
 END IF;
 IF ss.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 401,NULL::text;RETURN;END IF;
 RETURN QUERY SELECT 200,said;
END;$f$;
-- The owner's separate login adds a version: at most three open, ten a day, 90 days. It answers the new version, or nothing at all.
CREATE FUNCTION snapshot_v1.set_customer_strategy_limit(open_value integer,day_value integer,until_value timestamptz) RETURNS integer
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE n integer;p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR open_value IS NULL OR day_value IS NULL OR until_value IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN NULL;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||p.tenant_id,0));
 SELECT coalesce(max(version),0)+1 INTO n FROM snapshot_v1.customer_strategy_limit WHERE tenant_id=p.tenant_id;
 INSERT INTO snapshot_v1.customer_strategy_limit(tenant_id,version,max_open,max_day,set_by,valid_until) VALUES(p.tenant_id,n,open_value,day_value,p.actor,until_value);
 RETURN n;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.set_customer_strategy_limit(integer,integer,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.request_customer_strategy(bytea,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION snapshot_v1.read_customer_strategy_request(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_requester,customer_strategy_limit_admin;
GRANT EXECUTE ON FUNCTION snapshot_v1.set_customer_strategy_limit(integer,integer,timestamptz) TO customer_strategy_limit_admin;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_customer_strategy(bytea,text),snapshot_v1.read_customer_strategy_request(bytea) TO customer_strategy_requester;
COMMIT;
