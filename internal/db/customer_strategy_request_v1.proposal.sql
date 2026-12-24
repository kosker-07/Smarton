-- A signed-in customer asks for one new strategy draft. Queue admission only.
-- Closed by default: no login is created here and the customer program needs its own two switches.
-- The caller names no tenant, subject or limit; everything comes from the current session row.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_request') IS NOT NULL OR to_regprocedure('snapshot_v1.read_gm_customer_draft(bytea)') IS NULL
  OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='customer_strategy_requester' AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN
  RAISE EXCEPTION 'customer strategy request prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
-- Which queued work a customer asked for; work an operator queued is never counted as theirs.
CREATE TABLE snapshot_v1.customer_strategy_request(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL CHECK(request_key~'^[a-f0-9]{48}$'),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key)
);
ALTER TABLE snapshot_v1.customer_strategy_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_strategy_request FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_strategy_request FROM PUBLIC;
DO $pol$ DECLARE tab text;mine constant text:='session_user=''customer_strategy_requester'' AND tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''')'; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant','queue_job','customer_strategy_request'] LOOP
  EXECUTE format('CREATE POLICY customer_request_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,mine);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','queue_grant'] LOOP
  EXECUTE format('CREATE POLICY customer_request_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',tab,mine);
 END LOOP;
 EXECUTE format('CREATE POLICY customer_request_insert ON snapshot_v1.customer_strategy_request FOR INSERT TO snapshot_owner WITH CHECK(%s)',mine);
 -- Only untouched work: no lease, no producer, no result.
 EXECUTE format('CREATE POLICY customer_request_insert ON snapshot_v1.queue_job FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''PLANNED'' AND revision=0 AND generation=0 AND predecessor IS NULL AND producer IS NULL)',mine);
 EXECUTE format('CREATE POLICY customer_request_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(%s AND state=''PLANNED'' AND revision=0)',mine);
END $pol$;
CREATE POLICY customer_request_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND encode(token_digest,'hex')=current_setting('smarton.request_session',true));
CREATE POLICY customer_request_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='customer_strategy_requester' AND encode(token_digest,'hex')=current_setting('smarton.request_session',true)) WITH CHECK(false);
-- 202 queued, 401 no current session, 403 no current right to ask, 409 this key was used, 429 one is open or three in 24 hours.
CREATE FUNCTION snapshot_v1.request_customer_strategy(digest_value bytea,key_value text) RETURNS integer
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;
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
 -- The exclusive lock puts two clicks of one customer in order; the limits below see the first.
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR UPDATE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN 403;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND request_key=key_value) THEN RETURN 409;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key)
   WHERE r.tenant_id=ss.tenant_id AND r.subject=ss.subject AND (j.state='UNKNOWN_EXTERNAL' OR (j.state IN ('PLANNED','RUNNING','RETRY_WAIT','REVIEW_PENDING') AND j.deadline>clock_timestamp())))
  OR (SELECT count(*) FROM snapshot_v1.customer_strategy_request r WHERE r.tenant_id=ss.tenant_id AND r.subject=ss.subject AND r.requested_at>clock_timestamp()-interval '24 hours')>=3 THEN RETURN 429;END IF;
 INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,created_at,deadline) VALUES(ss.tenant_id,ss.subject,key_value,clock_timestamp(),clock_timestamp()+interval '5 minutes');
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(ss.tenant_id,ss.subject,key_value,0,'PLANNED');
 INSERT INTO snapshot_v1.customer_strategy_request(tenant_id,subject,request_key) VALUES(ss.tenant_id,ss.subject,key_value);
 -- A session or grant that ended while waiting leaves nothing behind.
 IF ss.expires_at<=clock_timestamp() OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'customer request authority ended';END IF;
 RETURN 202;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.request_customer_strategy(bytea,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_requester;
GRANT EXECUTE ON FUNCTION snapshot_v1.request_customer_strategy(bytea,text) TO customer_strategy_requester;
COMMIT;
