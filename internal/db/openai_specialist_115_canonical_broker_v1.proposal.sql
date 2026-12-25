-- One shared protected synthetic-local broker for the eight specialist jobs.
-- Default-off: empty independent binding/request inventory. No actual provider
-- hostname or billable call; only canonical fixture model gpt-approved-test.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('snapshot_v1.specialist_canonical_transport_candidate(text,text,text,text,bigint,text,text,text,text,text,text,text)') IS NULL
 OR NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_specialist_broker' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'specialist broker prerequisites unavailable'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
-- Preserve exact old deny paths; no legacy function bodies or ACL replacements.
DO $historic$ BEGIN
 IF (SELECT count(*) FROM (VALUES ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','30abdc6e77f1b27e9d4c54bb2691657cea8d18e234a5d88a9b0d2866ba0f1532'),('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','08af963a9571295bc7116813619c8d5d4fb8b861390b6ef06e711fb02d769d0f'),('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','e344ab7241913314449a0a8901d91d94b981540d8d9dc1fa46742a20a6d52167')) v(sig,digest)
 JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE') AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee='role_attempt_runtime'::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))<>3
 THEN RAISE EXCEPTION 'specialist historical legacy scope drift';END IF;
END $historic$;

CREATE TABLE snapshot_v1.specialist_broker_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 broker_login name NOT NULL CHECK(broker_login='customer_strategy_specialist_broker'),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.specialist_transport_binding(tenant_id,subject,job_id,lease_generation));
CREATE TABLE snapshot_v1.specialist_broker_request(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 challenge_sha text NOT NULL UNIQUE CHECK(challenge_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.specialist_broker_binding(tenant_id,subject,job_id,lease_generation));
CREATE TABLE snapshot_v1.specialist_broker_consumed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,
 challenge_sha text NOT NULL CHECK(challenge_sha~'^[a-f0-9]{64}$'),
 state text NOT NULL CHECK(state IN ('ARMED','WIRE_ADMITTED','PRESEND','OBSERVED','UNKNOWN_EXTERNAL')),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.specialist_broker_request(tenant_id,subject,job_id,lease_generation));
CREATE TABLE snapshot_v1.specialist_broker_observation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,
 request_sha256 text NOT NULL CHECK(request_sha256~'^[a-f0-9]{64}$'),
 payload_sha256 text NOT NULL CHECK(payload_sha256~'^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256~'^[a-f0-9]{64}$'),
 response_id_sha256 text NOT NULL UNIQUE CHECK(response_id_sha256~'^[a-f0-9]{64}$'),
 response_sha256 text NOT NULL CHECK(response_sha256~'^[a-f0-9]{64}$'),
 reply_sha256 text NOT NULL CHECK(reply_sha256~'^[a-f0-9]{64}$'),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256~'^[a-f0-9]{64}$'),
 input_tokens bigint NOT NULL CHECK(input_tokens BETWEEN 1 AND 100000),
 output_tokens bigint NOT NULL CHECK(output_tokens BETWEEN 1 AND 100000),
 cost_microusd bigint NOT NULL CHECK(cost_microusd BETWEEN 0 AND 1000000000000),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.specialist_broker_consumed(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256) REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256));
DO $rls$ DECLARE x text;
 sc constant text:='tenant_id=nullif(current_setting(''smarton.specialist_broker_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_broker_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_broker_job'',true),'''')';
 role_scope text;writer text;
BEGIN
 FOREACH x IN ARRAY ARRAY['specialist_broker_binding','specialist_broker_request','specialist_broker_consumed','specialist_broker_observation'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',x);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',x);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',x);
  role_scope:=CASE x WHEN 'specialist_broker_observation' THEN 'session_user IN (''role_attempt_runtime'',''specialist_response_reviewer'',''specialist_draft_promoter'') AND '
   ELSE 'session_user IN (''snapshot_owner'',''customer_strategy_specialist_broker'',''role_attempt_runtime'') AND ' END;
  writer:=CASE x WHEN 'specialist_broker_binding' THEN 'session_user=''snapshot_owner'' AND '
    WHEN 'specialist_broker_request' THEN 'session_user=''customer_strategy_specialist_broker'' AND '
    ELSE 'session_user=''role_attempt_runtime'' AND ' END;
  EXECUTE format('CREATE POLICY specialist_broker_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s%s)',x,role_scope,sc);
  EXECUTE format('CREATE POLICY specialist_broker_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(%s%s)',x,writer,sc);
  IF x='specialist_broker_consumed' THEN
   EXECUTE format('CREATE POLICY specialist_broker_update ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s%s) WITH CHECK(%s%s)',x,writer,sc,writer,sc);
  ELSE
   EXECUTE format('CREATE POLICY specialist_broker_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s%s) WITH CHECK(false)',x,role_scope,sc);
  END IF;
 END LOOP;
END $rls$;
CREATE POLICY specialist_broker_meta_read ON snapshot_v1.specialist_transport_binding FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_specialist_broker' AND tenant_id=nullif(current_setting('smarton.specialist_broker_tenant',true),'')
 AND subject=nullif(current_setting('smarton.specialist_broker_subject',true),'') AND job_id=nullif(current_setting('smarton.specialist_broker_job',true),''));
CREATE POLICY specialist_broker_meta_lock ON snapshot_v1.specialist_transport_binding FOR UPDATE TO snapshot_owner
 USING(session_user='customer_strategy_specialist_broker' AND tenant_id=nullif(current_setting('smarton.specialist_broker_tenant',true),'')
 AND subject=nullif(current_setting('smarton.specialist_broker_subject',true),'') AND job_id=nullif(current_setting('smarton.specialist_broker_job',true),'')) WITH CHECK(false);
-- Output reviewers have metadata only; no ciphertext/select ACL.
DO $out$ DECLARE tab text;
 scope constant text:='session_user IN (''specialist_response_reviewer'',''specialist_draft_promoter'') AND tenant_id=nullif(current_setting(''smarton.specialist_broker_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_broker_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_broker_job'',true),'''')';
BEGIN
 FOREACH tab IN ARRAY ARRAY['production_dispatch','role_attempt'] LOOP
  EXECUTE format('CREATE POLICY specialist_broker_output_current ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,scope);
 END LOOP;
END $out$;
CREATE FUNCTION snapshot_v1.specialist_broker_scope(t text,s text,j text) RETURNS void LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.specialist_broker_tenant',t,true);
 PERFORM set_config('smarton.specialist_broker_subject',s,true);
 PERFORM set_config('smarton.specialist_broker_job',j,true);
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_request_launch(t text,s text,j text,g bigint,launch_hash text,challenge_hash text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_broker_binding%ROWTYPE;x snapshot_v1.specialist_transport_binding%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_specialist_broker' OR t IS NULL OR s IS NULL OR j IS NULL
 OR (launch_hash~'^[a-f0-9]{64}$') IS DISTINCT FROM true OR (challenge_hash~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_broker_scope(t,s,j);
 SELECT * INTO b FROM snapshot_v1.specialist_broker_binding WHERE (tenant_id,subject,job_id,lease_generation,broker_login)=(t,s,j,g,session_user) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR b.launch_sha<>launch_hash THEN RETURN false;END IF;
 SELECT * INTO x FROM snapshot_v1.specialist_transport_binding WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR SHARE;
 IF NOT FOUND OR x.expires_at<=clock_timestamp() OR x.launch_sha<>launch_hash THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.specialist_broker_request VALUES(t,s,j,g,challenge_hash,least(b.expires_at,x.expires_at)) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_current(t text,s text,j text,w text,g bigint,challenge bytea,expected_state text)
 RETURNS SETOF snapshot_v1.specialist_transport_binding LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.specialist_transport_binding%ROWTYPE;b snapshot_v1.specialist_source_binding%ROWTYPE;r snapshot_v1.specialist_broker_request%ROWTYPE;
 z snapshot_v1.role_attempt%ROWTYPE;c snapshot_v1.specialist_broker_consumed%ROWTYPE;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') OR challenge IS NULL OR octet_length(challenge)<>32
 OR j !~ '^sp1-[a-f0-9]{48}-A(03|06|07|08|09|10|11|12)$' THEN RETURN;END IF;
 h:=encode(sha256(challenge),'hex');
 PERFORM snapshot_v1.specialist_broker_scope(t,s,j);
 PERFORM set_config('smarton.specialist_source_tenant',t,true);PERFORM set_config('smarton.specialist_source_subject',s,true);PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO x FROM snapshot_v1.specialist_transport_binding WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR SHARE;
 IF NOT FOUND OR x.expires_at<=clock_timestamp() THEN RETURN;END IF;
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,worker_actor)=(t,s,j,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() THEN RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.specialist_broker_request WHERE (tenant_id,subject,job_id,lease_generation,challenge_sha)=(t,s,j,g,h) FOR SHARE;
 IF NOT FOUND OR r.expires_at<=clock_timestamp() THEN RETURN;END IF;
 SELECT * INTO z FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id,lease_generation,worker_actor)=(t,s,j,g,w) FOR SHARE;
 IF NOT FOUND OR z.state<>'PRESEND' THEN RETURN;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.specialist_canonical_transport_candidate(t,s,j,w,g,b.role,b.role_job_sha,x.authority_sha,x.source_sha,x.request_sha,x.payload_sha,x.shape_sha)) THEN RETURN;END IF;
 SELECT * INTO c FROM snapshot_v1.specialist_broker_consumed WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR UPDATE;
 IF expected_state='NEW' THEN IF FOUND THEN RETURN;END IF;
 ELSIF NOT FOUND OR (c.worker_actor,c.challenge_sha,c.state) IS DISTINCT FROM (w,h,expected_state) THEN RETURN;END IF;
 RETURN NEXT x;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_private_dispatch_current(t text,s text,j text,req text,payload text,conf text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.specialist_transport_binding%ROWTYPE;h text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.specialist_broker_tenant',true),'')
 OR s IS DISTINCT FROM nullif(current_setting('smarton.specialist_broker_subject',true),'') OR j IS DISTINCT FROM nullif(current_setting('smarton.specialist_broker_job',true),'')
 OR (current_setting('smarton.specialist_broker_secret',true)~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN false;END IF;
 h:=encode(sha256(decode(current_setting('smarton.specialist_broker_secret',true),'hex')),'hex');
 SELECT * INTO x FROM snapshot_v1.specialist_transport_binding WHERE (tenant_id,subject,job_id,request_sha,payload_sha,configuration_sha)=(t,s,j,req,payload,conf)
  AND EXISTS(SELECT FROM snapshot_v1.specialist_broker_consumed c WHERE (c.tenant_id,c.subject,c.job_id,c.lease_generation,c.challenge_sha,c.state)=
   (t,s,j,specialist_transport_binding.lease_generation,h,'ARMED'));
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_consume_and_cipher(t text,s text,j text,w text,g bigint,challenge bytea)
 RETURNS TABLE(key_ref text,generation bigint,encryption_key_version text,nonce bytea,ciphertext bytea,configuration_sha text,deadline bigint,
 approved_input integer,input_rate bigint,output_rate bigint,owner_cap bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.specialist_transport_binding%ROWTYPE;p snapshot_v1.production_provider_approval%ROWTYPE;
 a snapshot_v1.role_attempt_grant%ROWTYPE;v snapshot_v1.customer_api_vault%ROWTYPE;d bigint;c numeric;
BEGIN
 -- Exact disposable product database + synthetic model/key version only.
 IF current_database()<>'smarton_strategy_fixture' THEN RETURN;END IF;
 SELECT * INTO x FROM snapshot_v1.specialist_broker_current(t,s,j,w,g,challenge,'NEW');
 IF NOT FOUND THEN RETURN;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 SELECT * INTO x FROM snapshot_v1.specialist_broker_current(t,s,j,w,g,challenge,'NEW');IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO a FROM snapshot_v1.specialist_attempt_current_row(t,s,j,w,g);IF NOT FOUND OR a.model<>'gpt-approved-test' THEN RETURN;END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR (v.key_ref,v.generation,v.encryption_key_version) IS DISTINCT FROM (x.credential_ref,x.credential_generation,'fixture-v1') THEN RETURN;END IF;
 d:=least(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at,floor(extract(epoch FROM x.expires_at))::bigint,floor(extract(epoch FROM p.expires_at))::bigint);
 c:=ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+a.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000);
 IF d<=extract(epoch FROM clock_timestamp()) OR c<1 OR c>least(a.reserved_microusd,p.owner_cap_microusd) THEN RETURN;END IF;
 INSERT INTO snapshot_v1.specialist_broker_consumed VALUES(t,s,j,g,w,encode(sha256(challenge),'hex'),'ARMED') ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN;END IF;
 PERFORM set_config('smarton.specialist_broker_secret',encode(challenge,'hex'),true);
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,approved_input_tokens,
  max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,s,j,x.request_sha,x.payload_sha,x.configuration_sha,p.approved_input_tokens,a.max_output_tokens,c::bigint,p.owner_cap_microusd,a.reserved_microusd);
 UPDATE snapshot_v1.specialist_broker_consumed SET state='WIRE_ADMITTED' WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) AND state='ARMED';
 IF NOT FOUND THEN RAISE EXCEPTION 'specialist admission unconfirmed';END IF;
 PERFORM set_config('smarton.specialist_broker_secret','',true);
 RETURN QUERY SELECT v.key_ref,v.generation,v.encryption_key_version,v.nonce,v.ciphertext,x.configuration_sha,d,p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_wire_arm(t text,s text,j text,w text,g bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT EXISTS(SELECT FROM snapshot_v1.specialist_broker_current(t,s,j,w,g,challenge,'WIRE_ADMITTED')) THEN RETURN false;END IF;
 UPDATE snapshot_v1.specialist_broker_consumed SET state='PRESEND'
 WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) AND state='WIRE_ADMITTED' AND challenge_sha=encode(sha256(challenge),'hex');
 RETURN FOUND;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_wire_current(t text,s text,j text,w text,g bigint,challenge bytea) RETURNS boolean
 LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT FROM snapshot_v1.specialist_broker_current(t,s,j,w,g,challenge,'PRESEND'))
 $f$;
CREATE FUNCTION snapshot_v1.specialist_broker_observe(t text,s text,j text,w text,g bigint,challenge bytea,response_id text,response_hash text,reply_hash text,
 normalized_hash text,input_count bigint,output_count bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x snapshot_v1.specialist_transport_binding%ROWTYPE;p snapshot_v1.production_provider_approval%ROWTYPE;d snapshot_v1.production_dispatch%ROWTYPE;
BEGIN
 SELECT * INTO x FROM snapshot_v1.specialist_broker_current(t,s,j,w,g,challenge,'PRESEND');IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) FOR SHARE;
 SELECT * INTO d FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)=(t,s,j,x.request_sha,x.payload_sha,x.configuration_sha) FOR SHARE;
 IF NOT FOUND OR (response_id~'^[a-f0-9]{64}$' AND response_hash~'^[a-f0-9]{64}$' AND reply_hash~'^[a-f0-9]{64}$' AND normalized_hash~'^[a-f0-9]{64}$') IS DISTINCT FROM true
 OR (input_count BETWEEN 1 AND d.approved_input_tokens AND output_count BETWEEN 1 AND d.max_output_tokens
 AND cost=ceil((input_count::numeric*p.input_rate_microusd_per_million+output_count::numeric*p.output_rate_microusd_per_million)/1000000)
 AND cost<=least(d.quoted_ceiling_microusd,d.owner_cap_microusd,d.reserved_microusd)) IS DISTINCT FROM true THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.specialist_broker_observation(tenant_id,subject,job_id,lease_generation,worker_actor,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,normalized_sha256,input_tokens,output_tokens,cost_microusd)
 VALUES(t,s,j,g,w,x.request_sha,x.payload_sha,x.configuration_sha,response_id,response_hash,reply_hash,normalized_hash,input_count,output_count,cost) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 UPDATE snapshot_v1.specialist_broker_consumed SET state='OBSERVED' WHERE (tenant_id,subject,job_id,lease_generation)=(t,s,j,g) AND state='PRESEND';
 IF NOT FOUND THEN RAISE EXCEPTION 'specialist observation state differs';END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_mark_unknown(t text,s text,j text,w text,g bigint,challenge bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE res text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR challenge IS NULL OR octet_length(challenge)<>32 THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_broker_scope(t,s,j);
 UPDATE snapshot_v1.specialist_broker_consumed SET state='UNKNOWN_EXTERNAL' WHERE (tenant_id,subject,job_id,lease_generation,worker_actor,challenge_sha)=(t,s,j,g,w,encode(sha256(challenge),'hex')) AND state IN ('WIRE_ADMITTED','PRESEND');
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT reservation_id INTO res FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id,lease_generation,worker_actor)=(t,s,j,g,w);
 IF NOT FOUND THEN RAISE EXCEPTION 'specialist obligation unavailable';END IF;
 PERFORM snapshot_v1.attempt_hold_unknown(t,res);
 RETURN true;
END;$f$;
CREATE FUNCTION snapshot_v1.specialist_broker_observation_current(t text,s text,j text,w text,g bigint,request_hash text,payload_hash text,response_hash text,normalized_hash text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user NOT IN ('role_attempt_runtime','specialist_response_reviewer','specialist_draft_promoter') OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_broker_scope(t,s,j);
 IF snapshot_v1.specialist_job_current(t,s,j,right(j,3)) IS DISTINCT FROM true THEN RETURN false;END IF;
 RETURN EXISTS(SELECT FROM snapshot_v1.specialist_broker_observation o
 JOIN snapshot_v1.production_dispatch d USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id,request_sha256)
 WHERE (o.tenant_id,o.subject,o.job_id,o.lease_generation,o.worker_actor,o.request_sha256,o.payload_sha256,o.response_sha256,o.normalized_sha256)
 =(t,s,j,g,w,request_hash,payload_hash,response_hash,normalized_hash) AND a.state IN ('PRESEND','REVIEW_PENDING')
 AND a.lease_generation=g AND a.worker_actor=w AND (a.state='PRESEND' OR a.output_sha256=normalized_hash));
END;$f$;







DO $guard$ DECLARE prior constant text:=$prior$
BEGIN
 IF NEW.job_id LIKE 'sp1-%' THEN RAISE EXCEPTION 'specialist direct provider dispatch disabled';END IF;
 RETURN NEW;
END $prior$; next_body constant text:=$next$
BEGIN
 IF NEW.job_id LIKE 'sp1-%' AND snapshot_v1.specialist_private_dispatch_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.request_sha256,NEW.payload_sha256,NEW.configuration_sha256) IS DISTINCT FROM true THEN RAISE EXCEPTION 'specialist direct provider dispatch disabled';END IF;
 RETURN NEW;
END $next$; actual text; acl aclitem[];
BEGIN
 SELECT p.prosrc,p.proacl INTO actual,acl FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.specialist_direct_dispatch_hold()') AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef AND p.provolatile='v';
 IF NOT FOUND OR actual IS DISTINCT FROM prior THEN RAISE EXCEPTION 'specialist direct stop exact predecessor unavailable';END IF;
 EXECUTE format('CREATE OR REPLACE FUNCTION snapshot_v1.specialist_direct_dispatch_hold() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',next_body);
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.specialist_direct_dispatch_hold()') AND p.prosrc=next_body AND p.proacl IS NOT DISTINCT FROM acl) THEN RAISE EXCEPTION 'specialist stop successor differs';END IF;
END $guard$;

REVOKE ALL ON FUNCTION snapshot_v1.specialist_broker_scope(text,text,text),snapshot_v1.specialist_broker_request_launch(text,text,text,bigint,text,text),
 snapshot_v1.specialist_broker_current(text,text,text,text,bigint,bytea,text),snapshot_v1.specialist_private_dispatch_current(text,text,text,text,text,text),
 snapshot_v1.specialist_broker_consume_and_cipher(text,text,text,text,bigint,bytea),snapshot_v1.specialist_broker_wire_arm(text,text,text,text,bigint,bytea),
 snapshot_v1.specialist_broker_wire_current(text,text,text,text,bigint,bytea),snapshot_v1.specialist_broker_observe(text,text,text,text,bigint,bytea,text,text,text,text,bigint,bigint,bigint),
 snapshot_v1.specialist_broker_mark_unknown(text,text,text,text,bigint,bytea),snapshot_v1.specialist_broker_observation_current(text,text,text,text,bigint,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_specialist_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.specialist_broker_request_launch(text,text,text,bigint,text,text) TO customer_strategy_specialist_broker;
GRANT EXECUTE ON FUNCTION snapshot_v1.specialist_broker_consume_and_cipher(text,text,text,text,bigint,bytea),snapshot_v1.specialist_broker_wire_arm(text,text,text,text,bigint,bytea),
 snapshot_v1.specialist_broker_wire_current(text,text,text,text,bigint,bytea),snapshot_v1.specialist_broker_observe(text,text,text,text,bigint,bytea,text,text,text,text,bigint,bigint,bigint),
 snapshot_v1.specialist_broker_mark_unknown(text,text,text,text,bigint,bytea) TO role_attempt_runtime;
COMMIT;
