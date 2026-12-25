-- Review-only actual GM protected response observation and independent
-- exact receipt/terminal-attempt authority. No queue promotion, final customer
-- acceptance, settlement, publication, real credential or provider dispatch.
BEGIN;
DO $p$ BEGIN
 IF (SELECT count(*) FROM (VALUES ('gm_openai_actual_launch_v1.current_dispatch(text,text,text,bigint,text,text)','55a41c1e8d74db1a4e7f26058a0b872ccb72d9a0c0d6174edfe5f14f4424e039'),
 ('gm_openai_actual_launch_v1.approved(text,text)','6979128e9e1c77b6d00ec62bb16491760f1b4591c06eb2a096d2419b3fcdfe23'),
 ('gm_openai_actual_launch_v1.begin_wire(text,text,text,bigint,text,text,text,text)','b9114eeff4582c8e13ca4e1432aa30101894e0493afc4ca91140bfb69f094a69')) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v')<>3
 OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.production_usage_ceiling_guard()') AND p.prosecdef
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='fb4f562b4e7eec15220e0a68f1eca9e6c53eeffd8f01a020095852bf1265233f')
 OR NOT EXISTS(SELECT FROM pg_roles p WHERE p.rolname='gm_openai_actual_response_reviewer' AND p.rolcanlogin
 AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 THEN RAISE EXCEPTION 'GM actual response exact launch/usage prerequisites differ';END IF;
END $p$;
CREATE SCHEMA gm_openai_actual_response_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_actual_response_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_actual_response_v1.binding(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_launch_v1.binding(scope_sha),reviewer_login name NOT NULL UNIQUE CHECK(reviewer_login='gm_openai_actual_response_reviewer'),
 reviewer_actor snapshot_v1.label NOT NULL,tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),expiry bigint NOT NULL);
CREATE TABLE gm_openai_actual_response_v1.observed(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_launch_v1.issued(scope_sha),launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 response_sha text NOT NULL CHECK(response_sha~'^[a-f0-9]{64}$'),device bigint NOT NULL,inode bigint NOT NULL,size_bytes bigint NOT NULL CHECK(size_bytes BETWEEN 1 AND 262144),owner_uid bigint NOT NULL CHECK(owner_uid=0),
 authority_sha text NOT NULL CHECK(authority_sha~'^[a-f0-9]{64}$'),source_tuple text NOT NULL CHECK(source_tuple~'^[a-f0-9]{64}$'),
 source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),backend_pid integer NOT NULL DEFAULT pg_backend_pid(),observed_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE gm_openai_actual_response_v1.confirmed(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_response_v1.binding(scope_sha),receipt_body jsonb NOT NULL,normalized_sha text NOT NULL CHECK(normalized_sha~'^[a-f0-9]{64}$'),
 normalized_device bigint NOT NULL,normalized_inode bigint NOT NULL,normalized_size bigint NOT NULL CHECK(normalized_size BETWEEN 1 AND 262144),normalized_uid bigint NOT NULL CHECK(normalized_uid=0),
 confirmation_sha text NOT NULL CHECK(confirmation_sha~'^[a-f0-9]{64}$'),reviewer_login name NOT NULL CHECK(reviewer_login='gm_openai_actual_response_reviewer'),
 confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE gm_openai_actual_response_v1.revoked(scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_response_v1.binding(scope_sha),revoked_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE gm_openai_actual_response_v1.finalized(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_response_v1.confirmed(scope_sha),confirmation_sha text NOT NULL,receipt_sha text NOT NULL,normalized_sha text NOT NULL,
 attempt_id text NOT NULL,request_sha text NOT NULL,reply_sha text NOT NULL,input_tokens bigint NOT NULL,output_tokens bigint NOT NULL,cost_microusd bigint NOT NULL,
 source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),issuer name NOT NULL CHECK(issuer='gm_hold_writer'),finished_at timestamptz NOT NULL DEFAULT clock_timestamp());
DO $p$ DECLARE t text;BEGIN FOREACH t IN ARRAY ARRAY['binding','observed','confirmed','revoked','finalized'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_actual_response_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_actual_response_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_actual_response_v1.%I FROM PUBLIC',t);
 END LOOP;END $p$;
CREATE POLICY binding_insert ON gm_openai_actual_response_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY binding_read ON gm_openai_actual_response_v1.binding FOR SELECT TO snapshot_owner USING(session_user=reviewer_login OR
 (session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true)));
CREATE POLICY observed_read ON gm_openai_actual_response_v1.observed FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_response_reviewer') AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY observed_insert ON gm_openai_actual_response_v1.observed FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true) AND source_xid=pg_current_xact_id() AND backend_pid=pg_backend_pid());
CREATE POLICY confirmed_read ON gm_openai_actual_response_v1.confirmed FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_response_reviewer') AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY confirmed_insert ON gm_openai_actual_response_v1.confirmed FOR INSERT TO snapshot_owner WITH CHECK(
 session_user=reviewer_login AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY revoked_read ON gm_openai_actual_response_v1.revoked FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_response_reviewer') AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY revoked_insert ON gm_openai_actual_response_v1.revoked FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_openai_actual_response_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY finalized_read ON gm_openai_actual_response_v1.finalized FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY finalized_insert ON gm_openai_actual_response_v1.finalized FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND issuer=session_user AND scope_sha=current_setting('smarton.gm_actual_response_scope',true) AND source_xid=pg_current_xact_id());
CREATE POLICY gm_actual_response_reviewer_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_response_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_actual_response_reviewer_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_response_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
CREATE POLICY gm_actual_response_launch_read ON gm_openai_actual_launch_v1.issued FOR SELECT TO snapshot_owner USING(
 session_user='gm_openai_actual_response_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY gm_actual_response_wire_read ON gm_openai_actual_launch_v1.wire_started FOR SELECT TO snapshot_owner USING(
 session_user='gm_openai_actual_response_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY gm_actual_response_dispatch_read ON snapshot_v1.production_dispatch FOR SELECT TO snapshot_owner USING(
 session_user='gm_openai_actual_response_reviewer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job)=(production_dispatch.tenant_id,production_dispatch.subject,production_dispatch.job_id)));
CREATE POLICY gm_actual_response_dispatch_lock ON snapshot_v1.production_dispatch FOR UPDATE TO snapshot_owner USING(
 session_user='gm_openai_actual_response_reviewer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job)=(production_dispatch.tenant_id,production_dispatch.subject,production_dispatch.job_id))) WITH CHECK(false);
CREATE POLICY gm_actual_response_provider_read ON snapshot_v1.production_provider_approval FOR SELECT TO snapshot_owner USING(
 session_user='gm_openai_actual_response_reviewer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job,b.generation)=(production_provider_approval.tenant_id,production_provider_approval.subject,production_provider_approval.job_id,production_provider_approval.lease_generation)));
CREATE POLICY gm_actual_response_provider_lock ON snapshot_v1.production_provider_approval FOR UPDATE TO snapshot_owner USING(
 session_user='gm_openai_actual_response_reviewer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job,b.generation)=(production_provider_approval.tenant_id,production_provider_approval.subject,production_provider_approval.job_id,production_provider_approval.lease_generation))) WITH CHECK(false);
CREATE FUNCTION gm_openai_actual_response_v1.observe(t text,s text,j text,g bigint,h text,launch text,response_sha text,device bigint,inode bigint,size_bytes bigint,owner_uid bigint,proof text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a record;w gm_openai_actual_launch_v1.wire_started%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;b gm_openai_actual_response_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR coalesce(response_sha,'')!~'^[a-f0-9]{64}$' OR device IS NULL OR inode IS NULL OR size_bytes IS NULL OR size_bytes NOT BETWEEN 1 AND 262144 OR owner_uid IS DISTINCT FROM 0 THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);PERFORM set_config('smarton.gm_actual_launch_scope',h,true);
 SELECT * INTO w FROM gm_openai_actual_launch_v1.wire_started x WHERE x.scope_sha=h AND x.source_xid=pg_current_xact_id() AND x.backend_pid=pg_backend_pid();IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_actual_launch_v1.current_dispatch(t,s,j,g,h,'PRESEND');
 IF NOT FOUND OR a.candidate_sha<>launch OR NOT gm_openai_actual_launch_v1.approved(h,launch) THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND OR (b.tenant,b.subject,b.job,b.generation,b.launch_sha,b.expiry) IS DISTINCT FROM(t,s,j,g,launch,a.lease_until) THEN RETURN false;END IF;
 IF gm_openai_claim_only_v1.hmac32(cl.broker_key,convert_to('gm-actual-response-observe-v1:'||h||':'||launch||':'||response_sha||':'||device||':'||inode||':'||size_bytes||':'||owner_uid,'UTF8')) IS DISTINCT FROM proof
 OR a.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_response_v1.observed(scope_sha,launch_sha,response_sha,device,inode,size_bytes,owner_uid,authority_sha,source_tuple)
 VALUES(h,launch,response_sha,device,inode,size_bytes,owner_uid,a.authority_sha,c.source_tuple_sha);RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_response_v1.review_metadata(h text) RETURNS TABLE(
 request_sha text,payload_sha text,config_sha text,model text,lease_until bigint,approved_input bigint,max_output bigint,input_rate bigint,output_rate bigint,owner_cap bigint,reserved bigint,quote bigint,
 response_sha text,device bigint,inode bigint,size_bytes bigint,owner_uid bigint,authority_sha text,source_tuple text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE b gm_openai_actual_response_v1.binding%ROWTYPE;o gm_openai_actual_response_v1.observed%ROWTYPE;i gm_openai_actual_launch_v1.issued%ROWTYPE;
 d snapshot_v1.production_dispatch%ROWTYPE;p snapshot_v1.production_provider_approval%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_actual_response_reviewer' THEN RETURN;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h AND x.reviewer_login=session_user;IF NOT FOUND OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-response:'||h,0)) OR EXISTS(SELECT FROM gm_openai_actual_response_v1.revoked x WHERE x.scope_sha=h) THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO o FROM gm_openai_actual_response_v1.observed x WHERE x.scope_sha=h AND x.launch_sha=b.launch_sha;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO i FROM gm_openai_actual_launch_v1.issued x WHERE x.scope_sha=h AND x.candidate_sha=b.launch_sha;IF NOT FOUND THEN RETURN;END IF;
 IF NOT EXISTS(SELECT FROM gm_openai_actual_launch_v1.wire_started x WHERE x.scope_sha=h AND x.source_xid=o.source_xid AND x.backend_pid=o.backend_pid) THEN RETURN;END IF;
 SELECT * INTO d FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id)=(b.tenant,b.subject,b.job) FOR SHARE NOWAIT;
 IF NOT FOUND OR d.provider<>'openai' OR i.dispatch_sha<>encode(sha256(convert_to((to_jsonb(d)-'dispatched_at')::text,'UTF8')),'hex') THEN RETURN;END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(b.tenant,b.subject,b.job,b.generation) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT p.active OR p.provider<>'openai' OR (p.request_sha256,p.payload_sha256,p.configuration_sha256,p.authority_sha256,floor(extract(epoch FROM p.expires_at))::bigint) IS DISTINCT FROM(d.request_sha256,d.payload_sha256,d.configuration_sha256,o.authority_sha,b.expiry)
 OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN QUERY SELECT d.request_sha256,d.payload_sha256,d.configuration_sha256,p.model,b.expiry,d.approved_input_tokens::bigint,d.max_output_tokens::bigint,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,d.owner_cap_microusd,d.reserved_microusd,d.quoted_ceiling_microusd,
 o.response_sha,o.device,o.inode,o.size_bytes,o.owner_uid,o.authority_sha,o.source_tuple;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;END;$f$;
CREATE FUNCTION gm_openai_actual_response_v1.confirm(h text,receipt jsonb,normalized text,device bigint,inode bigint,size_bytes bigint,owner_uid bigint,authority text,source_tuple_value text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a record;b gm_openai_actual_response_v1.binding%ROWTYPE;r snapshot_v1.production_usage_receipt%ROWTYPE;digest text;
BEGIN
 IF session_user<>'gm_openai_actual_response_reviewer' OR coalesce(normalized,'')!~'^[a-f0-9]{64}$' OR device IS NULL OR inode IS NULL OR size_bytes IS NULL OR size_bytes NOT BETWEEN 1 AND 262144 OR owner_uid IS DISTINCT FROM 0 THEN RETURN NULL;END IF;
 SELECT * INTO a FROM gm_openai_actual_response_v1.review_metadata(h);IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO r FROM jsonb_populate_record(NULL::snapshot_v1.production_usage_receipt,receipt);
 IF to_jsonb(r) IS DISTINCT FROM receipt OR (r.tenant_id,r.subject,r.job_id,r.request_sha256,r.payload_sha256,r.configuration_sha256,r.response_sha256,r.provider,authority,source_tuple_value)
 IS DISTINCT FROM(b.tenant,b.subject,b.job,a.request_sha,a.payload_sha,a.config_sha,a.response_sha,'openai',a.authority_sha,a.source_tuple)
 OR coalesce(r.response_id_sha256,'')!~'^[a-f0-9]{64}$' OR coalesce(r.reply_sha256,'')!~'^[a-f0-9]{64}$'
 OR r.input_tokens IS NULL OR r.output_tokens IS NULL OR r.cost_microusd IS NULL OR r.input_tokens NOT BETWEEN 1 AND a.approved_input OR r.output_tokens NOT BETWEEN 1 AND a.max_output
 OR r.cost_microusd IS DISTINCT FROM ceil((r.input_tokens::numeric*a.input_rate+r.output_tokens::numeric*a.output_rate)/1000000)::bigint
 OR r.cost_microusd NOT BETWEEN 1 AND least(a.owner_cap,a.reserved,a.quote) OR a.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL;END IF;
 digest:=encode(sha256(convert_to(jsonb_build_array('gm-actual-response-confirm-v1',h,b.launch_sha,receipt,normalized,device,inode,size_bytes,owner_uid,authority,source_tuple_value)::text,'UTF8')),'hex');
 INSERT INTO gm_openai_actual_response_v1.confirmed(scope_sha,receipt_body,normalized_sha,normalized_device,normalized_inode,normalized_size,normalized_uid,confirmation_sha,reviewer_login)
 VALUES(h,receipt,normalized,device,inode,size_bytes,owner_uid,digest,session_user);RETURN digest;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN NULL;END;$f$;
CREATE FUNCTION gm_openai_actual_response_v1.revoke(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_response_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_actual_response_reviewer' THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h AND x.reviewer_login=session_user;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('gm-actual-response:'||h,0)) THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_response_v1.revoked(scope_sha) VALUES(h) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
-- Canonical usage receipt remains independently issued by the existing
-- production_usage_reviewer login. The actual GM branch requires a separate
-- response-review confirmation and same-XID exact usage marker.
CREATE TABLE gm_openai_actual_response_v1.usage_issued(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_response_v1.confirmed(scope_sha),confirmation_sha text NOT NULL,receipt_sha text NOT NULL,
 source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),issuer name NOT NULL CHECK(issuer='production_usage_reviewer'),issued_at timestamptz NOT NULL DEFAULT clock_timestamp());
ALTER TABLE gm_openai_actual_response_v1.usage_issued ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_actual_response_v1.usage_issued FORCE ROW LEVEL SECURITY;
REVOKE ALL ON gm_openai_actual_response_v1.usage_issued FROM PUBLIC;
CREATE POLICY usage_read ON gm_openai_actual_response_v1.usage_issued FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','production_usage_reviewer') AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY usage_insert ON gm_openai_actual_response_v1.usage_issued FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='production_usage_reviewer' AND issuer=session_user AND source_xid=pg_current_xact_id() AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY usage_binding_read ON gm_openai_actual_response_v1.binding FOR SELECT TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY usage_observed_read ON gm_openai_actual_response_v1.observed FOR SELECT TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY usage_confirmed_read ON gm_openai_actual_response_v1.confirmed FOR SELECT TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY usage_revoked_read ON gm_openai_actual_response_v1.revoked FOR SELECT TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND scope_sha=current_setting('smarton.gm_actual_response_scope',true));
CREATE POLICY gm_actual_response_usage_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_actual_response_usage_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
CREATE POLICY gm_actual_response_usage_stop_scope ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(
 session_user='production_usage_reviewer' AND (tenant_id,subject,request_key)=
 (current_setting('smarton.gm_actual_response_tenant',true),current_setting('smarton.gm_actual_response_subject',true),current_setting('smarton.gm_actual_response_job',true)));
CREATE FUNCTION snapshot_v1.gm_actual_usage_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE u gm_openai_actual_response_v1.usage_issued%ROWTYPE;
BEGIN
 IF session_user='production_usage_reviewer' THEN
  PERFORM set_config('smarton.gm_actual_response_tenant',NEW.tenant_id,true);
  PERFORM set_config('smarton.gm_actual_response_subject',NEW.subject,true);
  PERFORM set_config('smarton.gm_actual_response_job',NEW.job_id,true);
  IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)
   AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(m.tenant_id,m.subject,m.request_key)) THEN
   SELECT * INTO u FROM gm_openai_actual_response_v1.usage_issued x WHERE x.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
   AND x.source_xid=pg_current_xact_id() AND x.issuer=session_user;
   IF NOT FOUND OR u.receipt_sha<>encode(sha256(convert_to(to_jsonb(NEW)::text,'UTF8')),'hex') THEN
    RAISE EXCEPTION 'managed OpenAI GM usage separately disabled' USING ERRCODE='42501';END IF;
  END IF;
 END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER zz_gm_actual_usage_fence BEFORE INSERT ON snapshot_v1.production_usage_receipt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_actual_usage_fence();
CREATE FUNCTION gm_openai_actual_response_v1.issue_usage(h text,expected text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE b gm_openai_actual_response_v1.binding%ROWTYPE;v gm_openai_actual_response_v1.confirmed%ROWTYPE;o gm_openai_actual_response_v1.observed%ROWTYPE;r snapshot_v1.production_usage_receipt%ROWTYPE;n integer;
BEGIN
 IF session_user<>'production_usage_reviewer' OR coalesce(expected,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-response:'||h,0)) OR EXISTS(SELECT FROM gm_openai_actual_response_v1.revoked x WHERE x.scope_sha=h)
 OR EXISTS(SELECT FROM gm_openai_actual_response_v1.usage_issued x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_actual_response_v1.confirmed x WHERE x.scope_sha=h;IF NOT FOUND OR v.confirmation_sha<>expected OR v.reviewer_login<>b.reviewer_login THEN RETURN false;END IF;
 SELECT * INTO o FROM gm_openai_actual_response_v1.observed x WHERE x.scope_sha=h;IF NOT FOUND OR o.launch_sha<>b.launch_sha THEN RETURN false;END IF;
 SELECT * INTO r FROM jsonb_populate_record(NULL::snapshot_v1.production_usage_receipt,v.receipt_body);
 IF to_jsonb(r) IS DISTINCT FROM v.receipt_body OR (r.tenant_id,r.subject,r.job_id,r.response_sha256,r.provider) IS DISTINCT FROM(b.tenant,b.subject,b.job,o.response_sha,'openai') THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',b.tenant,true);
 INSERT INTO gm_openai_actual_response_v1.usage_issued(scope_sha,confirmation_sha,receipt_sha,issuer)
 VALUES(h,expected,encode(sha256(convert_to(v.receipt_body::text,'UTF8')),'hex'),session_user);
 INSERT INTO snapshot_v1.production_usage_receipt SELECT (r).*;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>1 OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'GM actual independent usage receipt no longer current';END IF;
 RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
CREATE POLICY gm_actual_response_usage_read ON snapshot_v1.production_usage_receipt FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job)=(production_usage_receipt.tenant_id,production_usage_receipt.subject,production_usage_receipt.job_id)));
CREATE POLICY gm_actual_response_usage_lock ON snapshot_v1.production_usage_receipt FOR UPDATE TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job)=(production_usage_receipt.tenant_id,production_usage_receipt.subject,production_usage_receipt.job_id))) WITH CHECK(false);
CREATE FUNCTION gm_openai_actual_response_v1.terminal_allowed(old_value jsonb,new_value jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE f gm_openai_actual_response_v1.finalized%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR old_value->>'state'<>'PRESEND' OR new_value->>'state'<>'REVIEW_PENDING'
 OR old_value->>'finished_at' IS NOT NULL OR new_value->>'finished_at' IS NULL
 OR (old_value-'state'-'finished_at'-'output_sha256'-'raw_reply_sha256'-'input_tokens'-'output_tokens'-'cost_microusd') IS DISTINCT FROM
 (new_value-'state'-'finished_at'-'output_sha256'-'raw_reply_sha256'-'input_tokens'-'output_tokens'-'cost_microusd') THEN RETURN false;END IF;
 SELECT * INTO f FROM gm_openai_actual_response_v1.finalized x WHERE x.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND x.source_xid=pg_current_xact_id() AND x.issuer=session_user;
 RETURN FOUND AND (f.attempt_id,f.request_sha,f.normalized_sha,f.reply_sha,f.input_tokens,f.output_tokens,f.cost_microusd) IS NOT DISTINCT FROM
 (new_value->>'attempt_id',new_value->>'request_sha256',new_value->>'output_sha256',new_value->>'raw_reply_sha256',(new_value->>'input_tokens')::bigint,(new_value->>'output_tokens')::bigint,(new_value->>'cost_microusd')::bigint);
END;$f$;
CREATE POLICY gm_actual_response_terminal_update ON snapshot_v1.role_attempt FOR UPDATE TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.binding b WHERE b.scope_sha=current_setting('smarton.gm_actual_response_scope',true)
 AND (b.tenant,b.subject,b.job,b.generation)=(role_attempt.tenant_id,role_attempt.subject,role_attempt.job_id,role_attempt.lease_generation)))
 WITH CHECK(state='REVIEW_PENDING' AND EXISTS(SELECT FROM gm_openai_actual_response_v1.finalized f JOIN gm_openai_actual_response_v1.binding b USING(scope_sha)
 WHERE f.source_xid=pg_current_xact_id() AND (b.tenant,b.subject,b.job,b.generation,f.attempt_id,f.request_sha,f.normalized_sha,f.reply_sha,f.input_tokens,f.output_tokens,f.cost_microusd)=
 (role_attempt.tenant_id,role_attempt.subject,role_attempt.job_id,role_attempt.lease_generation,role_attempt.attempt_id,role_attempt.request_sha256,role_attempt.output_sha256,role_attempt.raw_reply_sha256,role_attempt.input_tokens,role_attempt.output_tokens,role_attempt.cost_microusd)));
CREATE POLICY gm_actual_response_audit_insert ON snapshot_v1.role_attempt_audit FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND stage IN ('PRECOMMIT','FINISH','FINAL') AND state='REVIEW_PENDING'
 AND EXISTS(SELECT FROM gm_openai_actual_response_v1.finalized f JOIN gm_openai_actual_response_v1.binding b USING(scope_sha)
 WHERE f.source_xid=pg_current_xact_id() AND (b.tenant,b.subject,b.job,b.generation,f.request_sha,f.normalized_sha)=
 (role_attempt_audit.tenant_id,role_attempt_audit.subject,role_attempt_audit.job_id,role_attempt_audit.lease_generation,role_attempt_audit.request_sha256,role_attempt_audit.output_sha256)
 AND b.expiry>extract(epoch FROM clock_timestamp())));
CREATE FUNCTION gm_openai_actual_response_v1.finalize(t text,s text,j text,g bigint,h text,expected text,proof text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a record;b gm_openai_actual_response_v1.binding%ROWTYPE;v gm_openai_actual_response_v1.confirmed%ROWTYPE;o gm_openai_actual_response_v1.observed%ROWTYPE;
 u gm_openai_actual_response_v1.usage_issued%ROWTYPE;r snapshot_v1.production_usage_receipt%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;
 e gm_raw_openai_purpose_v1.enrollment%ROWTYPE;hold gm_openai_hold_review_v1.binding%ROWTYPE;gr gm_openai_actual_grant_v1.binding%ROWTYPE;pr gm_openai_actual_provider_v1.binding%ROWTYPE;ar gm_openai_actual_attempt_v1.binding%ROWTYPE;lr gm_openai_actual_launch_v1.binding%ROWTYPE;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR coalesce(expected,'')!~'^[a-f0-9]{64}$' OR coalesce(proof,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-response:'||h,0)) OR EXISTS(SELECT FROM gm_openai_actual_response_v1.revoked x WHERE x.scope_sha=h)
 OR EXISTS(SELECT FROM gm_openai_actual_response_v1.finalized x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_actual_launch_v1.current_dispatch(t,s,j,g,h,'PRESEND');IF NOT FOUND OR NOT gm_openai_actual_launch_v1.approved(h,a.candidate_sha) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND OR (b.tenant,b.subject,b.job,b.generation,b.launch_sha,b.expiry) IS DISTINCT FROM(t,s,j,g,a.candidate_sha,a.lease_until) THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_actual_response_v1.confirmed x WHERE x.scope_sha=h;IF NOT FOUND OR v.confirmation_sha<>expected OR v.reviewer_login<>b.reviewer_login THEN RETURN false;END IF;
 SELECT * INTO o FROM gm_openai_actual_response_v1.observed x WHERE x.scope_sha=h;IF NOT FOUND OR (o.launch_sha,o.authority_sha) IS DISTINCT FROM(a.candidate_sha,a.authority_sha) THEN RETURN false;END IF;
 SELECT * INTO u FROM gm_openai_actual_response_v1.usage_issued x WHERE x.scope_sha=h;IF NOT FOUND OR u.confirmation_sha<>expected THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.production_usage_receipt x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR to_jsonb(r) IS DISTINCT FROM v.receipt_body OR u.receipt_sha<>encode(sha256(convert_to(v.receipt_body::text,'UTF8')),'hex')
 OR (r.request_sha256,r.payload_sha256,r.response_sha256,r.provider) IS DISTINCT FROM(a.request_sha,a.payload_sha,o.response_sha,'openai') THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO hold FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO gr FROM gm_openai_actual_grant_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO pr FROM gm_openai_actual_provider_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO ar FROM gm_openai_actual_attempt_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO lr FROM gm_openai_actual_launch_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF b.reviewer_actor IN (e.owner_actor,e.operator_actor,e.source_owner_actor,e.storage_owner_actor,e.config_reviewer,e.subject,e.worker,hold.reviewer_actor,cl.reviewer_actor,gr.reviewer_actor,pr.reviewer_actor,ar.reviewer_actor,lr.reviewer_actor)
 OR gm_openai_claim_only_v1.hmac32(cl.broker_key,convert_to('gm-actual-response-finalize-v1:'||h||':'||expected,'UTF8')) IS DISTINCT FROM proof OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_response_v1.finalized(scope_sha,confirmation_sha,receipt_sha,normalized_sha,attempt_id,request_sha,reply_sha,input_tokens,output_tokens,cost_microusd,issuer)
 VALUES(h,expected,u.receipt_sha,v.normalized_sha,a.attempt_id,a.request_sha,r.reply_sha256,r.input_tokens,r.output_tokens,r.cost_microusd,session_user);
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'PRECOMMIT','REVIEW_PENDING',a.request_sha,v.normalized_sha,expected);
 UPDATE snapshot_v1.role_attempt SET state='REVIEW_PENDING',finished_at=clock_timestamp(),output_sha256=v.normalized_sha,raw_reply_sha256=r.reply_sha256,input_tokens=r.input_tokens,output_tokens=r.output_tokens,cost_microusd=r.cost_microusd
 WHERE (tenant_id,subject,job_id,lease_generation,state)=(t,s,j,g,'PRESEND');
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>1 OR b.expiry<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'GM actual terminal response no longer current';END IF;
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'FINISH','REVIEW_PENDING',a.request_sha,v.normalized_sha,expected);
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'FINAL','REVIEW_PENDING',a.request_sha,v.normalized_sha,expected);
 RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_response_v1.finalize_metadata(t text,s text,j text,g bigint,h text,expected text) RETURNS TABLE(
 response_sha text,raw_device bigint,raw_inode bigint,raw_size bigint,raw_uid bigint,normalized_sha text,normalized_device bigint,normalized_inode bigint,normalized_size bigint,normalized_uid bigint,lease_until bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a record;o gm_openai_actual_response_v1.observed%ROWTYPE;v gm_openai_actual_response_v1.confirmed%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' THEN RETURN;END IF;
 PERFORM set_config('smarton.gm_actual_response_scope',h,true);
 SELECT * INTO a FROM gm_openai_actual_launch_v1.current_dispatch(t,s,j,g,h,'PRESEND');IF NOT FOUND OR NOT gm_openai_actual_launch_v1.approved(h,a.candidate_sha) THEN RETURN;END IF;
 SELECT * INTO o FROM gm_openai_actual_response_v1.observed x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO v FROM gm_openai_actual_response_v1.confirmed x WHERE x.scope_sha=h AND x.confirmation_sha=expected;IF NOT FOUND THEN RETURN;END IF;
 RETURN QUERY SELECT o.response_sha,o.device,o.inode,o.size_bytes,o.owner_uid,v.normalized_sha,v.normalized_device,v.normalized_inode,v.normalized_size,v.normalized_uid,a.lease_until;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_actual_attempt_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='gm_hold_writer' THEN
 IF TG_OP='UPDATE' AND gm_openai_actual_response_v1.terminal_allowed(to_jsonb(OLD),to_jsonb(NEW)) THEN RETURN NEW;END IF;
 IF TG_OP='UPDATE' AND gm_openai_actual_launch_v1.presend_allowed(to_jsonb(OLD),to_jsonb(NEW)) THEN RETURN NEW;END IF;
 IF TG_OP='INSERT' AND gm_openai_actual_attempt_v1.same_xid(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.lease_generation,NEW.worker_actor,NEW.attempt_id,NEW.request_sha256,NEW.authority_sha256) THEN RETURN NEW; END IF;
 RAISE EXCEPTION 'managed OpenAI GM attempt separately disabled' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.gm_actual_attempt_tenant',NEW.tenant_id,true);
 PERFORM set_config('smarton.gm_actual_attempt_subject',NEW.subject,true);
 PERFORM set_config('smarton.gm_actual_attempt_job',NEW.job_id,true);
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)
 AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(m.tenant_id,m.subject,m.request_key))
 THEN RAISE EXCEPTION 'managed OpenAI GM attempt separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_usage_fence() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_actual_response_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_actual_response_v1 TO gm_hold_writer,gm_openai_actual_response_reviewer,production_usage_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_response_v1.observe(text,text,text,bigint,text,text,text,bigint,bigint,bigint,bigint,text),gm_openai_actual_response_v1.finalize_metadata(text,text,text,bigint,text,text),gm_openai_actual_response_v1.finalize(text,text,text,bigint,text,text,text) TO gm_hold_writer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_response_v1.review_metadata(text),gm_openai_actual_response_v1.confirm(text,jsonb,text,bigint,bigint,bigint,bigint,text,text),gm_openai_actual_response_v1.revoke(text) TO gm_openai_actual_response_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_response_v1.issue_usage(text,text) TO production_usage_reviewer;
-- Keep the existing all-managed response receipt fence enabled and
-- preserve all four prior per-stage checks; repin only the exact added GM route.
DO $p$ BEGIN
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true
 OR snapshot_v1.managed_a13_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true
 OR (SELECT count(*) FROM (VALUES ('snapshot_v1.managed_openai_receipt_fence()','1a97c4b4e9e3c73d8654a1d4f24aac8e46fcd3d2d894555376be63db080844c4',true,'v'),
 ('snapshot_v1.managed_a01_response_prereqs()','538cf650c2cbf4d593c1829ae6f8b6c06535f66f5b21a09e0d72a1ff74649d13',false,'s')) v(sig,digest,definer,vol)
 JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.vol
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])<>2
 THEN RAISE EXCEPTION 'GM actual shared response fence prerequisites differ';END IF;
END $p$;
CREATE FUNCTION gm_openai_actual_response_v1.usage_allowed(row_value jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE u gm_openai_actual_response_v1.usage_issued%ROWTYPE;b gm_openai_actual_response_v1.binding%ROWTYPE;v gm_openai_actual_response_v1.confirmed%ROWTYPE;o gm_openai_actual_response_v1.observed%ROWTYPE;h text;
BEGIN
 IF session_user<>'production_usage_reviewer' OR row_value->>'provider'<>'openai' THEN RETURN false;END IF;
 h:=nullif(current_setting('smarton.gm_actual_response_scope',true),'');
 SELECT * INTO u FROM gm_openai_actual_response_v1.usage_issued x WHERE x.scope_sha=h AND x.source_xid=pg_current_xact_id() AND x.issuer=session_user;
 IF NOT FOUND OR u.receipt_sha<>encode(sha256(convert_to(row_value::text,'UTF8')),'hex') THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_response_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND OR b.expiry<=extract(epoch FROM clock_timestamp())
 OR (b.tenant,b.subject,b.job) IS DISTINCT FROM(row_value->>'tenant_id',row_value->>'subject',row_value->>'job_id') THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_actual_response_v1.confirmed x WHERE x.scope_sha=h;IF NOT FOUND OR (v.confirmation_sha,v.reviewer_login,v.receipt_body) IS DISTINCT FROM(u.confirmation_sha,b.reviewer_login,row_value) THEN RETURN false;END IF;
 SELECT * INTO o FROM gm_openai_actual_response_v1.observed x WHERE x.scope_sha=h;
 RETURN FOUND AND (o.launch_sha,o.response_sha) IS NOT DISTINCT FROM(b.launch_sha,row_value->>'response_sha256')
 AND NOT EXISTS(SELECT FROM gm_openai_actual_response_v1.revoked x WHERE x.scope_sha=h);
END;$f$;
REVOKE ALL ON FUNCTION gm_openai_actual_response_v1.usage_allowed(jsonb) FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_openai_receipt_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT snapshot_v1.managed_receipt_identity(NEW.tenant_id,NEW.subject,NEW.job_id) THEN RETURN NEW;END IF;
 -- Exact actual managed GM receipt: same-XID independently confirmed usage
 -- marker only. No generic managed role or prior A01/A02/A13/A14 branch changes.
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)
 AND x.envelope->'GM'->>'provider'='openai' AND x.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(x.tenant_id,x.subject,x.request_key)) THEN
  IF snapshot_v1.managed_a01_response_prereqs() IS TRUE AND NEW.provider='openai' AND session_user='production_usage_reviewer'
  AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('gm_openai_actual_response_v1.usage_allowed(jsonb)') AND NOT p.prosecdef AND p.provolatile='v'
  AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='1700aedfa1af7d68b482c9fd97f6d244702e0857f8dd1fa970950b9ba9e09654'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) z WHERE z.grantee<>p.proowner))
  AND gm_openai_actual_response_v1.usage_allowed(to_jsonb(NEW)) THEN RETURN NEW;END IF;
  RAISE EXCEPTION 'managed GM response receipt unavailable' USING ERRCODE='42501';
 END IF;
 -- Exact A14 mapped or deterministic manifest job; not a generic route.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A14'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(x.request_key,'A14')=NEW.job_id) THEN
  IF snapshot_v1.stage_a14_receipt_exact(NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A14 response receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 -- Exact A13 route only; prior A02 and A01 branches remain unchanged.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN
  IF snapshot_v1.stage_a13_receipt_exact(NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A13 response receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 -- Exact A02 route only. Existing A01 logic remains unchanged for all other managed identities.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN
  IF snapshot_v1.stage_a02_receipt_exact(NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A02 response receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR NEW.provider IS DISTINCT FROM 'openai' OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||NEW.tenant_id||':'||NEW.job_id,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_response_observed z JOIN snapshot_v1.manifest_broker_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.request_sha256,NEW.payload_sha256,NEW.configuration_sha256,NEW.response_id_sha256,NEW.response_sha256,NEW.reply_sha256,NEW.input_tokens,NEW.output_tokens,NEW.cost_microusd)
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RAISE EXCEPTION 'managed response receipt unavailable' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_a01_response_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.broker_wire_prereqs() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grantable AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=CASE WHEN v.sig LIKE 'snapshot_v1.confirm_managed_a01_response(%' THEN 'production_usage_reviewer' ELSE 'role_attempt_runtime' END) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','13c4817e83ea68a87c7b99cb7f801a68987230bfbdad9680409be96284fcd89c',true,true),
 ('snapshot_v1.managed_receipt_identity(text,text,text)','c9aa7fc6fd2b74b97a7fc8ecbc6372d4506ed02183715611c7dcf8e67a752355',false,false),
 ('snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f',true,true),
 ('snapshot_v1.managed_openai_receipt_fence()','e6c8e81de6777e5fc4e4c43d16848a199891b275c2a904a7a30c38888c525c64',true,false),
 ('snapshot_v1.managed_openai_output_fence()','ce65b1b22e6ffafdda37595c272c0bd7173bd36fbb7cfb331ce66d07100401da',true,false),
 ('snapshot_v1.managed_openai_unknown_after_output_fence()','855855917e26acc1a47248f88ef4948eb4bd71065d9123006a75e373e85e3d93',true,false)
 ) v(sig,digest,definer,grantable) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=3 FROM (VALUES
 ('snapshot_v1.production_usage_receipt','zz_managed_openai_receipt_fence','snapshot_v1.managed_openai_receipt_fence()',7,false),
 ('snapshot_v1.role_attempt','zz_managed_openai_output_fence','snapshot_v1.managed_openai_output_fence()',19,true),
 ('snapshot_v1.manifest_broker_unknown','zz_managed_openai_unknown_after_output_fence','snapshot_v1.managed_openai_unknown_after_output_fence()',7,false)
 ) v(rel,n,sig,typ,has_state)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig) AND x.tgtype=v.typ
 WHERE x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=CASE WHEN v.has_state THEN (SELECT a.attnum::text FROM pg_attribute a WHERE a.attrelid=x.tgrelid AND a.attname='state' AND NOT a.attisdropped) ELSE '' END)
 AND (SELECT count(*)=2 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_broker_response_observed'::regclass,'snapshot_v1.manifest_broker_response_reviewed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner));
$f$;
DO $p$ BEGIN
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true
 OR snapshot_v1.managed_a13_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'GM actual shared response fence repin failed';END IF;
END $p$;
COMMIT;
