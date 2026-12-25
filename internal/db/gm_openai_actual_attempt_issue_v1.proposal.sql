-- Review-only independent actual GM attempt. No presend, dispatch, credential,
-- usage or publication. Full exact current hold/claim/grant/provider re-read
-- occurs inside the same broker-HMAC protected attempt transaction.
BEGIN;
DO $p$ BEGIN
 IF (SELECT count(*) FROM (VALUES
 ('gm_openai_actual_provider_v1.candidate(text,text,text,bigint,text)','72093e5539c09574cab6feac72466d39886094754fcab68da70c62335d8ee7f3'),
 ('gm_openai_actual_provider_v1.current_row(text,text,text,bigint,text)','decffb95a095650eadaca92e66c243752d39da1f4af6b44514ea2050788f89f8'),
 ('gm_openai_actual_provider_v1.approved(text,text)','6a062f917c056c4cbf72e0ff9a489c32b328325d014d7b1d837b3078f03f2f1b')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v')<>3
 OR NOT EXISTS(SELECT FROM pg_roles p WHERE p.rolname='gm_openai_actual_attempt_reviewer' AND p.rolcanlogin
 AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 THEN RAISE EXCEPTION 'GM actual attempt independent provider prerequisites differ';END IF;
END $p$;
CREATE SCHEMA gm_openai_actual_attempt_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_actual_attempt_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_actual_attempt_v1.binding(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_provider_v1.issued(scope_sha),reviewer_login name NOT NULL UNIQUE CHECK(reviewer_login='gm_openai_actual_attempt_reviewer'),
 reviewer_actor snapshot_v1.label NOT NULL,tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),expiry bigint NOT NULL);
CREATE TABLE gm_openai_actual_attempt_v1.decision(
 scope_sha text NOT NULL REFERENCES gm_openai_actual_attempt_v1.binding(scope_sha),
 action text NOT NULL CHECK(action IN ('approve','revoke')),decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(scope_sha,action));
CREATE TABLE gm_openai_actual_attempt_v1.issued(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_attempt_v1.binding(scope_sha),
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),attempt_id text NOT NULL UNIQUE CHECK(attempt_id~'^[a-f0-9]{32}$'),request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),authority_sha text NOT NULL CHECK(authority_sha~'^[a-f0-9]{64}$'),worker text NOT NULL,
 issuer name NOT NULL CHECK(issuer='gm_hold_writer'),source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp());
DO $p$ DECLARE t text;BEGIN FOREACH t IN ARRAY ARRAY['binding','decision','issued'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_actual_attempt_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_actual_attempt_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_actual_attempt_v1.%I FROM PUBLIC',t);
 END LOOP;END $p$;
CREATE POLICY offline_binding ON gm_openai_actual_attempt_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY binding_read ON gm_openai_actual_attempt_v1.binding FOR SELECT TO snapshot_owner USING(
 session_user=reviewer_login OR (session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_attempt_scope',true)));
CREATE POLICY decision_read ON gm_openai_actual_attempt_v1.decision FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_openai_actual_attempt_reviewer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_actual_attempt_scope',true));
CREATE POLICY independent_decision ON gm_openai_actual_attempt_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_openai_actual_attempt_reviewer' AND scope_sha=current_setting('smarton.gm_actual_attempt_scope',true));
CREATE POLICY issue_read ON gm_openai_actual_attempt_v1.issued FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_attempt_scope',true));
CREATE POLICY issue_insert ON gm_openai_actual_attempt_v1.issued FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND issuer=session_user AND scope_sha=current_setting('smarton.gm_actual_attempt_scope',true) AND source_xid=pg_current_xact_id());
CREATE POLICY gm_actual_attempt_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_attempt_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_attempt_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_attempt_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_actual_attempt_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_attempt_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_attempt_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_attempt_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
CREATE FUNCTION gm_openai_actual_attempt_v1.decide(h text,expected text,action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_attempt_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_actual_attempt_reviewer' OR action_value NOT IN ('approve','revoke') OR NOT EXISTS(
 SELECT FROM pg_roles p WHERE p.rolname=session_user AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid)) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_attempt_v1.binding x WHERE (x.scope_sha,x.reviewer_login)=(h,session_user);
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM expected OR (action_value='approve' AND b.expiry<=extract(epoch FROM clock_timestamp())) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_attempt_scope',h,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('gm-actual-attempt:'||h,0)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 IF NOT FOUND OR (action_value='approve' AND EXISTS(SELECT FROM gm_openai_actual_attempt_v1.decision d WHERE d.scope_sha=h AND d.action='revoke')) THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_attempt_v1.decision(scope_sha,action) VALUES(h,action_value) ON CONFLICT DO NOTHING;RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_attempt_v1.approved(h text,candidate_sha_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_attempt_v1.binding%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 v gm_openai_commitment_v1.commitment%ROWTYPE;r gm_openai_hold_review_v1.binding%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;gr gm_openai_actual_grant_v1.binding%ROWTYPE;pr gm_openai_actual_provider_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-attempt:'||h,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_attempt_scope',h,true);
 SELECT * INTO b FROM gm_openai_actual_attempt_v1.binding x WHERE x.scope_sha=h;
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM candidate_sha_value OR b.expiry<=extract(epoch FROM clock_timestamp())
 OR NOT EXISTS(SELECT FROM gm_openai_actual_attempt_v1.decision d WHERE d.scope_sha=h AND d.action='approve')
 OR EXISTS(SELECT FROM gm_openai_actual_attempt_v1.decision d WHERE d.scope_sha=h AND d.action='revoke') THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;
 IF NOT FOUND OR (b.tenant,b.subject,b.job,b.generation,b.expiry) IS DISTINCT FROM (v.tenant,v.subject,v.job,v.generation,v.expiry)
 OR (a.tenant,a.subject,a.job,a.generation,a.provider) IS DISTINCT FROM (v.tenant,v.subject,v.job,v.generation,'openai') THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO gr FROM gm_openai_actual_grant_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO pr FROM gm_openai_actual_provider_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF b.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker,r.reviewer_actor,cl.reviewer_actor,gr.reviewer_actor,pr.reviewer_actor) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE POLICY gm_actual_attempt_provider_read ON snapshot_v1.production_provider_approval FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_commitment_v1.commitment c WHERE
 c.scope_sha=current_setting('smarton.gm_actual_attempt_scope',true) AND (c.tenant,c.subject,c.job,c.generation)=(production_provider_approval.tenant_id,production_provider_approval.subject,production_provider_approval.job_id,production_provider_approval.lease_generation)));
CREATE POLICY gm_actual_attempt_provider_lock ON snapshot_v1.production_provider_approval FOR UPDATE TO snapshot_owner USING(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_commitment_v1.commitment c WHERE
 c.scope_sha=current_setting('smarton.gm_actual_attempt_scope',true) AND (c.tenant,c.subject,c.job,c.generation)=(production_provider_approval.tenant_id,production_provider_approval.subject,production_provider_approval.job_id,production_provider_approval.lease_generation))) WITH CHECK(false);
CREATE FUNCTION gm_openai_actual_attempt_v1.candidate(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(candidate_sha text,lease_until bigint,attempt_id text,request_sha text,authority_sha text,worker text,skill_sha text,manifest_sha text,payload_sha text,payload_device bigint,payload_inode bigint,payload_size bigint,payload_uid bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE pc record;pi gm_openai_actual_provider_v1.issued%ROWTYPE;p snapshot_v1.production_provider_approval%ROWTYPE;
 r snapshot_v1.role_attempt_grant%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;d gm_openai_payload_custody_v1.receipt%ROWTYPE;aid text;
BEGIN
 IF session_user<>'gm_hold_writer' OR g IS DISTINCT FROM 1 THEN RETURN;END IF;
 PERFORM set_config('smarton.gm_actual_attempt_scope',h,true);
 SELECT * INTO pc FROM gm_openai_actual_provider_v1.candidate(t,s,j,g,h);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO pi FROM gm_openai_actual_provider_v1.issued x WHERE x.scope_sha=h;
 IF NOT FOUND OR pi.candidate_sha<>pc.candidate_sha OR gm_openai_actual_provider_v1.approved(h,pc.candidate_sha) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation)=(t,s,j,g) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT p.active OR p.provider<>'openai' OR pi.approval_sha<>encode(sha256(convert_to(to_jsonb(p)::text,'UTF8')),'hex') THEN RETURN;END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation)=(t,s,j,g) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO d FROM gm_openai_payload_custody_v1.receipt z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 IF (c.request_sha,c.payload_sha,c.authority_sha,c.expiry,c.worker) IS DISTINCT FROM(p.request_sha256,p.payload_sha256,r.authority_sha256,pc.lease_until,r.worker_actor)
 OR c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 aid:=left(encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-id-v1',h,pi.candidate_sha,c.request_sha,c.authority_sha)::text,'UTF8')),'hex'),32);
 RETURN QUERY SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-candidate-v1',h,pi.candidate_sha,pi.approval_sha,cl.claim_sha,aid,c.request_sha,c.payload_sha,c.authority_sha,r.worker_actor,r.reservation_id,r.idempotency_key,r.skill_sha256,r.manifest_sha256,c.expiry)::text,'UTF8')),'hex'),
 c.expiry,aid,c.request_sha,c.authority_sha,r.worker_actor::text,r.skill_sha256,r.manifest_sha256,c.payload_sha,d.device::bigint,d.inode::bigint,d.size_bytes::bigint,d.owner_uid::bigint;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;END;$f$;
CREATE FUNCTION gm_openai_actual_attempt_v1.same_xid(t text,s text,j text,g bigint,w text,a text,req text,auth text) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_attempt_v1.issued i
 JOIN gm_openai_actual_attempt_v1.binding b USING(scope_sha) WHERE i.source_xid=pg_current_xact_id() AND i.issuer=session_user
 AND (b.tenant,b.subject,b.job,b.generation,i.worker,i.attempt_id,i.request_sha,i.authority_sha)=(t,s,j,g,w,a,req,auth)
 AND b.expiry>extract(epoch FROM clock_timestamp()))
 $f$;
CREATE POLICY gm_actual_attempt_insert ON snapshot_v1.role_attempt FOR INSERT TO snapshot_owner
 WITH CHECK(state='CLAIMED' AND gm_openai_actual_attempt_v1.same_xid(tenant_id,subject,job_id,lease_generation,worker_actor,attempt_id,request_sha256,authority_sha256));
CREATE POLICY gm_actual_attempt_audit_insert ON snapshot_v1.role_attempt_audit FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND EXISTS(SELECT FROM gm_openai_actual_attempt_v1.issued i JOIN gm_openai_actual_attempt_v1.binding b USING(scope_sha)
 WHERE i.source_xid=pg_current_xact_id() AND (b.tenant,b.subject,b.job,b.generation,i.worker)=(role_attempt_audit.tenant_id,role_attempt_audit.subject,role_attempt_audit.job_id,role_attempt_audit.lease_generation,role_attempt_audit.worker_actor)
 AND b.expiry>extract(epoch FROM clock_timestamp()) AND output_sha256 IS NULL
 AND ((stage='SKILL_LOAD' AND state='ALLOW' AND request_sha256 IS NULL) OR (stage='PRECLAIM' AND state='AUTHORIZED' AND request_sha256=i.request_sha) OR (stage='CLAIM' AND state='CLAIMED' AND request_sha256=i.request_sha))));
CREATE POLICY gm_actual_attempt_stop_scope ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(
 session_user='role_attempt_runtime' AND (tenant_id,subject,request_key)=
 (current_setting('smarton.gm_actual_attempt_tenant',true),current_setting('smarton.gm_actual_attempt_subject',true),current_setting('smarton.gm_actual_attempt_job',true)));
CREATE FUNCTION snapshot_v1.gm_actual_attempt_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='gm_hold_writer' THEN
 IF TG_OP='INSERT' AND gm_openai_actual_attempt_v1.same_xid(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.lease_generation,NEW.worker_actor,NEW.attempt_id,NEW.request_sha256,NEW.authority_sha256) THEN RETURN NEW; END IF;
 RAISE EXCEPTION 'managed OpenAI GM attempt separately disabled' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.gm_actual_attempt_tenant',NEW.tenant_id,true);
 PERFORM set_config('smarton.gm_actual_attempt_subject',NEW.subject,true);
 PERFORM set_config('smarton.gm_actual_attempt_job',NEW.job_id,true);
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)
 AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(m.tenant_id,m.subject,m.request_key))
 THEN RAISE EXCEPTION 'managed OpenAI GM attempt separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER zz_gm_actual_attempt_fence BEFORE INSERT OR UPDATE ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_actual_attempt_fence();
CREATE FUNCTION snapshot_v1.gm_actual_attempt_audit_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='gm_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.gm_actual_attempt_tenant',NEW.tenant_id,true);
 PERFORM set_config('smarton.gm_actual_attempt_subject',NEW.subject,true);
 PERFORM set_config('smarton.gm_actual_attempt_job',NEW.job_id,true);
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)
 AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(m.tenant_id,m.subject,m.request_key))
 THEN RAISE EXCEPTION 'managed OpenAI GM audit separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER zz_gm_actual_attempt_audit_fence BEFORE INSERT ON snapshot_v1.role_attempt_audit FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_actual_attempt_audit_fence();
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_attempt_audit_fence() FROM PUBLIC;
CREATE FUNCTION gm_openai_actual_attempt_v1.claim(t text,s text,j text,g bigint,h text,expected text,proof text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a record;r snapshot_v1.role_attempt_grant%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR coalesce(proof,'')!~'^[a-f0-9]{64}$' OR coalesce(expected,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_attempt_scope',h,true);
 IF EXISTS(SELECT FROM gm_openai_actual_attempt_v1.issued i WHERE i.scope_sha=h) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_actual_attempt_v1.candidate(t,s,j,g,h);
 IF NOT FOUND OR a.candidate_sha IS DISTINCT FROM expected OR NOT gm_openai_actual_attempt_v1.approved(h,expected) THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF gm_openai_claim_only_v1.hmac32(cl.broker_key,convert_to('gm-actual-attempt-claim-v1:'||h||':'||expected,'UTF8')) IS DISTINCT FROM proof THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation)=(t,s,j,g) FOR SHARE NOWAIT;
 IF NOT FOUND OR a.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_attempt_v1.issued(scope_sha,candidate_sha,attempt_id,request_sha,authority_sha,worker,issuer)
 VALUES(h,expected,a.attempt_id,a.request_sha,a.authority_sha,a.worker,session_user);
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'SKILL_LOAD','ALLOW',NULL,NULL,a.skill_sha);
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'PRECLAIM','AUTHORIZED',a.request_sha,NULL,expected);
 INSERT INTO snapshot_v1.role_attempt(tenant_id,subject,job_id,lease_generation,worker_actor,reservation_id,idempotency_key,attempt_id,request_sha256,authority_sha256,state)
 VALUES(t,s,j,g,a.worker,r.reservation_id,r.idempotency_key,a.attempt_id,a.request_sha,a.authority_sha,'CLAIMED');
 GET DIAGNOSTICS n=ROW_COUNT;
 IF n<>1 OR a.lease_until<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'GM actual attempt no longer current';END IF;
 PERFORM snapshot_v1.attempt_log(t,s,j,a.worker,g,'CLAIM','CLAIMED',a.request_sha,NULL,a.authority_sha);RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_attempt_fence() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_actual_attempt_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_actual_attempt_v1 TO gm_hold_writer,gm_openai_actual_attempt_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_attempt_v1.candidate(text,text,text,bigint,text),gm_openai_actual_attempt_v1.claim(text,text,text,bigint,text,text,text) TO gm_hold_writer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_attempt_v1.decide(text,text,text) TO gm_openai_actual_attempt_reviewer;
COMMIT;
