-- Review-only independent actual GM provider approval. No credential
-- decryption, attempt, presend, dispatch, usage or publication authority.
-- The exact actual issued role grant and original current claim are required;
-- existing direct provider approver cannot insert mapped actual GM metadata.
BEGIN;
DO $p$ BEGIN
 IF to_regprocedure('gm_openai_actual_grant_v1.approved(text,text)') IS NULL
 OR to_regclass('gm_openai_actual_grant_v1.issued') IS NULL
 OR to_regprocedure('snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text)') IS NULL
 OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()') AND p.prosecdef
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='d45a29e597cf7d127cccf764738053f9a3ba182fe5f418d9442ecaf12a3f43ac')
 OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text)') AND p.prosecdef
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='ac0d8118a3b202fed91c0394a0b5c7953aee1e0b1e8f2868aeb70f84c7e6d399')
 OR NOT EXISTS(SELECT FROM pg_roles p WHERE p.rolname='gm_openai_actual_provider_reviewer' AND p.rolcanlogin
 AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 THEN RAISE EXCEPTION 'GM actual provider independent grant prerequisites differ';END IF;
END $p$;
CREATE SCHEMA gm_openai_actual_provider_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_actual_provider_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_actual_provider_v1.binding(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_grant_v1.issued(scope_sha),reviewer_login name NOT NULL UNIQUE CHECK(reviewer_login='gm_openai_actual_provider_reviewer'),
 reviewer_actor snapshot_v1.label NOT NULL,tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),expiry bigint NOT NULL);
CREATE TABLE gm_openai_actual_provider_v1.decision(
 scope_sha text NOT NULL REFERENCES gm_openai_actual_provider_v1.binding(scope_sha),
 action text NOT NULL CHECK(action IN ('approve','revoke')),decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(scope_sha,action));
CREATE TABLE gm_openai_actual_provider_v1.issued(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_provider_v1.binding(scope_sha),
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),approval_sha text NOT NULL CHECK(approval_sha~'^[a-f0-9]{64}$'),
 issuer name NOT NULL CHECK(issuer='gm_hold_writer'),source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp());
DO $p$ DECLARE t text;BEGIN FOREACH t IN ARRAY ARRAY['binding','decision','issued'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_actual_provider_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_actual_provider_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_actual_provider_v1.%I FROM PUBLIC',t);
 END LOOP;END $p$;
CREATE POLICY offline_binding ON gm_openai_actual_provider_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY binding_read ON gm_openai_actual_provider_v1.binding FOR SELECT TO snapshot_owner USING(
 session_user=reviewer_login OR (session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_provider_scope',true)));
CREATE POLICY decision_read ON gm_openai_actual_provider_v1.decision FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_openai_actual_provider_reviewer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_actual_provider_scope',true));
CREATE POLICY independent_decision ON gm_openai_actual_provider_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_openai_actual_provider_reviewer' AND scope_sha=current_setting('smarton.gm_actual_provider_scope',true));
CREATE POLICY issue_read ON gm_openai_actual_provider_v1.issued FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_provider_scope',true));
CREATE POLICY issue_insert ON gm_openai_actual_provider_v1.issued FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND issuer=session_user AND scope_sha=current_setting('smarton.gm_actual_provider_scope',true) AND source_xid=pg_current_xact_id());
CREATE POLICY gm_actual_provider_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_provider_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_provider_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_provider_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_actual_provider_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_provider_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_provider_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_provider_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
-- The legacy direct provider role can see only the mapped actual GM descriptor
-- internally when its trigger evaluates this exact tenant/subject/job.
CREATE POLICY gm_actual_provider_stop_scope ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(
 session_user IN ('production_provider_approver','snapshot_owner') AND (tenant_id,subject,request_key)=
 (current_setting('smarton.gm_actual_provider_tenant',true),current_setting('smarton.gm_actual_provider_subject',true),current_setting('smarton.gm_actual_provider_job',true)));
CREATE FUNCTION gm_openai_actual_provider_v1.decide(h text,expected text,action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_provider_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_actual_provider_reviewer' OR action_value NOT IN ('approve','revoke') OR NOT EXISTS(
 SELECT FROM pg_roles p WHERE p.rolname=session_user AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid)) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_provider_v1.binding x WHERE (x.scope_sha,x.reviewer_login)=(h,session_user);
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM expected OR (action_value='approve' AND b.expiry<=extract(epoch FROM clock_timestamp())) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_provider_scope',h,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('gm-actual-provider:'||h,0)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 IF NOT FOUND OR (action_value='approve' AND EXISTS(SELECT FROM gm_openai_actual_provider_v1.decision d WHERE d.scope_sha=h AND d.action='revoke')) THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_provider_v1.decision(scope_sha,action) VALUES(h,action_value) ON CONFLICT DO NOTHING;RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_provider_v1.current_row(t text,s text,j text,g bigint,h text)
 RETURNS SETOF snapshot_v1.production_provider_approval LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE candidate record;gi gm_openai_actual_grant_v1.issued%ROWTYPE;grant_row snapshot_v1.role_attempt_grant%ROWTYPE;
 a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;cfg snapshot_v1.managed_openai_review_configuration%ROWTYPE;
 conf jsonb;prov snapshot_v1.production_provider_approval%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' THEN RETURN;END IF;
 PERFORM set_config('smarton.gm_actual_grant_scope',h,true);PERFORM set_config('smarton.gm_actual_provider_scope',h,true);
 SELECT * INTO candidate FROM snapshot_v1.gm_actual_attempt_candidate(t,s,j,g,h);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO gi FROM gm_openai_actual_grant_v1.issued x WHERE x.scope_sha=h;
 IF NOT FOUND OR gi.candidate_sha<>candidate.candidate_sha OR gm_openai_actual_grant_v1.approved(h,candidate.candidate_sha) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO grant_row FROM snapshot_v1.role_attempt_grant z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation)=(t,s,j,g) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT grant_row.active OR NOT grant_row.kill_switch_clear OR grant_row.fixture_only OR grant_row.role<>'GM'
 OR gi.grant_sha<>encode(sha256(convert_to(to_jsonb(grant_row)::text,'UTF8')),'hex') THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);
 IF NOT FOUND OR (c.authority_sha,c.request_sha,c.payload_sha,c.expiry) IS DISTINCT FROM (grant_row.authority_sha256,candidate.request_sha,candidate.payload_sha,candidate.lease_until) THEN RETURN;END IF;
 SELECT * INTO cfg FROM snapshot_v1.managed_openai_review_configuration z WHERE
 (z.tenant_id,z.configuration_sha,z.reviewed_by)=(t,a.gm_descriptor->>'config_sha',a.config_reviewer) FOR SHARE NOWAIT;
 IF NOT FOUND OR cfg.configuration_sha<>encode(sha256(convert_to(cfg.config_body,'UTF8')),'hex') THEN RETURN;END IF;
 conf:=cfg.config_body::jsonb->'configuration';
 IF (conf->>'tenant',conf->>'provider',conf->>'model') IS DISTINCT FROM (t,'openai',grant_row.model)
 OR grant_row.max_input_tokens+grant_row.max_output_tokens>(conf->>'context_tokens')::bigint
 OR grant_row.max_output_tokens>(conf->>'max_output_tokens')::bigint
 OR (conf->>'expires_at')::bigint<c.expiry
 OR ceil((grant_row.max_input_tokens::numeric*(conf->>'input_rate_microusd_per_million')::numeric+grant_row.max_output_tokens::numeric*(conf->>'output_rate_microusd_per_million')::numeric)/1000000)>least((a.gm_descriptor->>'cap_micro')::bigint,grant_row.reserved_microusd)
 THEN RETURN;END IF;
 SELECT * INTO prov FROM jsonb_populate_record(NULL::snapshot_v1.production_provider_approval,jsonb_build_object(
 'tenant_id',t,'subject',s,'job_id',j,'lease_generation',g,'authority_sha256',c.authority_sha,'model',grant_row.model,'request_sha256',c.request_sha,
 'payload_sha256',c.payload_sha,'configuration_sha256',cfg.configuration_sha,'credential_ref',a.gm_descriptor->>'credential_ref',
 'approved_input_tokens',grant_row.max_input_tokens,'input_rate_microusd_per_million',(conf->>'input_rate_microusd_per_million')::bigint,
 'output_rate_microusd_per_million',(conf->>'output_rate_microusd_per_million')::bigint,'owner_cap_microusd',(a.gm_descriptor->>'cap_micro')::bigint,
 'expires_at',to_timestamp(c.expiry),'active',true,'provider','openai'));
 IF c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN NEXT prov;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;END;$f$;
CREATE FUNCTION gm_openai_actual_provider_v1.candidate(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(candidate_sha text,lease_until bigint,provider_approval_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE p snapshot_v1.production_provider_approval%ROWTYPE;gi gm_openai_actual_grant_v1.issued%ROWTYPE;d text;
BEGIN
 IF session_user<>'gm_hold_writer' THEN RETURN;END IF;
 SELECT * INTO p FROM gm_openai_actual_provider_v1.current_row(t,s,j,g,h);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO gi FROM gm_openai_actual_grant_v1.issued x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 d:=encode(sha256(convert_to(jsonb_build_array('gm-actual-provider-candidate-v1',h,gi.candidate_sha,gi.grant_sha,to_jsonb(p))::text,'UTF8')),'hex');
 RETURN QUERY SELECT d,floor(extract(epoch FROM p.expires_at))::bigint,false;
END;$f$;
CREATE FUNCTION gm_openai_actual_provider_v1.approved(h text,candidate_sha_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_provider_v1.binding%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 v gm_openai_commitment_v1.commitment%ROWTYPE;r gm_openai_hold_review_v1.binding%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;gr gm_openai_actual_grant_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-provider:'||h,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_provider_scope',h,true);
 SELECT * INTO b FROM gm_openai_actual_provider_v1.binding x WHERE x.scope_sha=h;
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM candidate_sha_value OR b.expiry<=extract(epoch FROM clock_timestamp())
 OR NOT EXISTS(SELECT FROM gm_openai_actual_provider_v1.decision d WHERE d.scope_sha=h AND d.action='approve')
 OR EXISTS(SELECT FROM gm_openai_actual_provider_v1.decision d WHERE d.scope_sha=h AND d.action='revoke') THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;
 IF NOT FOUND OR (b.tenant,b.subject,b.job,b.generation,b.expiry) IS DISTINCT FROM (v.tenant,v.subject,v.job,v.generation,v.expiry)
 OR (a.tenant,a.subject,a.job,a.generation,a.provider) IS DISTINCT FROM (v.tenant,v.subject,v.job,v.generation,'openai') THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO gr FROM gm_openai_actual_grant_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF b.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker,r.reviewer_actor,cl.reviewer_actor,gr.reviewer_actor) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_provider_v1.insert_allowed(row_value jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE h text;v gm_openai_actual_provider_v1.issued%ROWTYPE;p snapshot_v1.production_provider_approval%ROWTYPE;candidate record;
BEGIN
 IF session_user<>'gm_hold_writer' OR row_value->>'provider'<>'openai' OR row_value->>'active'<>'true' THEN RETURN false;END IF;
 h:=nullif(current_setting('smarton.gm_actual_provider_scope',true),'');
 SELECT * INTO v FROM gm_openai_actual_provider_v1.issued x WHERE (x.scope_sha,x.source_xid,x.issuer)=(h,pg_current_xact_id(),session_user);
 IF NOT FOUND OR v.approval_sha IS DISTINCT FROM encode(sha256(convert_to(row_value::text,'UTF8')),'hex') THEN RETURN false;END IF;
 SELECT * INTO candidate FROM gm_openai_actual_provider_v1.candidate(row_value->>'tenant_id',row_value->>'subject',row_value->>'job_id',(row_value->>'lease_generation')::bigint,h);
 RETURN FOUND AND candidate.candidate_sha IS NOT DISTINCT FROM v.candidate_sha AND candidate.lease_until>extract(epoch FROM clock_timestamp())
 AND gm_openai_actual_provider_v1.approved(h,candidate.candidate_sha);
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_provider_v1.issue(t text,s text,j text,g bigint,h text,expected text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE candidate record;p snapshot_v1.production_provider_approval%ROWTYPE;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR g IS DISTINCT FROM 1 OR coalesce(h,'')!~'^[a-f0-9]{64}$' OR coalesce(expected,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_provider_scope',h,true);
 IF EXISTS(SELECT FROM gm_openai_actual_provider_v1.issued x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO candidate FROM gm_openai_actual_provider_v1.candidate(t,s,j,g,h);
 IF NOT FOUND OR candidate.candidate_sha IS DISTINCT FROM expected OR candidate.lease_until<=extract(epoch FROM clock_timestamp())
 OR NOT gm_openai_actual_provider_v1.approved(h,expected) THEN RETURN false;END IF;
 SELECT * INTO p FROM gm_openai_actual_provider_v1.current_row(t,s,j,g,h);IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_provider_v1.issued(scope_sha,candidate_sha,approval_sha,issuer)
 VALUES(h,expected,encode(sha256(convert_to(to_jsonb(p)::text,'UTF8')),'hex'),session_user);
 INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at,active)
 VALUES(p.tenant_id,p.subject,p.job_id,p.lease_generation,p.authority_sha256,p.model,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd,p.expires_at,p.active);
 GET DIAGNOSTICS n=ROW_COUNT;
 IF n<>1 OR p.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'GM actual provider approval not current';END IF;
 RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION snapshot_v1.gm_actual_provider_approval_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
BEGIN
 IF session_user='gm_hold_writer' THEN
  IF gm_openai_actual_provider_v1.insert_allowed(to_jsonb(NEW)||jsonb_build_object('provider',CASE WHEN NEW.model='deepseek-flash' THEN 'deepseek' ELSE 'openai' END)) THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'managed OpenAI GM provider approval separately disabled' USING ERRCODE='42501';
 END IF;
 PERFORM set_config('smarton.gm_actual_provider_tenant',NEW.tenant_id,true);
 PERFORM set_config('smarton.gm_actual_provider_subject',NEW.subject,true);
 PERFORM set_config('smarton.gm_actual_provider_job',NEW.job_id,true);
 IF EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)
 AND m.envelope->'GM'->>'provider'='openai' AND m.envelope->'GM'->>'source_version_sha'=snapshot_v1.manifest_gm_late_marker(m.tenant_id,m.subject,m.request_key))
 THEN RAISE EXCEPTION 'managed OpenAI GM provider approval separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER zz_gm_actual_provider_approval_fence BEFORE INSERT ON snapshot_v1.production_provider_approval FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_actual_provider_approval_fence();
REVOKE ALL ON FUNCTION snapshot_v1.gm_actual_provider_approval_fence() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_actual_provider_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_actual_provider_v1 TO gm_hold_writer,gm_openai_actual_provider_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_provider_v1.candidate(text,text,text,bigint,text),gm_openai_actual_provider_v1.issue(text,text,text,bigint,text,text) TO gm_hold_writer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_provider_v1.decide(text,text,text) TO gm_openai_actual_provider_reviewer;
COMMIT;
