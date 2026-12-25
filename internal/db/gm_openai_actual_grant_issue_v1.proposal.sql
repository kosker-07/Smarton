-- Review-only actual GM role-grant issuance. Independent one-shot reviewer
-- selects the exact current candidate. No provider approval, attempt, key,
-- dispatch, usage or publication. The three existing stop triggers remain
-- enabled; only same-transaction exact role grant insertion is narrowly
-- admitted through this new definer. No direct table grants.
BEGIN;
DO $p$ BEGIN
 IF (SELECT count(*) FROM (VALUES
 ('snapshot_v1.gm_managed_openai_attempt_stopped()','1823d80e26df8bb37521788968c015bcabf7d031c53a129f64bb7abc6771f823'),
 ('snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text)','b493784a3b6b1b09204e7d38da73470e42f71dd67f69e5174aef6739ca1b0526'),
 ('snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text)','9ec27422658cffbc5d5a6d3539b257829d3633ecdc14fc0c7e62751e35082786')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef AND p.provolatile='v'
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])<>3
 OR (SELECT count(*) FROM (VALUES ('snapshot_v1.role_attempt_grant','zz_gm_openai_grant_stopped'),
 ('snapshot_v1.production_dispatch','zz_gm_openai_dispatch_stopped'),('snapshot_v1.deepseek_presend','zz_gm_openai_deepseek_stopped')) v(rel,n)
 JOIN pg_trigger tr ON tr.tgrelid=to_regclass(v.rel) AND tr.tgname=v.n AND tr.tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()')
 WHERE tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0)<>3
 OR NOT EXISTS(SELECT FROM pg_roles p WHERE p.rolname='gm_openai_actual_grant_reviewer' AND p.rolcanlogin
 AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 THEN RAISE EXCEPTION 'GM actual independent grant prerequisites differ'; END IF;
END $p$;
CREATE SCHEMA gm_openai_actual_grant_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_actual_grant_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_actual_grant_v1.binding(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_commitment_v1.commitment(scope_sha),
 reviewer_login name NOT NULL UNIQUE CHECK(reviewer_login='gm_openai_actual_grant_reviewer'),
 reviewer_actor snapshot_v1.label NOT NULL,tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL CHECK(generation=1),
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),expiry bigint NOT NULL);
CREATE TABLE gm_openai_actual_grant_v1.decision(
 scope_sha text NOT NULL REFERENCES gm_openai_actual_grant_v1.binding(scope_sha),
 action text NOT NULL CHECK(action IN ('approve','revoke')),decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(scope_sha,action));
CREATE TABLE gm_openai_actual_grant_v1.issued(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_actual_grant_v1.binding(scope_sha),
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),grant_sha text NOT NULL CHECK(grant_sha~'^[a-f0-9]{64}$'),
 issuer name NOT NULL CHECK(issuer='gm_hold_writer'), source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp());
DO $p$ DECLARE t text;BEGIN
 FOREACH t IN ARRAY ARRAY['binding','decision','issued'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_actual_grant_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_actual_grant_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_actual_grant_v1.%I FROM PUBLIC',t);
 END LOOP;
END $p$;
CREATE POLICY offline_binding ON gm_openai_actual_grant_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY binding_read ON gm_openai_actual_grant_v1.binding FOR SELECT TO snapshot_owner USING(
 session_user=reviewer_login OR (session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_grant_scope',true)));
CREATE POLICY decision_read ON gm_openai_actual_grant_v1.decision FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_openai_actual_grant_reviewer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_actual_grant_scope',true));
CREATE POLICY independent_decision ON gm_openai_actual_grant_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_openai_actual_grant_reviewer' AND scope_sha=current_setting('smarton.gm_actual_grant_scope',true));
CREATE POLICY issue_read ON gm_openai_actual_grant_v1.issued FOR SELECT TO snapshot_owner USING(
 session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_actual_grant_scope',true));
CREATE POLICY issue_insert ON gm_openai_actual_grant_v1.issued FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_hold_writer' AND issuer=session_user AND scope_sha=current_setting('smarton.gm_actual_grant_scope',true) AND source_xid=pg_current_xact_id());
CREATE POLICY gm_actual_grant_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_grant_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_grant_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_grant_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_actual_grant_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(
 session_user IN ('gm_hold_writer','gm_openai_actual_grant_reviewer') AND EXISTS(SELECT FROM gm_openai_actual_grant_v1.binding b
 WHERE b.scope_sha=current_setting('smarton.gm_actual_grant_scope',true) AND (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
CREATE FUNCTION gm_openai_actual_grant_v1.decide(h text,expected text,action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_grant_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_actual_grant_reviewer' OR action_value NOT IN ('approve','revoke') OR NOT EXISTS(
 SELECT FROM pg_roles p WHERE p.rolname=session_user AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid)) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_actual_grant_v1.binding x WHERE (x.scope_sha,x.reviewer_login)=(h,session_user);
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM expected OR (action_value='approve' AND b.expiry<=extract(epoch FROM clock_timestamp())) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_grant_scope',h,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('gm-actual-grant:'||h,0)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 IF NOT FOUND OR (action_value='approve' AND EXISTS(SELECT FROM gm_openai_actual_grant_v1.decision d WHERE d.scope_sha=h AND d.action='revoke')) THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_grant_v1.decision(scope_sha,action) VALUES(h,action_value) ON CONFLICT DO NOTHING;RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_grant_v1.approved(h text,candidate text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_actual_grant_v1.binding%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 v gm_openai_commitment_v1.commitment%ROWTYPE;r gm_openai_hold_review_v1.binding%ROWTYPE;cl gm_openai_claim_only_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR candidate IS NULL OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-actual-grant:'||h,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_grant_scope',h,true);
 SELECT * INTO b FROM gm_openai_actual_grant_v1.binding x WHERE x.scope_sha=h;
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM candidate OR b.expiry<=extract(epoch FROM clock_timestamp())
 OR NOT EXISTS(SELECT FROM gm_openai_actual_grant_v1.decision d WHERE d.scope_sha=h AND d.action='approve')
 OR EXISTS(SELECT FROM gm_openai_actual_grant_v1.decision d WHERE d.scope_sha=h AND d.action='revoke') THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;
 IF NOT FOUND OR (b.tenant,b.subject,b.job,b.generation,b.expiry) IS DISTINCT FROM (v.tenant,v.subject,v.job,v.generation,v.expiry)
 OR (a.tenant,a.subject,a.job,a.generation,a.provider) IS DISTINCT FROM (v.tenant,v.subject,v.job,v.generation,'openai') THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO cl FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;
 IF NOT FOUND OR b.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker,r.reviewer_actor,cl.reviewer_actor) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(b.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_grant_v1.insert_allowed(row_value jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE h text;issued_row gm_openai_actual_grant_v1.issued%ROWTYPE;candidate record;
BEGIN
 IF session_user<>'gm_hold_writer' OR row_value->>'role'<>'GM' OR row_value->>'fixture_only'<>'false' OR row_value->>'active'<>'true'
 OR row_value->>'kill_switch_clear'<>'true' OR row_value->>'inputs_reviewed'<>'true' THEN RETURN false;END IF;
 h:=nullif(current_setting('smarton.gm_actual_grant_scope',true),'');
 SELECT * INTO issued_row FROM gm_openai_actual_grant_v1.issued x WHERE (x.scope_sha,x.source_xid,x.issuer)=(h,pg_current_xact_id(),session_user);
 IF NOT FOUND OR issued_row.grant_sha IS DISTINCT FROM encode(sha256(convert_to(row_value::text,'UTF8')),'hex') THEN RETURN false;END IF;
 SELECT * INTO candidate FROM snapshot_v1.gm_actual_attempt_candidate(row_value->>'tenant_id',row_value->>'subject',row_value->>'job_id',(row_value->>'lease_generation')::bigint,h);
 RETURN FOUND AND candidate.candidate_sha IS NOT DISTINCT FROM issued_row.candidate_sha AND candidate.lease_until>extract(epoch FROM clock_timestamp())
 AND gm_openai_actual_grant_v1.approved(h,candidate.candidate_sha);
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_actual_grant_v1.issue(t text,s text,j text,g bigint,h text,expected text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE candidate record;l record;c gm_openai_commitment_v1.commitment%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 b gm_openai_hold_review_v1.approved%ROWTYPE;x jsonb;v snapshot_v1.role_attempt_grant%ROWTYPE;computed text;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR g IS DISTINCT FROM 1 OR coalesce(h,'')!~'^[a-f0-9]{64}$' OR coalesce(expected,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_actual_grant_scope',h,true);
 IF EXISTS(SELECT FROM gm_openai_actual_grant_v1.issued z WHERE z.scope_sha=h) THEN RETURN false;END IF;
 SELECT * INTO candidate FROM snapshot_v1.gm_actual_attempt_candidate(t,s,j,g,h);
 IF NOT FOUND OR candidate.candidate_sha IS DISTINCT FROM expected OR candidate.lease_until<=extract(epoch FROM clock_timestamp())
 OR NOT gm_openai_actual_grant_v1.approved(h,expected) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.gm_actual_execution_lineage(t,s,j,g,h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_hold_review_v1.approved z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 x:=c.authority_body::jsonb;
 SELECT * INTO v FROM jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,jsonb_build_object(
 'tenant_id',t,'subject',s,'job_id',j,'worker_actor',c.worker,'lease_generation',g,'role','GM',
 'skill',x->>'skill','version',x->>'version','skill_sha256',x->>'skill_sha256','envelope_sha256',x->>'envelope_sha256','manifest_sha256',x->>'manifest_sha256',
 'role_job_sha256',b.role_job_sha,'authority_sha256',c.authority_sha,'policy_version',x->>'policy_version','scope_grant_id',x->>'scope_grant_id',
 'scope_generation',(x->>'scope_generation')::bigint,'reservation_id',x->>'reservation_id','reservation_generation',(x->>'reservation_generation')::bigint,
 'reserved_microusd',(x->>'reserved_microusd')::bigint,'model',x->>'model','route',x->>'route','idempotency_key',x->>'idempotency_key',
 'deadline',(x->>'deadline')::bigint,'lease_until',(x->>'lease_until')::bigint,'grant_expires_at',(x->>'grant_expires_at')::bigint,
 'reservation_expires_at',(x->>'reservation_expires_at')::bigint,'max_input_tokens',(x->>'max_input_tokens')::integer,'max_output_tokens',(x->>'max_output_tokens')::integer,
 'fixture_only',false,'active',true,'kill_switch_clear',true,'inputs_reviewed',true));
 computed:=encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-candidate-v1',h,l.lineage_sha,c.schema_sha,l.request_sha,l.payload_sha,a.gm_descriptor->>'config_sha',b.commit_sha,
 jsonb_build_array(v.tenant_id,v.subject,v.job_id,v.worker_actor,v.lease_generation,v.role,v.skill,v.version,v.skill_sha256,v.envelope_sha256,v.manifest_sha256,
 v.role_job_sha256,v.authority_sha256,v.policy_version,v.scope_grant_id,v.scope_generation,v.reservation_id,v.reservation_generation,v.reserved_microusd,v.model,v.route,v.idempotency_key,
 v.deadline,v.lease_until,v.grant_expires_at,v.reservation_expires_at,v.max_input_tokens,v.max_output_tokens,v.fixture_only,v.active,v.kill_switch_clear,v.inputs_reviewed))::text,'UTF8')),'hex');
 IF computed IS DISTINCT FROM expected OR v.lease_until IS DISTINCT FROM candidate.lease_until THEN RETURN false;END IF;
 INSERT INTO gm_openai_actual_grant_v1.issued(scope_sha,candidate_sha,grant_sha,issuer)
 VALUES(h,expected,encode(sha256(convert_to(to_jsonb(v)::text,'UTF8')),'hex'),session_user);
 INSERT INTO snapshot_v1.role_attempt_grant SELECT (v).*;
 GET DIAGNOSTICS n=ROW_COUNT;
 IF n<>1 OR v.lease_until<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'GM actual grant insertion not current';END IF;
 RETURN true;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR unique_violation OR data_exception THEN RETURN false;END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_actual_grant_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_actual_grant_v1 TO gm_hold_writer,gm_openai_actual_grant_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_grant_v1.decide(text,text,text) TO gm_openai_actual_grant_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_actual_grant_v1.issue(text,text,text,bigint,text,text) TO gm_hold_writer;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_managed_openai_attempt_stopped() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.gm_final_subject',NEW.subject,true);PERFORM set_config('smarton.gm_final_job',NEW.job_id,true);
 IF TG_RELID='snapshot_v1.role_attempt_grant'::regclass AND session_user='gm_hold_writer' THEN
  IF NEW.role='GM' AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('gm_openai_actual_grant_v1.insert_allowed(jsonb)') AND NOT p.prosecdef AND p.provolatile='v'
   AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='3770f4c4a198a6a0db625c3a2852f985b5989b316896dd42a3e392ac4d54050a'
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) z WHERE z.grantee<>p.proowner))
   AND gm_openai_actual_grant_v1.insert_allowed(to_jsonb(NEW)) THEN RETURN NEW;END IF;
  RAISE EXCEPTION 'managed OpenAI GM attempt/transport separately disabled' USING ERRCODE='42501';
 END IF;
 IF EXISTS(SELECT 1 FROM gm_openai_commitment_v1.commitment c WHERE (c.tenant,c.subject,c.job)=(NEW.tenant_id,NEW.subject,NEW.job_id)) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id) AND m.envelope->'GM'->>'provider'='openai')
 THEN RAISE EXCEPTION 'managed OpenAI GM attempt/transport separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_actual_execution_lineage(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(lineage_sha text,source_sha text,request_sha text,payload_sha text,lease_until bigint,
 role_grant_authorized boolean,attempt_authorized boolean,provider_authorized boolean,launch_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;
 x gm_openai_claim_only_v1.opened%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 w jsonb;item jsonb;proof jsonb:='[]'::jsonb;one jsonb;n integer;
BEGIN
 IF session_user<>'gm_hold_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS DISTINCT FROM 1 OR coalesce(h,'')!~'^[a-f0-9]{64}$'
 OR (SELECT count(*) FROM (VALUES
 ('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)','ccdd6d7b3f835a155b40725c264cfe5a0b555afccb6e71aaf48517b825d13249',true),
 ('gm_openai_claim_only_v1.approved(text)','7af8f7c1ee5dd3dd7add1af61f48d42d63230a580d9deda59a4c211710123748',false),
 ('snapshot_v1.manifest_gm_late_descriptor(text,text,text,jsonb)','792c3158a3b597844078ac1a2ea525dee1769f04c6042b64a27456603010d1a7',false),
 ('snapshot_v1.gm_managed_openai_attempt_stopped()','d45a29e597cf7d127cccf764738053f9a3ba182fe5f418d9442ecaf12a3f43ac',true)
 ) v(sig,digest,definer) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile='v'
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) z
 WHERE z.grantee<>p.proowner AND NOT(v.sig LIKE 'gm_openai_phase_review_v1.held_source_current(%' AND z.grantee=to_regrole('gm_hold_writer')::oid AND z.privilege_type='EXECUTE' AND NOT z.is_grantable)))<>4
 OR (SELECT count(*) FROM (VALUES ('snapshot_v1.role_attempt_grant','zz_gm_openai_grant_stopped'),
 ('snapshot_v1.production_dispatch','zz_gm_openai_dispatch_stopped'),('snapshot_v1.deepseek_presend','zz_gm_openai_deepseek_stopped')) v(rel,n)
 JOIN pg_trigger tr ON tr.tgrelid=to_regclass(v.rel) AND tr.tgname=v.n AND tr.tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()')
 WHERE tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0)<>3
 OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204))
 OR gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'RUNNING') IS DISTINCT FROM true
 OR gm_openai_claim_only_v1.approved(h) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR (a.tenant,a.subject,a.job,a.generation,a.provider) IS DISTINCT FROM (t,s,j,g,'openai') THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);
 IF NOT FOUND OR (c.base_sha,c.plan_sha,c.source_tuple_sha,c.worker,c.authority_sha) IS DISTINCT FROM (a.base_sha,a.plan_sha,a.source_tuple,a.worker,a.authority_sha) THEN RETURN;END IF;
 SELECT * INTO x FROM gm_openai_claim_only_v1.opened z WHERE (z.scope_sha,z.tenant,z.subject,z.job,z.generation,z.claimed)=(h,t,s,j,g,true);
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR (q.state,q.generation,q.lease_owner,q.revision,q.lease_until) IS DISTINCT FROM ('RUNNING',g,c.worker,x.previous_revision+1,to_timestamp(x.lease_until))
 OR x.worker IS DISTINCT FROM c.worker OR x.lease_until IS DISTINCT FROM (c.authority_body::jsonb->>'lease_until')::bigint
 OR x.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,a.run_key);
 IF NOT FOUND OR m.envelope->'GM'->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_gm_late_marker(t,s,a.run_key) THEN RETURN;END IF;
 w:=snapshot_v1.manifest_gm_late_descriptor(t,s,a.run_key,m.envelope->'GM');
 IF w IS NULL OR w IS DISTINCT FROM a.gm_descriptor OR w->>'source_version_sha' IS DISTINCT FROM c.source_tuple_sha THEN RETURN;END IF;
 IF (SELECT array_agg(y->>0 ORDER BY (y->>0) COLLATE "C") FROM jsonb_array_elements(a.sources) y)
 IS DISTINCT FROM ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report','approved_goals_caps','versioned_brand_facts'] THEN RETURN;END IF;
 IF (SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(y->>0,y->>1,y->>2) ORDER BY (y->>0) COLLATE "C")::text,'UTF8')),'hex') FROM jsonb_array_elements(a.sources) y)
 IS DISTINCT FROM c.source_tuple_sha THEN RETURN;END IF;
 FOR item IN SELECT y FROM jsonb_array_elements(a.sources) y WHERE y->>0 LIKE 'A%' ORDER BY (y->>0) COLLATE "C" LOOP
 SELECT count(*),min(jsonb_build_array(item->>0,p.receipt_id,p.digest,p.job_key,p.generation,p.actor_id,v.receipt_id,v.digest,f.receipt_id,f.digest,u.request_sha256,u.payload_sha256,u.configuration_sha256,u.response_sha256,u.reply_sha256)::text)::jsonb INTO n,one
 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job jq
 ON (z.tenant_id,z.subject,z.job_key)=(jq.tenant_id,jq.subject,jq.request_key)
 JOIN snapshot_v1.artifact_receipt p ON (p.tenant_id,p.job_subject,p.job_key,p.generation,p.receipt_id,p.digest,p.actor_id,p.kind,p.provenance)=
 (jq.tenant_id,jq.subject,jq.request_key,jq.generation,item->>1,item->>2,jq.producer,item->>0,'AGENT_ARTIFACT')
 JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer,v.actor_id,v.actor_role,v.kind,v.provenance,v.verdict)=
 (p.tenant_id,p.job_subject,p.job_key,p.generation,p.receipt_id,p.digest,p.actor_id,jq.reviewer,'A15','A15_exact_artifact_verdict','INDEPENDENT_VERDICT','PASS')
 JOIN snapshot_v1.artifact_receipt f ON (f.tenant_id,f.job_subject,f.job_key,f.generation,f.receipt_id,f.target_id,f.target_sha256,f.target_producer,f.actor_role,f.kind,f.provenance)=
 (v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id,p.receipt_id,p.digest,p.actor_id,'EVIDENCE','exact_test_evidence','VERIFIED_TEST_EVIDENCE')
 JOIN snapshot_v1.production_usage_receipt u ON (u.tenant_id,u.subject,u.job_id)=(jq.tenant_id,jq.subject,jq.request_key)
 WHERE (z.tenant_id,z.subject,z.request_key,z.stage,z.job_key,jq.state,jq.generation,jq.draft_sha256,jq.producer,p.actor_role)=
 (t,s,a.run_key,split_part(item->>0,'_',1),item->>3,'ACCEPTED',(item->>4)::bigint,item->>2,item->>5,split_part(item->>0,'_',1))
 AND jq.producer<>jq.reviewer AND f.actor_id NOT IN (jq.producer,jq.reviewer);
 IF n<>1 OR one IS NULL THEN RETURN;END IF;
 proof:=proof||jsonb_build_array(one);
 END LOOP;
 IF jsonb_array_length(proof)<>4 OR x.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN QUERY SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-execution-lineage-v1',h,c.base_sha,c.plan_sha,c.source_tuple_sha,c.authority_sha,c.request_sha,c.payload_sha,x.challenge,x.lease_until,proof)::text,'UTF8')),'hex'),
 c.source_tuple_sha,c.request_sha,c.payload_sha,x.lease_until,false,false,false,false;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_actual_attempt_candidate(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(candidate_sha text,request_sha text,payload_sha text,lease_until bigint,
 role_grant_authorized boolean,provider_authorized boolean,launch_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE l record;c gm_openai_commitment_v1.commitment%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 b gm_openai_hold_review_v1.approved%ROWTYPE;v snapshot_v1.gm_hold_approval%ROWTYPE;
 x jsonb;candidate jsonb;d text;
BEGIN
 IF session_user<>'gm_hold_writer' OR g IS DISTINCT FROM 1 OR coalesce(h,'')!~'^[a-f0-9]{64}$' THEN RETURN;END IF;
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text)')
 AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='c799627159043d0816a6f2dfe8aacc477b98c07b4cb6e83d649498e66f6be1b1'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
 WHERE acl.grantee<>p.proowner AND NOT(acl.grantee=to_regrole('gm_hold_writer')::oid AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable)))
 THEN RETURN;END IF;
 SELECT * INTO l FROM snapshot_v1.gm_actual_execution_lineage(t,s,j,g,h);
 IF NOT FOUND OR (l.role_grant_authorized,l.attempt_authorized,l.provider_authorized,l.launch_authorized)
 IS DISTINCT FROM (false,false,false,false) THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE (z.tenant,z.subject,z.job,z.generation,z.scope_sha)=(t,s,j,g,h);
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR (a.tenant,a.subject,a.job,a.generation,a.provider,a.authority_sha,a.source_tuple) IS DISTINCT FROM (t,s,j,g,'openai',c.authority_sha,l.source_sha) THEN RETURN;END IF;
 SELECT * INTO b FROM gm_openai_hold_review_v1.approved z WHERE z.scope_sha=h;
 IF NOT FOUND OR EXISTS(SELECT FROM gm_openai_hold_review_v1.revoked z WHERE z.scope_sha=h)
 OR b.commit_sha IS DISTINCT FROM gm_openai_hold_review_v1.commit_sha(c) THEN RETURN;END IF;
 SELECT * INTO v FROM snapshot_v1.gm_hold_approval z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,g) FOR SHARE NOWAIT;
 IF NOT FOUND OR (v.worker_actor,v.authority_sha,v.seal_sha,v.source_tuple_sha,v.job_sha,v.lease_until) IS DISTINCT FROM
 (c.worker,c.authority_sha,c.seal_sha,c.source_tuple_sha,b.role_job_sha,l.lease_until)
 OR gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'RUNNING') IS DISTINCT FROM true THEN RETURN;END IF;
 x:=c.authority_body::jsonb;
 IF (x->>'role',x->>'provider',x->>'model',x->'key'->>'tenant',x->'key'->>'subject',x->'key'->>'job_id',x->'key'->>'worker_actor',(x->'key'->>'lease_generation')::bigint)
 IS DISTINCT FROM ('GM','openai',a.model,t,s,j,c.worker,g)
 OR (x->>'reservation_id',(x->>'reserved_microusd')::bigint,x->>'scope_grant_id',(x->>'scope_generation')::bigint,(x->>'lease_until')::bigint)
 IS DISTINCT FROM (v.reservation_id,v.amount*10000,v.scope_id,v.scope_generation,l.lease_until)
 OR (x->>'reserved_microusd')::bigint IS DISTINCT FROM (a.gm_descriptor->>'cap_micro')::bigint
 OR x->>'model' IS DISTINCT FROM a.gm_descriptor->>'model'
 OR x->>'route' IS DISTINCT FROM 'gpt-primary'
 OR (x->>'grant_expires_at')::bigint<l.lease_until OR (x->>'reservation_expires_at')::bigint<l.lease_until
 OR l.lease_until<=extract(epoch FROM clock_timestamp())
 OR (l.request_sha,l.payload_sha) IS DISTINCT FROM (c.request_sha,c.payload_sha)
 THEN RETURN;END IF;
 -- Positional projection exactly follows internal.skills.role_attempts._COLUMNS.
 candidate:=jsonb_build_array(t,s,j,c.worker,g,'GM',x->>'skill',x->>'version',x->>'skill_sha256',x->>'envelope_sha256',x->>'manifest_sha256',
 b.role_job_sha,c.authority_sha,x->>'policy_version',x->>'scope_grant_id',(x->>'scope_generation')::bigint,
 x->>'reservation_id',(x->>'reservation_generation')::bigint,(x->>'reserved_microusd')::bigint,x->>'model',x->>'route',x->>'idempotency_key',
 (x->>'deadline')::bigint,(x->>'lease_until')::bigint,(x->>'grant_expires_at')::bigint,(x->>'reservation_expires_at')::bigint,
 (x->>'max_input_tokens')::bigint,(x->>'max_output_tokens')::bigint,false,true,true,true);
 IF jsonb_array_length(candidate)<>32 OR EXISTS(SELECT FROM jsonb_array_elements(candidate) e WHERE e='null'::jsonb) THEN RETURN;END IF;
 d:=encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-candidate-v1',h,l.lineage_sha,c.schema_sha,l.request_sha,l.payload_sha,a.gm_descriptor->>'config_sha',b.commit_sha,candidate)::text,'UTF8')),'hex');
 IF l.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN QUERY SELECT d,l.request_sha,l.payload_sha,l.lease_until,false,false,false;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;
END;$f$;
COMMIT;
