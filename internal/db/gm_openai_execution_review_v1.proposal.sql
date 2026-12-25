-- Review only. Independently reviewed metadata candidate. Not a production
-- grant, attempt, provider approval or transport capability. The synthetic
-- accepted source custody fixture is NOT full upstream production acceptance.
BEGIN;
DO $p$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname='gm_openai_execution_reviewer' AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='ccdd6d7b3f835a155b40725c264cfe5a0b555afccb6e71aaf48517b825d13249' AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner')
 OR to_regprocedure('gm_openai_claim_only_v1.approved(text)') IS NULL
 THEN RAISE EXCEPTION 'exact GM execution review prerequisites';END IF;
END $p$;
CREATE SCHEMA gm_openai_execution_review_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_execution_review_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_execution_review_v1.binding(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_claim_only_v1.binding(scope_sha),
 reviewer_login name NOT NULL UNIQUE CHECK(reviewer_login='gm_openai_execution_reviewer'),
 reviewer_actor snapshot_v1.label NOT NULL,tenant text NOT NULL,subject text NOT NULL,
 job text NOT NULL,generation bigint NOT NULL,
 candidate_sha text NOT NULL CHECK(candidate_sha~'^[a-f0-9]{64}$'),expiry bigint NOT NULL);
CREATE TABLE gm_openai_execution_review_v1.decision(
 scope_sha text NOT NULL REFERENCES gm_openai_execution_review_v1.binding(scope_sha),
 action text NOT NULL CHECK(action IN ('approve','revoke')),
 decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(scope_sha,action));
ALTER TABLE gm_openai_execution_review_v1.binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_execution_review_v1.binding FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_execution_review_v1.decision ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_execution_review_v1.decision FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ALL TABLES IN SCHEMA gm_openai_execution_review_v1 FROM PUBLIC;
CREATE POLICY binding_offline ON gm_openai_execution_review_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY binding_read ON gm_openai_execution_review_v1.binding FOR SELECT TO snapshot_owner USING(session_user=reviewer_login OR (session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true)));
CREATE POLICY decision_read ON gm_openai_execution_review_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_openai_execution_reviewer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE POLICY decision_insert ON gm_openai_execution_review_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_openai_execution_reviewer' AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE POLICY gm_exec_reviewer_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_execution_review_v1.binding b WHERE (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_exec_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_execution_review_v1.binding b WHERE (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
CREATE FUNCTION gm_openai_execution_review_v1.candidate_sha(c gm_openai_commitment_v1.commitment,claim_sha text,role_job_sha text) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('gm-openai-execution-metadata-only-v1',c.scope_sha,claim_sha,c.tenant,c.subject,c.job,c.worker,c.generation,c.authority_sha,role_job_sha,c.request_sha,c.payload_sha,c.schema_sha,c.seal_sha,c.source_tuple_sha,c.expiry)::text,'UTF8')),'hex')
 $f$;
CREATE FUNCTION gm_openai_execution_review_v1.reviewer_ok(login name) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=login AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 $f$;
CREATE FUNCTION gm_openai_execution_review_v1.decide(h text,expected text,action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_execution_review_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_execution_reviewer' OR gm_openai_execution_review_v1.reviewer_ok(session_user) IS DISTINCT FROM true OR coalesce(action_value,'') NOT IN ('approve','revoke') THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_execution_review_v1.binding x WHERE x.scope_sha=h AND x.reviewer_login=session_user;
 IF NOT FOUND OR b.candidate_sha IS DISTINCT FROM expected OR (action_value='approve' AND b.expiry<=extract(epoch FROM clock_timestamp())) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',h,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('gm-execution-metadata:'||h,0));
 IF action_value='approve' AND EXISTS(SELECT 1 FROM gm_openai_execution_review_v1.decision x WHERE x.scope_sha=h AND x.action='revoke') THEN RETURN false;END IF;
 INSERT INTO gm_openai_execution_review_v1.decision(scope_sha,action) VALUES(h,action_value) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
-- Canonical transport/grant stops stay untouched and enabled. No role worker
-- may read this schema and none of its functions writes canonical state.
CREATE FUNCTION gm_openai_execution_review_v1.stops_current() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=3 AND coalesce(bool_and(x.tgenabled='O' AND x.tgtype=7 AND x.tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()') AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0),false)
 FROM (VALUES('snapshot_v1.role_attempt_grant','zz_gm_openai_grant_stopped'),('snapshot_v1.production_dispatch','zz_gm_openai_dispatch_stopped'),('snapshot_v1.deepseek_presend','zz_gm_openai_deepseek_stopped')) v(rel,n)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n
 $f$;
CREATE FUNCTION gm_openai_execution_review_v1.current_candidate(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(candidate_sha text,authority_sha text,role_job_sha text,request_sha text,payload_sha text,lease_until bigint,strict_lineage_authorized boolean,canonical_grant_authorized boolean,canonical_attempt_authorized boolean,provider_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c gm_openai_commitment_v1.commitment%ROWTYPE;b gm_openai_execution_review_v1.binding%ROWTYPE;x gm_openai_claim_only_v1.opened%ROWTYPE;k gm_openai_claim_only_v1.binding%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;r gm_openai_hold_review_v1.binding%ROWTYPE;hr gm_openai_hold_review_v1.approved%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR coalesce(h,'')!~'^[a-f0-9]{64}$' OR g NOT BETWEEN 1 AND 2
 OR gm_openai_execution_review_v1.stops_current() IS DISTINCT FROM true
 OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204))
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-execution-metadata:'||h,0))
 OR gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'RUNNING') IS DISTINCT FROM true
 OR gm_openai_claim_only_v1.approved(h) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO b FROM gm_openai_execution_review_v1.binding z WHERE (z.scope_sha,z.tenant,z.subject,z.job,z.generation)=(h,t,s,j,g);
 IF NOT FOUND OR b.expiry<=extract(epoch FROM clock_timestamp()) OR gm_openai_execution_review_v1.reviewer_ok(b.reviewer_login) IS DISTINCT FROM true
 OR NOT EXISTS(SELECT 1 FROM gm_openai_execution_review_v1.decision z WHERE z.scope_sha=h AND z.action='approve')
 OR EXISTS(SELECT 1 FROM gm_openai_execution_review_v1.decision z WHERE z.scope_sha=h AND z.action='revoke') THEN RETURN;END IF;
 SELECT * INTO x FROM gm_openai_claim_only_v1.opened z WHERE (z.scope_sha,z.tenant,z.subject,z.job,z.generation,z.claimed)=(h,t,s,j,g,true);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,j) FOR SHARE NOWAIT;
 IF NOT FOUND OR (q.state,q.generation,q.lease_owner,q.revision,q.lease_until) IS DISTINCT FROM ('RUNNING',g,x.worker,x.previous_revision+1,to_timestamp(x.lease_until)) THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO k FROM gm_openai_claim_only_v1.binding z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO r FROM gm_openai_hold_review_v1.binding z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO hr FROM gm_openai_hold_review_v1.approved z WHERE z.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 IF b.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker,r.reviewer_actor,k.reviewer_actor)
 OR (b.expiry,b.candidate_sha) IS DISTINCT FROM (c.expiry,gm_openai_execution_review_v1.candidate_sha(c,k.claim_sha,hr.role_job_sha))
 OR x.lease_until IS DISTINCT FROM (c.authority_body::jsonb->>'lease_until')::bigint OR x.worker IS DISTINCT FROM c.worker THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 IF NOT FOUND OR x.lease_until<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 RETURN QUERY SELECT b.candidate_sha,c.authority_sha,hr.role_job_sha,c.request_sha,c.payload_sha,x.lease_until,false,false,false,false;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_execution_review_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_execution_review_v1 TO gm_hold_writer,gm_openai_execution_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_execution_review_v1.decide(text,text,text) TO gm_openai_execution_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_execution_review_v1.current_candidate(text,text,text,bigint,text) TO gm_hold_writer;
COMMIT;
