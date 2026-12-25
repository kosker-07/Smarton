-- REVIEW ONLY: exact independently approved durable GM commitment -> the
-- existing canonical hold (one synthetic fixture reservation). No provider
-- approval, role grant, attempt, key release or transport authority.
BEGIN;
DO $p$ BEGIN
 IF to_regclass('gm_openai_commitment_v1.commitment') IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.gm_managed_openai_hold_stopped()')
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='e34078d7a17704286770a9c47d9f7e8c2cc5d610de98d1a9d6758ffe0ad4eb13'
 AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner')
 OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.reserve_gm_operating(text,text,text,text,bigint,text,bigint,text,text,text,text)')
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='876b93ce2c058337020bd030dc013608f4f12a6bcd1c9f670fef1561caa51a24' AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner')
 OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='gm_openai_commit_reviewer' AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolinherit OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'GM exact hold stop and independent reviewer prerequisite';END IF;
END $p$;
CREATE SCHEMA gm_openai_hold_review_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_hold_review_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_hold_review_v1.binding(
 reviewer_login name PRIMARY KEY CHECK(reviewer_login='gm_openai_commit_reviewer'),scope_sha text NOT NULL UNIQUE,reviewer_actor snapshot_v1.label NOT NULL,
 FOREIGN KEY(scope_sha) REFERENCES gm_openai_commitment_v1.commitment(scope_sha));
CREATE TABLE gm_openai_hold_review_v1.approved(
 scope_sha text PRIMARY KEY,commit_sha text NOT NULL CHECK(commit_sha~'^[a-f0-9]{64}$'),
 role_job_sha text NOT NULL CHECK(role_job_sha~'^[a-f0-9]{64}$'),
 reviewer_actor snapshot_v1.label NOT NULL,expiry bigint NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(scope_sha) REFERENCES gm_openai_commitment_v1.commitment(scope_sha));
CREATE TABLE gm_openai_hold_review_v1.revoked(
 scope_sha text PRIMARY KEY,revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),FOREIGN KEY(scope_sha) REFERENCES gm_openai_commitment_v1.commitment(scope_sha));
DO $p$ DECLARE t text;BEGIN
 FOREACH t IN ARRAY ARRAY['binding','approved','revoked'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_hold_review_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_hold_review_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_hold_review_v1.%I FROM PUBLIC',t);
 END LOOP;
 CREATE POLICY binding_read ON gm_openai_hold_review_v1.binding FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner' OR session_user=reviewer_login OR (session_user IN ('production_grant_issuer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_final_scope',true)));
 CREATE POLICY binding_offline ON gm_openai_hold_review_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
 FOREACH t IN ARRAY ARRAY['approved','revoked'] LOOP
 EXECUTE format('CREATE POLICY decision_read ON gm_openai_hold_review_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''gm_openai_commit_reviewer'',''production_grant_issuer'',''gm_hold_writer'') AND scope_sha=current_setting(''smarton.gm_final_scope'',true))',t);
 EXECUTE format('CREATE POLICY decision_insert ON gm_openai_hold_review_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''gm_openai_commit_reviewer'' AND scope_sha=current_setting(''smarton.gm_final_scope'',true))',t);
 END LOOP;
END $p$;
CREATE POLICY gm_final_commitment_read ON gm_openai_commitment_v1.commitment FOR SELECT TO snapshot_owner
 USING((session_user='gm_openai_commit_reviewer' AND EXISTS(SELECT 1 FROM gm_openai_hold_review_v1.binding b WHERE b.scope_sha=commitment.scope_sha AND b.reviewer_login=session_user))
 OR (session_user IN ('production_grant_issuer','gm_hold_writer') AND (tenant,subject,job)=(current_setting('smarton.run_tenant',true),current_setting('smarton.gm_final_subject',true),current_setting('smarton.gm_final_job',true))));
CREATE POLICY gm_final_raw_read ON gm_raw_openai_purpose_v1.enrollment FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') AND gm_raw_openai_purpose_v1.record_sha(enrollment)=current_setting('smarton.gm_final_scope',true));
CREATE POLICY gm_final_raw_decisions ON gm_raw_openai_purpose_v1.decision FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE POLICY gm_final_custody_read ON gm_custody_v1.enrollment FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment a WHERE a.base_sha=gm_enrollment_sha));
CREATE POLICY gm_final_custody_decisions ON gm_custody_v1.decision FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment a WHERE (a.base_sha,a.custody_sha)=(decision.gm_enrollment_sha,decision.custody_sha)));
-- Internal visibility is scoped to immutable raw enrollment. No new direct
-- data grants to the reviewer or any hold/issuer principal.
DO $p$ DECLARE tab text;pred text;BEGIN
 FOR tab,pred IN SELECT * FROM (VALUES
 ('customer_strategy_manifest','(e.tenant,e.subject,e.run_key)=(customer_strategy_manifest.tenant_id,customer_strategy_manifest.subject,customer_strategy_manifest.request_key)'),
 ('customer_strategy_manifest_revoked','(e.tenant,e.subject,e.run_key)=(customer_strategy_manifest_revoked.tenant_id,customer_strategy_manifest_revoked.subject,customer_strategy_manifest_revoked.request_key)'),
 ('customer_strategy_end','(e.tenant,e.subject,e.run_key)=(customer_strategy_end.tenant_id,customer_strategy_end.subject,customer_strategy_end.request_key)'),
 ('customer_strategy_principal','e.tenant=customer_strategy_principal.tenant_id AND ((customer_strategy_principal.duty=''POLICY'' AND customer_strategy_principal.actor=e.owner_actor) OR (customer_strategy_principal.duty=''START'' AND customer_strategy_principal.actor=e.operator_actor))'),
 ('membership','e.tenant=membership.tenant_id AND membership.subject IN (e.owner_actor,e.operator_actor,e.subject,e.worker,e.config_reviewer)'),
 ('queue_grant','(e.tenant,e.subject)=(queue_grant.tenant_id,queue_grant.subject)'),
 ('queue_job','(e.tenant,e.subject)=(queue_job.tenant_id,queue_job.subject) AND (queue_job.request_key=e.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=queue_job.request_key))'),
 ('customer_strategy_limit','e.tenant=customer_strategy_limit.tenant_id'),
 ('customer_strategy_run_policy','e.tenant=customer_strategy_run_policy.tenant_id'),
 ('customer_strategy_run','(e.tenant,e.subject,e.run_key)=(customer_strategy_run.tenant_id,customer_strategy_run.subject,customer_strategy_run.request_key)'),
 ('customer_strategy_run_job','(e.tenant,e.subject,e.run_key)=(customer_strategy_run_job.tenant_id,customer_strategy_run_job.subject,customer_strategy_run_job.request_key)'),
 ('customer_api_vault','e.tenant=customer_api_vault.tenant_id AND customer_api_vault.key_ref=e.gm_descriptor->>''credential_ref'' AND customer_api_vault.generation=(e.gm_descriptor->>''credential_generation'')::bigint'),
 ('managed_openai_review_binding','(e.tenant,e.subject,e.run_key,e.job)=(managed_openai_review_binding.tenant_id,managed_openai_review_binding.subject,managed_openai_review_binding.request_key,managed_openai_review_binding.job_id) AND managed_openai_review_binding.stage=''GM'''),
 ('managed_openai_review_configuration','e.tenant=managed_openai_review_configuration.tenant_id AND managed_openai_review_configuration.configuration_sha=e.gm_descriptor->>''config_sha'''),
 ('managed_openai_review_config_revoked','e.tenant=managed_openai_review_config_revoked.tenant_id AND managed_openai_review_config_revoked.configuration_sha=e.gm_descriptor->>''config_sha'''),
 ('a13_ga4_lineage','(e.tenant,e.subject)=(a13_ga4_lineage.tenant_id,a13_ga4_lineage.subject) AND EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>0=''A13_attribution_evidence'' AND x->>3=a13_ga4_lineage.job_id AND (x->>4)::bigint=a13_ga4_lineage.lease_generation)'),
 ('ga4_live_binding','(e.tenant,e.subject)=(ga4_live_binding.tenant_id,ga4_live_binding.subject)'),
 ('ga4_live_observation','(e.tenant,e.subject)=(ga4_live_observation.tenant_id,ga4_live_observation.subject)'),
 ('ga4_live_ok','(e.tenant,e.subject)=(ga4_live_ok.tenant_id,ga4_live_ok.subject)'),
 ('ga4_live_request_form','(e.tenant,e.subject)=(ga4_live_request_form.tenant_id,ga4_live_request_form.subject)'),
 ('ga4_live_setup_proof','(e.tenant,e.subject)=(ga4_live_setup_proof.tenant_id,ga4_live_setup_proof.subject)'),
 ('ga4_live_credential','(e.tenant,e.subject)=(ga4_live_credential.tenant_id,ga4_live_credential.subject)'),
 ('connector_grant','(e.tenant,e.subject)=(connector_grant.tenant_id,connector_grant.subject) AND source=''ga4_firebase''')
 ) v(t,p) LOOP
 EXECUTE format('CREATE POLICY gm_final_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''gm_openai_commit_reviewer'',''production_grant_issuer'',''gm_hold_writer'') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE %s))',tab,pred);
 IF tab IN ('customer_strategy_principal','membership','queue_grant','queue_job','customer_api_vault','managed_openai_review_configuration','ga4_live_binding','ga4_live_credential','connector_grant') THEN
 EXECUTE format('CREATE POLICY gm_final_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN (''gm_openai_commit_reviewer'',''production_grant_issuer'',''gm_hold_writer'') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE %s)) WITH CHECK(false)',tab,pred);
 END IF;
 END LOOP;
END $p$;
CREATE POLICY gm_final_reviewer_member ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') AND EXISTS(SELECT 1 FROM gm_openai_hold_review_v1.binding b JOIN gm_raw_openai_purpose_v1.enrollment e ON b.scope_sha=gm_raw_openai_purpose_v1.record_sha(e) WHERE (e.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_final_reviewer_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') AND EXISTS(SELECT 1 FROM gm_openai_hold_review_v1.binding b JOIN gm_raw_openai_purpose_v1.enrollment e ON b.scope_sha=gm_raw_openai_purpose_v1.record_sha(e) WHERE (e.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
CREATE FUNCTION gm_openai_hold_review_v1.commit_sha(c gm_openai_commitment_v1.commitment) RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('gm-openai-hold-commitment-v1',to_jsonb(c))::text,'UTF8')),'hex')
 $f$;
-- Canonical form2 check repeats exact immutable A13 source receipt and latest
-- credential under the same GA4 scope lock. Existing GM reserve additionally
-- executes original complete six-source canonical proof before money.
CREATE FUNCTION gm_openai_hold_review_v1.form2_current(a gm_raw_openai_purpose_v1.enrollment,expires bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE src jsonb;l snapshot_v1.a13_ga4_lineage%ROWTYPE;b snapshot_v1.ga4_live_binding%ROWTYPE;o snapshot_v1.ga4_live_observation%ROWTYPE;f snapshot_v1.ga4_live_request_form%ROWTYPE;p snapshot_v1.ga4_live_setup_proof%ROWTYPE;v record;cg snapshot_v1.connector_grant%ROWTYPE;
BEGIN
 SELECT x INTO src FROM jsonb_array_elements(a.sources) x WHERE x->>0='A13_attribution_evidence';IF src IS NULL THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.output_sha256,x.artifact_receipt_id)=(a.tenant,a.subject,src->>3,(src->>4)::bigint,src->>5,src->>2,src->>1);
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM snapshot_v1.ga4_scope_lock(a.tenant,a.subject,l.account);
 SELECT * INTO cg FROM snapshot_v1.connector_grant x WHERE (x.tenant_id,x.subject,x.source,x.account)=(a.tenant,a.subject,'ga4_firebase',l.account) ORDER BY x.generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR cg.active IS DISTINCT FROM true OR cg.generation IS DISTINCT FROM l.grant_generation OR cg.scope IS DISTINCT FROM 'property:read:sessions' OR cg.expires_at<expires THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation)=(a.tenant,a.subject,l.account,l.grant_generation) ORDER BY x.binding_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT b.active OR b.expires_at<to_timestamp(expires) OR (b.binding_generation,b.binding_sha256) IS DISTINCT FROM (l.binding_generation,l.binding_sha256) THEN RETURN false;END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok z USING(tenant_id,subject,receipt_sha256)
 WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256,x.receipt_sha256)
 =(a.tenant,a.subject,l.account,l.grant_generation,l.binding_generation,l.binding_sha256,l.source_receipt_sha256) AND z.decision='OK';
 IF NOT FOUND OR o.as_of>extract(epoch FROM clock_timestamp()) OR o.as_of+172800<expires THEN RETURN false;END IF;
 SELECT * INTO f FROM snapshot_v1.ga4_live_request_form x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(a.tenant,a.subject,l.source_receipt_sha256);
 IF NOT FOUND OR f.form<>2 THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.ga4_live_setup_proof x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(a.tenant,a.subject,l.source_receipt_sha256);
 IF NOT FOUND OR p.observed_at>o.as_of OR p.observed_at<o.as_of-120 OR p.request_sha256 IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RETURN false;END IF;
 SELECT x.credential_generation,x.credential_sha256,x.property_id,x.stream_id,x.active,x.expires_at INTO v FROM snapshot_v1.ga4_live_credential x
 WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation)=(a.tenant,a.subject,l.account,l.grant_generation,l.binding_generation) ORDER BY x.credential_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT v.active OR v.expires_at<to_timestamp(expires) OR (v.credential_generation,v.credential_sha256,v.property_id,v.stream_id) IS DISTINCT FROM (f.credential_generation,f.credential_sha256,b.property_id,b.stream_id) THEN RETURN false;END IF;
 RETURN o.receipt_sha256 IS NOT DISTINCT FROM sha256(convert_to(jsonb_build_array('ga4-stream-proven-1',a.tenant,a.subject,o.account,o.grant_generation,o.binding_generation,encode(o.binding_sha256,'hex'),b.property_id,b.stream_id,b.platform,encode(o.request_sha256,'hex'),encode(o.response_sha256,'hex'),to_char(o.day,'YYYY-MM-DD'),o.as_of,o.total,encode(f.credential_sha256,'hex'),f.credential_generation,encode(p.request_sha256,'hex'),encode(p.response_sha256,'hex'),p.observed_at,'OK')::text,'UTF8'));
END;$f$;
CREATE FUNCTION gm_openai_hold_review_v1.current(h text,expires bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;br gm_openai_hold_review_v1.binding%ROWTYPE;n bigint;
BEGIN
 IF session_user NOT IN ('gm_openai_commit_reviewer','production_grant_issuer','gm_hold_writer') OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true
 OR expires IS NULL OR expires<=extract(epoch FROM clock_timestamp()) OR NOT pg_try_advisory_xact_lock_shared(726485108::bigint) OR NOT pg_try_advisory_xact_lock_shared(726485109::bigint) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',h,true);
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;
 IF NOT FOUND OR c.expiry<expires THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.record_sha(a) IS DISTINCT FROM h OR gm_raw_openai_purpose_v1.record_approved(a) IS DISTINCT FROM true OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||a.tenant,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',a.tenant,true);PERFORM set_config('smarton.request_subject',a.subject,true);
 SELECT * INTO br FROM gm_openai_hold_review_v1.binding b WHERE b.scope_sha=h;
 IF NOT FOUND OR br.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=a.tenant AND p.active AND ((p.duty='POLICY' AND p.actor=a.owner_actor) OR (p.duty='START' AND p.actor=a.operator_actor)) ORDER BY p.duty FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=a.tenant AND m.active AND m.subject IN (a.owner_actor,a.operator_actor,a.config_reviewer,a.subject,a.worker,br.reviewer_actor) ORDER BY m.subject FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>6 THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=a.tenant AND m.subject=br.reviewer_actor AND m.member_role='artifact_reviewer_A15' AND m.active) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_grant q WHERE (q.tenant_id,q.subject)=(a.tenant,a.subject) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=a.tenant AND v.active AND v.key_ref=a.gm_descriptor->>'credential_ref' AND v.generation=(a.gm_descriptor->>'credential_generation')::bigint FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.managed_openai_review_configuration v WHERE v.tenant_id=a.tenant AND v.configuration_sha=a.gm_descriptor->>'config_sha' FOR UPDATE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 RETURN gm_raw_openai_purpose_v1.scope_matches(a) IS TRUE AND gm_openai_hold_review_v1.form2_current(a,expires) IS TRUE;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_hold_review_v1.role_exact() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_openai_commit_reviewer' AND EXISTS(SELECT 1 FROM pg_roles r WHERE rolname=session_user AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_raw_openai_purpose_v1','gm_openai_materialize_v1','gm_openai_commitment_v1','gm_openai_hold_review_v1') AND has_function_privilege(session_user,p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('gm_openai_hold_review_v1.approve(text,text,text,bigint)'),to_regprocedure('gm_openai_hold_review_v1.revoke()')))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_raw_openai_purpose_v1','gm_openai_materialize_v1','gm_openai_commitment_v1','gm_openai_hold_review_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 $f$;
CREATE FUNCTION gm_openai_hold_review_v1.approve(h text,expected text,job_body text,expires bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_hold_review_v1.binding%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;
BEGIN
 IF gm_openai_hold_review_v1.role_exact() IS DISTINCT FROM true OR job_body IS NULL OR octet_length(job_body)>16384 THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_hold_review_v1.binding x WHERE x.reviewer_login=session_user;
 IF NOT FOUND OR b.scope_sha IS DISTINCT FROM h THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',h,true);
 IF NOT pg_try_advisory_xact_lock(hashtextextended('gm_final_approval:'||h,0)) THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;
 IF NOT FOUND OR gm_openai_hold_review_v1.commit_sha(c) IS DISTINCT FROM expected OR job_body::jsonb IS DISTINCT FROM c.authority_body::jsonb->'role_job'
 OR position('"role_job":'||job_body||',"route":' IN c.authority_body)=0
 OR EXISTS(SELECT 1 FROM gm_openai_hold_review_v1.revoked x WHERE x.scope_sha=h) OR gm_openai_hold_review_v1.current(h,expires) IS DISTINCT FROM true THEN RETURN false;END IF;
 INSERT INTO gm_openai_hold_review_v1.approved VALUES(h,expected,encode(sha256(convert_to(job_body,'UTF8')),'hex'),b.reviewer_actor,expires,clock_timestamp()) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 EXCEPTION WHEN data_exception THEN RETURN false;
END;$f$;
CREATE FUNCTION gm_openai_hold_review_v1.revoke() RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_hold_review_v1.binding%ROWTYPE;BEGIN
 IF gm_openai_hold_review_v1.role_exact() IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_hold_review_v1.binding x WHERE x.reviewer_login=session_user;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',b.scope_sha,true);PERFORM pg_advisory_xact_lock(hashtextextended('gm_final_approval:'||b.scope_sha,0));
 INSERT INTO gm_openai_hold_review_v1.revoked(scope_sha) VALUES(b.scope_sha) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
CREATE FUNCTION gm_openai_hold_review_v1.valid_hold(v snapshot_v1.gm_hold_approval) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c gm_openai_commitment_v1.commitment%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;b gm_openai_hold_review_v1.approved%ROWTYPE;j jsonb;
BEGIN
 IF session_user NOT IN ('production_grant_issuer','gm_hold_writer') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',v.tenant_id,true);PERFORM set_config('smarton.gm_final_subject',v.subject,true);PERFORM set_config('smarton.gm_final_job',v.job_id,true);
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE (x.tenant,x.subject,x.job,x.generation)=(v.tenant_id,v.subject,v.job_id,v.generation);
 IF NOT FOUND OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm_final_approval:'||c.scope_sha,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',c.scope_sha,true);
 SELECT * INTO b FROM gm_openai_hold_review_v1.approved x WHERE x.scope_sha=c.scope_sha;
 IF NOT FOUND OR b.commit_sha IS DISTINCT FROM gm_openai_hold_review_v1.commit_sha(c) OR b.expiry<v.lease_until OR EXISTS(SELECT 1 FROM gm_openai_hold_review_v1.revoked x WHERE x.scope_sha=c.scope_sha)
 OR gm_openai_hold_review_v1.current(c.scope_sha,b.expiry) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 j:=c.authority_body::jsonb;
 RETURN (v.worker_actor,v.scope_id,v.scope_generation,v.seal_sha,v.source_tuple_sha,v.job_sha,v.authority_sha,v.reservation_id,v.amount,v.period_start,v.model,v.config_sha,v.credential_ref,v.grant_expiry,v.reservation_expiry,v.lease_until,v.provider_owner_ceiling_microusd)
 IS NOT DISTINCT FROM (c.worker,j->>'scope_grant_id',(j->>'scope_generation')::bigint,c.seal_sha,c.source_tuple_sha,b.role_job_sha,c.authority_sha,j->>'reservation_id',(j->>'reserved_microusd')::bigint/10000,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,j->>'model',a.gm_descriptor->>'config_sha',a.gm_descriptor->>'credential_ref',(j->>'grant_expires_at')::bigint,(j->>'reservation_expires_at')::bigint,(j->>'lease_until')::bigint,(a.gm_descriptor->>'cap_micro')::bigint)
 AND (j->>'reserved_microusd')::bigint%10000=0 AND v.provider_owner_ceiling_microusd<=v.amount*10000 AND v.grant_expiry<=b.expiry AND v.reservation_expiry<=b.expiry;
END;$f$;
-- Preserve legacy/DeepSeek behavior; mapped OpenAI still defaults to deny
-- unless exact independent durable commitment approval + current source.
CREATE OR REPLACE FUNCTION snapshot_v1.gm_managed_openai_hold_stopped() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE model_value text;v snapshot_v1.gm_hold_approval%ROWTYPE;
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z WHERE (z.tenant_id,z.subject,z.job_key,z.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'GM'))
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN RETURN NEW;END IF;
 IF TG_RELID='snapshot_v1.gm_hold_approval'::regclass THEN v:=NEW;model_value:=NEW.model;
 ELSE SELECT * INTO v FROM snapshot_v1.gm_hold_approval a WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation);model_value:=v.model;END IF;
 IF model_value='deepseek-flash' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id) AND m.envelope->'GM'->>'provider'='openai') THEN RETURN NEW;END IF;
 IF gm_openai_hold_review_v1.valid_hold(v) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed OpenAI GM hold awaits exact approved commitment' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE FUNCTION gm_openai_hold_review_v1.reserve_current(t text,s text,j text,g bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v snapshot_v1.gm_hold_approval%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.gm_final_subject',s,true);PERFORM set_config('smarton.gm_final_job',j,true);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z WHERE (z.tenant_id,z.subject,z.job_key,z.stage)=(t,s,j,'GM'))
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,j)) THEN RETURN true;END IF;
 SELECT * INTO v FROM snapshot_v1.gm_hold_approval a WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,g) FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 IF v.model='deepseek-flash' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(t,s,j) AND m.envelope->'GM'->>'provider'='openai')
 AND NOT EXISTS(SELECT 1 FROM gm_openai_commitment_v1.commitment c WHERE (c.tenant,c.subject,c.job)=(t,s,j)) THEN RETURN true;END IF;
 RETURN gm_openai_hold_review_v1.valid_hold(v) IS TRUE;
EXCEPTION WHEN lock_not_available OR deadlock_detected THEN RETURN false;END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.reserve_gm_operating(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,seal_value text,source_value text,authority_value text)
 RETURNS TABLE(decision text,reservation_state text) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.gm_hold_approval%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;x snapshot_v1.queue_grant%ROWTYPE;
 v_active boolean; v_ref text; v_cap bigint; b snapshot_v1.budget%ROWTYPE; allocated bigint; seen boolean; result record; proof record; latest record;
 BEGIN
 IF session_user<>'gm_hold_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS NULL OR scope_id IS NULL OR scope_gen IS NULL
 OR job_sha IS NULL OR seal_value IS NULL OR source_value IS NULL OR authority_value IS NULL OR NOT snapshot_v1.recovery_is_open()
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true); PERFORM set_config('smarton.gm_worker',w,true); PERFORM set_config('smarton.gm_subject',s,true);
 -- Match 017 vault tenant advisory lock before proof takes owner/vault locks.
 PERFORM pg_advisory_xact_lock(hashtextextended(t,172017));
 IF gm_openai_hold_review_v1.reserve_current(t,s,j,g) IS DISTINCT FROM true THEN RETURN QUERY SELECT 'stopped'::text,NULL::text;RETURN;END IF;
 SELECT * INTO a FROM snapshot_v1.gm_hold_approval h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g FOR SHARE;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.seal_sha,a.source_tuple_sha,a.authority_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,seal_value,source_value,authority_value)
 OR a.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO proof FROM snapshot_v1.gm_scoped_input_proof(t,s,j,w,scope_id,g,'PLANNED');
 IF NOT FOUND OR (proof.seal_sha256,proof.source_tuple_sha256) IS DISTINCT FROM (seal_value,source_value)
 OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,proof.expires_at)<=extract(epoch FROM clock_timestamp())
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job h WHERE h.tenant_id=t AND h.subject=s AND h.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'PLANNED' OR q.generation+1<>g OR to_timestamp(a.lease_until)>q.deadline THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant h WHERE h.tenant_id=t AND h.subject=s FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT max(allocation_minor) FILTER(WHERE tenant_id=t) INTO allocated FROM snapshot_v1.tenant_model_allocation WHERE period_start=a.period_start;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||a.reservation_id,289547));
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind='operating' AND period_start=a.period_start AND currency='USD' FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'missing_budget'::text,NULL::text; RETURN; END IF;
 IF a.model='deepseek-flash' THEN
  SELECT v.active,v.key_ref,v.monthly_cap_minor INTO v_active,v_ref,v_cap FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=t FOR SHARE;
 ELSE
  SELECT v.active,v.key_ref,v.monthly_cap_minor INTO v_active,v_ref,v_cap FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t FOR SHARE;
 END IF;
 IF NOT FOUND OR v_active IS DISTINCT FROM true OR v_ref IS DISTINCT FROM a.credential_ref OR v_cap IS NULL OR allocated IS DISTINCT FROM v_cap
 OR b.cap>v_cap OR a.amount>v_cap OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,proof.expires_at)<=extract(epoch FROM clock_timestamp())
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT EXISTS (SELECT 1 FROM snapshot_v1.gm_hold_binding h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g AND h.reservation_id=a.reservation_id) INTO seen;
 IF NOT seen AND EXISTS(SELECT 1 FROM snapshot_v1.reservation h WHERE h.tenant_id=t AND h.request_key=a.reservation_id)
 THEN RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN; END IF;
 PERFORM set_config('smarton.budget_subject',s,true);
 SELECT * INTO result FROM snapshot_v1.budget_apply(t,s,a.reservation_id,'operating',a.period_start,'USD',a.amount,'reserve',true,NULL,NULL);
 IF result.reservation_state='HELD' AND result.decision='reserved' AND NOT seen THEN
  INSERT INTO snapshot_v1.gm_hold_binding VALUES(t,s,j,g,a.reservation_id);
 ELSIF result.decision='replay' AND (NOT seen OR result.reservation_state<>'HELD') THEN
  RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN;
 END IF;
 SELECT * INTO latest FROM snapshot_v1.gm_scoped_input_proof(t,s,j,w,scope_id,g,'PLANNED');
 IF NOT FOUND OR (latest.seal_sha256,latest.source_tuple_sha256) IS DISTINCT FROM (seal_value,source_value)
 OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,latest.expires_at)<=extract(epoch FROM clock_timestamp())
 THEN RAISE EXCEPTION 'atomic GM hold authority expired'; END IF;
 RETURN QUERY SELECT result.decision,result.reservation_state;
 END;$fn$;
-- Positive held budget is not permission to start, resolve a key, or send.
CREATE POLICY gm_final_attempt_stop_scope ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner USING(session_user IN ('production_grant_issuer','role_attempt_runtime') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),''));
CREATE POLICY gm_final_stop_commitment ON gm_openai_commitment_v1.commitment FOR SELECT TO snapshot_owner USING(session_user IN ('production_grant_issuer','role_attempt_runtime') AND (tenant,subject,job)=(current_setting('smarton.run_tenant',true),current_setting('smarton.gm_final_subject',true),current_setting('smarton.gm_final_job',true)));
CREATE FUNCTION snapshot_v1.gm_managed_openai_attempt_stopped() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.gm_final_subject',NEW.subject,true);PERFORM set_config('smarton.gm_final_job',NEW.job_id,true);
 IF EXISTS(SELECT 1 FROM gm_openai_commitment_v1.commitment c WHERE (c.tenant,c.subject,c.job)=(NEW.tenant_id,NEW.subject,NEW.job_id)) OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id) AND m.envelope->'GM'->>'provider'='openai')
 THEN RAISE EXCEPTION 'managed OpenAI GM attempt/transport separately disabled' USING ERRCODE='42501';END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER zz_gm_openai_grant_stopped BEFORE INSERT ON snapshot_v1.role_attempt_grant FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_managed_openai_attempt_stopped();
CREATE TRIGGER zz_gm_openai_dispatch_stopped BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_managed_openai_attempt_stopped();
CREATE TRIGGER zz_gm_openai_deepseek_stopped BEFORE INSERT ON snapshot_v1.deepseek_presend FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_managed_openai_attempt_stopped();
REVOKE ALL ON FUNCTION snapshot_v1.gm_managed_openai_attempt_stopped() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_hold_review_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_hold_review_v1 TO gm_openai_commit_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_hold_review_v1.approve(text,text,text,bigint),gm_openai_hold_review_v1.revoke() TO gm_openai_commit_reviewer;
COMMIT;
