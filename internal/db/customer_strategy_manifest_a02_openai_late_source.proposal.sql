-- A02-only late source refinement after an actual independently accepted managed OpenAI A01.
-- Original owner manifest stays immutable. Initial marker opts in; it is never evidence.
-- This overlay permits review-only A02 prepare/hold/derive; runtime claim/send remain HOLD.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF snapshot_v1.manifest_a02_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a02_runtime_seams() IS DISTINCT FROM true OR
 (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_a02_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','a766aaaee797b3f1d64833466fdea44d2b34eb42555cfaaccc09097d82dc0de8'),
 ('snapshot_v1.manifest_a02_plan_current(text,text,text,text,jsonb,jsonb)','8b791eeecfc56f98bdfe9ae7844769925cd1474dcf2b136deb2432cee7279c5a'),
 ('snapshot_v1.manifest_a02_hold_binding_fence()','a648087d11d0d76262de89e9d341f23f28c635d28dead6be0f6ede8de8fa17bf'),
 ('snapshot_v1.manifest_a02_runtime_pins()','12ce7d976ffaec4da4c1840a34069fbb32231f75c4a1d3e05c6832246d8c598e')
 ) v(sig,digest) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(x.proowner)='snapshot_owner')<>4 THEN RAISE EXCEPTION 'exact A02 late source prerequisites differ';END IF;
END $pre$;
CREATE TABLE snapshot_v1.manifest_a02_late_source(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,descriptor_sha text NOT NULL CHECK(descriptor_sha~'^[a-f0-9]{64}$'),
 execution_plan_sha text NOT NULL CHECK(execution_plan_sha~'^[a-f0-9]{64}$'),source_sha text NOT NULL CHECK(source_sha~'^[a-f0-9]{64}$'),
 predecessor_job text NOT NULL,predecessor_generation bigint NOT NULL CHECK(predecessor_generation>0),derived_id text NOT NULL,derived_sha text NOT NULL CHECK(derived_sha~'^[a-f0-9]{64}$'),
 source_artifact_sha text NOT NULL CHECK(source_artifact_sha~'^[a-f0-9]{64}$'),review_sha text NOT NULL CHECK(review_sha~'^[a-f0-9]{64}$'),proof_sha text NOT NULL CHECK(proof_sha~'^[a-f0-9]{64}$'),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,request_key),UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_run_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,subject,derived_id) REFERENCES snapshot_v1.a01_public_derived(tenant_id,subject,derived_id)
);
CREATE TABLE snapshot_v1.manifest_a02_late_source_revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_a02_late_source(tenant_id,subject,job_id)
);
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['manifest_a02_late_source','manifest_a02_late_source_revoked'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format('CREATE POLICY late_a02_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''customer_strategy_limit_admin'',''customer_strategy_manifest_a02_gate'',''a02_hold_writer'') AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.late_a02_job'',true))',tab);
 EXECUTE format('CREATE POLICY late_a02_owner_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''customer_strategy_limit_admin'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.late_a02_job'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['manifest_broker_response_observed','manifest_broker_response_reviewed','production_usage_receipt','role_attempt','manifest_broker_unknown','production_dispatch'] LOOP
 EXECUTE format('CREATE POLICY late_a02_owner_managed_metadata ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_limit_admin'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND job_id=current_setting(''smarton.late_a02_predecessor'',true))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['a01_public_derived_consent','a01_public_derived_revoke'] LOOP
 EXECUTE format('CREATE POLICY late_a02_owner_consent_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_limit_admin'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND target_job=current_setting(''smarton.late_a02_job'',true) AND target_generation=1)',tab);
 END LOOP;
 CREATE POLICY late_a02_owner_derived_read ON snapshot_v1.a01_public_derived FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND derived_id=current_setting('smarton.late_a02_derived',true));
 CREATE POLICY late_a02_owner_typed_read ON snapshot_v1.a02_source_approval FOR SELECT TO snapshot_owner USING(session_user='customer_strategy_limit_admin' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.late_a02_job',true) AND generation=1);
 FOREACH tab IN ARRAY ARRAY['a02_source_snapshot','a02_source_revocation'] LOOP
 EXECUTE format('CREATE POLICY late_a02_owner_typed_receipt_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''customer_strategy_limit_admin'' AND tenant_id=current_setting(''smarton.run_tenant'',true) AND subject=current_setting(''smarton.request_subject'',true) AND receipt_id=current_setting(''smarton.late_a02_typed_receipt'',true))',tab);
 END LOOP;
END $p$;
CREATE FUNCTION snapshot_v1.manifest_a02_late_marker(t text,s text,k text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',t,s,k,'A02')::text,'UTF8')),'hex')
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_late_marker(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a02_effective_descriptor(t text,s text,k text,j text,base jsonb) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.manifest_a02_late_source%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime') OR base IS NULL THEN RETURN NULL;END IF;
 IF base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a02_late_marker(t,s,k) THEN RETURN base;END IF;
 -- Runtime remains deliberately unmodified/closed for deferred-source plans.
 IF session_user='role_attempt_runtime' THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.late_a02_job',j,true);
 SELECT * INTO b FROM snapshot_v1.manifest_a02_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j);
 IF NOT FOUND OR b.descriptor_sha IS DISTINCT FROM encode(sha256(convert_to(base::text,'UTF8')),'hex') OR
 EXISTS(SELECT FROM snapshot_v1.manifest_a02_late_source_revoked x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,k,j)) THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor,x.execution_plan_sha)=(t,s,k,j,b.owner_actor,b.execution_plan_sha);
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN jsonb_set(base,'{source_version_sha}',to_jsonb(b.source_sha),false);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.approve_manifest_a02_late_source(s text,k text,j text,source_sha text,derived_id text,derived_sha text,parent_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_variable
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a02_plan%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;prev snapshot_v1.queue_job%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;d snapshot_v1.a01_public_derived%ROWTYPE;c snapshot_v1.a01_public_derived_consent%ROWTYPE;
 a snapshot_v1.a02_source_approval%ROWTYPE;v snapshot_v1.a02_source_snapshot%ROWTYPE;
 ids text[];rid text;t text;base jsonb;proof_rows jsonb:='[]'::jsonb;digests text[]:=ARRAY[]::text[];seen text[]:=ARRAY[]::text[];
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR NOT snapshot_v1.recovery_is_open() OR source_sha IS NULL OR source_sha!~'^[a-f0-9]{64}$' OR derived_id IS NULL OR derived_sha IS NULL OR derived_id IS DISTINCT FROM 'a01-public-'||derived_sha OR parent_sha IS NULL OR parent_sha!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;t:=actor.tenant_id;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.late_a02_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,k,actor.actor);
 IF NOT FOUND THEN RETURN false;END IF;base:=m.envelope->'A02';
 IF base->>'provider' IS DISTINCT FROM 'openai' OR base->>'source_version_sha' IS DISTINCT FROM snapshot_v1.manifest_a02_late_marker(t,s,k) OR source_sha=base->>'source_version_sha' THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.duty='START' AND x.actor=m.operator_actor AND x.active FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer')))<>2 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,q.expires_at,m.expires_at)<=clock_timestamp() OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR EXISTS(SELECT FROM snapshot_v1.manifest_a02_late_source x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,k,'A02')) THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(t,s,k,j,actor.actor);
 IF NOT FOUND THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 IF (g.tenant_id,g.subject,g.job_id,g.role,g.model,g.lease_generation) IS DISTINCT FROM (t,s,j,'A02'::text,base->>'model',1::bigint) OR g.reserved_microusd IS NULL OR g.reserved_microusd>(base->>'cap_micro')::bigint THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation)=(t,s,j,'PLANNED',0) FOR SHARE;
 IF NOT FOUND OR job.predecessor IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(k,'A01') THEN RETURN false;END IF;
 SELECT * INTO prev FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state)=(t,s,job.predecessor,'ACCEPTED') FOR SHARE;
 IF NOT FOUND OR prev.draft_sha256 IS DISTINCT FROM parent_sha THEN RETURN false;END IF;
 PERFORM set_config('smarton.late_a02_predecessor',prev.request_key,true);PERFORM set_config('smarton.late_a02_derived',derived_id,true);
 SELECT * INTO d FROM snapshot_v1.a01_public_derived x WHERE (x.tenant_id,x.subject,x.derived_id,x.digest,x.source_job,x.source_generation,x.source_artifact_sha256)=(t,s,derived_id,derived_sha,prev.request_key,prev.generation,parent_sha);
 IF NOT FOUND OR d.source_producer IS DISTINCT FROM prev.producer THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_broker_response_observed z JOIN snapshot_v1.manifest_broker_response_reviewed rv USING(tenant_id,subject,job_id) JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id) JOIN snapshot_v1.role_attempt ra USING(tenant_id,subject,job_id) JOIN snapshot_v1.production_dispatch pd USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.generation,z.normalized_output_sha,z.worker_actor)=(t,s,prev.request_key,prev.generation,parent_sha,prev.producer)
 AND (ra.attempt_id,ra.request_sha256,ra.output_sha256,ra.raw_reply_sha256,ra.state,ra.input_tokens,ra.output_tokens,ra.cost_microusd)=(z.attempt_id,z.request_sha,z.normalized_output_sha,z.reply_sha,'REVIEW_PENDING',z.input_tokens,z.output_tokens,z.cost_microusd)
 AND (u.request_sha256,u.payload_sha256,u.configuration_sha256,u.response_id_sha256,u.response_sha256,u.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)=(z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 AND (rv.normalized_output_sha,rv.response_sha,rv.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer') AND pd.provider='openai' AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_broker_unknown n WHERE (n.tenant_id,n.subject,n.job_id)=(t,s,prev.request_key))) THEN RETURN false;END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a02_source_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(t,s,j,1);
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN false;END IF;
 FOREACH rid IN ARRAY ids LOOP
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,330202));
 PERFORM set_config('smarton.late_a02_typed_receipt',rid,true);
 SELECT * INTO a FROM snapshot_v1.a02_source_approval x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid);
 IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider) IS DISTINCT FROM (j,g.worker_actor,1::bigint,g.scope_grant_id,g.scope_generation,g.role_job_sha256,'openai'::text)
 OR a.consent_until<=extract(epoch FROM clock_timestamp()) OR a.kind=ANY(seen) OR EXISTS(SELECT FROM snapshot_v1.a02_source_revocation x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid)) THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.a02_source_snapshot x WHERE (x.tenant_id,x.subject,x.receipt_id)=(t,s,rid);
 IF NOT FOUND OR (v.kind,v.normalized_sha256) IS DISTINCT FROM (a.kind,a.normalized_sha256) THEN RETURN false;END IF;
 seen:=array_append(seen,a.kind);digests:=array_append(digests,v.normalized_sha256);
 proof_rows:=proof_rows||jsonb_build_array(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at));
 END LOOP;
 IF NOT ('adult_audience_aggregate'=ANY(seen) AND 'approved_market_priorities'=ANY(seen)) THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||derived_id||':'||j||':1',310101));
 SELECT * INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE (x.tenant_id,x.subject,x.derived_id,x.target_job,x.target_generation)=(t,s,derived_id,j,1);
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider) IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,derived_sha,'openai'::text) OR c.expires_epoch<=extract(epoch FROM clock_timestamp())
 OR EXISTS(SELECT FROM snapshot_v1.a01_public_derived_revoke x WHERE (x.tenant_id,x.subject,x.derived_id,x.target_job,x.target_generation)=(t,s,derived_id,j,1)) THEN RETURN false;END IF;
 proof_rows:=proof_rows||jsonb_build_array(jsonb_build_array(to_jsonb(c),to_jsonb(d)-'content'));digests:=array_append(digests,d.digest);
 IF source_sha IS DISTINCT FROM encode(sha256(convert_to(proof_rows::text,'UTF8')),'hex') OR
 (SELECT array_agg(x ORDER BY x) FROM unnest(digests) x) IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(p.execution_plan->'provider'->'evidence_sha256') x) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a02_late_source(tenant_id,subject,request_key,job_id,owner_actor,descriptor_sha,execution_plan_sha,source_sha,predecessor_job,predecessor_generation,derived_id,derived_sha,source_artifact_sha,review_sha,proof_sha)
 VALUES(t,s,k,j,actor.actor,encode(sha256(convert_to(base::text,'UTF8')),'hex'),p.execution_plan_sha,source_sha,prev.request_key,prev.generation,derived_id,derived_sha,parent_sha,d.review_sha256,d.proof_sha256) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text) TO customer_strategy_limit_admin;
CREATE FUNCTION snapshot_v1.revoke_manifest_a02_late_source(s text,k text,j text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE actor snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_limit_admin' OR s IS NULL OR k IS NULL OR j IS NULL THEN RETURN false;END IF;
 SELECT * INTO actor FROM snapshot_v1.customer_strategy_actor('POLICY');IF NOT FOUND THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',actor.tenant_id,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.late_a02_job',j,true);
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||actor.tenant_id,0));
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_a02_late_source x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.owner_actor)=(actor.tenant_id,s,k,j,actor.actor)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_a02_late_source_revoked(tenant_id,subject,request_key,job_id) VALUES(actor.tenant_id,s,k,j) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_manifest_a02_late_source(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_manifest_a02_late_source(text,text,text) TO customer_strategy_limit_admin;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_openai_config(t text,s text,k text,j text,w jsonb,g snapshot_v1.role_attempt_grant) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.managed_openai_a02_review_binding%ROWTYPE;r snapshot_v1.managed_openai_review_configuration%ROWTYPE;d jsonb;c jsonb;ma snapshot_v1.customer_strategy_manifest%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_manifest_a02_gate','a02_hold_writer','role_attempt_runtime')
 OR w->>'provider' IS DISTINCT FROM 'openai' OR g.model IS DISTINCT FROM w->>'model' OR g.model!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR g.model LIKE 'gpt-fixture%'
 OR (g.tenant_id,g.subject,g.job_id,g.role) IS DISTINCT FROM (t,s,j,'A02'::text)
 OR (g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.reserved_microusd IS NULL)
 OR NOT EXISTS(SELECT 1 FROM pg_trigger tr JOIN pg_proc fn ON fn.oid=tr.tgfoid WHERE tr.tgrelid='snapshot_v1.managed_openai_review_config_revoked'::regclass AND tr.tgname='manifest_a13_openai_config_revocation_lock' AND tr.tgenabled='O' AND tr.tgtype=7 AND NOT tr.tgisinternal AND tr.tgqual IS NULL AND tr.tgnargs=0 AND fn.oid=to_regprocedure('snapshot_v1.manifest_a13_openai_config_revocation_lock()') AND fn.prosecdef AND pg_get_userbyid(fn.proowner)='snapshot_owner' AND encode(sha256(convert_to(fn.prosrc,'UTF8')),'hex')='eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1')
 OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('managed-openai-config:'||t||':'||(w->>'config_sha'),0))
 THEN RETURN NULL;END IF;
 SELECT * INTO ma FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR snapshot_v1.manifest_a02_effective_descriptor(t,s,k,j,ma.envelope->'A02') IS DISTINCT FROM w OR NOT snapshot_v1.manifest_a02_runtime_pins() THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.managed_openai_a02_review_binding x
 WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.stage,x.configuration_sha,x.source_sha,x.max_input_tokens,x.max_output_tokens,x.cap_micro)
 =(t,s,k,j,'A02',w->>'config_sha',w->>'source_version_sha',g.max_input_tokens,g.max_output_tokens,g.reserved_microusd);
 IF NOT FOUND OR b.reviewer_actor IN (ma.owner_actor,ma.operator_actor,s,g.worker_actor) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.openai_a02_reviewer',b.reviewer_actor,true);
 PERFORM 1 FROM snapshot_v1.membership WHERE tenant_id=t AND subject=b.reviewer_actor AND member_role='artifact_reviewer_A15' AND active FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO r FROM snapshot_v1.managed_openai_review_configuration x WHERE (x.tenant_id,x.configuration_sha,x.reviewed_by)=(t,b.configuration_sha,b.reviewer_actor);
 IF NOT FOUND OR r.configuration_sha<>encode(sha256(convert_to(r.config_body,'UTF8')),'hex')
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked x WHERE (x.tenant_id,x.configuration_sha)=(t,b.configuration_sha)) THEN RETURN NULL;END IF;
 d:=r.config_body::jsonb;c:=d->'configuration';
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(d))<>2 OR d->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(c))<>10
 OR NOT(c ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (c->>'tenant',c->>'provider',c->>'model') IS DISTINCT FROM (t,'openai'::text,g.model)
 OR coalesce(c->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(c->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) z WHERE jsonb_typeof(c->z) IS DISTINCT FROM 'number' OR coalesce(c->>z,'')!~'^[1-9][0-9]{0,12}$')
 THEN RETURN NULL; END IF;
 IF (c->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR (c->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000
 OR g.max_input_tokens NOT BETWEEN 1 AND 100000 OR g.max_output_tokens NOT BETWEEN 1 AND 4096
 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>(c->>'context_tokens')::bigint OR g.max_output_tokens>(c->>'max_output_tokens')::bigint
 OR (c->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (c->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR ceil((g.max_input_tokens::numeric*(c->>'input_rate_microusd_per_million')::numeric+g.max_output_tokens::numeric*(c->>'output_rate_microusd_per_million')::numeric)/1000000)>g.reserved_microusd
 OR (c->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 OR (c->>'expires_at')::bigint<greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)
 OR (c->>'expires_at')::bigint<=extract(epoch FROM clock_timestamp())
 THEN RETURN NULL; END IF;
 PERFORM 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint
 AND x.monthly_cap_minor::numeric*10000>=g.reserved_microusd FOR SHARE NOWAIT;
 IF NOT FOUND THEN RETURN NULL;END IF;
 RETURN c;
EXCEPTION WHEN data_exception THEN RETURN NULL;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_plan_current(t text,s text,k text,j text,w jsonb,p jsonb) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.customer_strategy_manifest_a02_binding%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
 l snapshot_v1.customer_strategy_limit%ROWTYPE;cfg jsonb;proof jsonb;provider jsonb;stop bigint;n bigint;
BEGIN
 IF session_user<>'customer_strategy_manifest_a02_gate' OR t IS NULL OR s IS NULL OR k IS NULL OR j IS NULL OR w IS NULL OR NOT snapshot_v1.manifest_a02_plan_shape(p) OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.manifest_a02_canonical_pins() THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles rr WHERE rr.rolname=session_user AND rr.rolcanlogin AND NOT(rr.rolsuper OR rr.rolbypassrls OR rr.rolcreaterole OR rr.rolcreatedb OR rr.rolinherit OR rr.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members am WHERE am.member=rr.oid OR am.roleid=rr.oid)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace ns ON ns.oid=f.pronamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND NOT(f.oid=ANY(ARRAY[to_regprocedure('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)')::oid,to_regprocedure('snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb)')::oid])) AND has_function_privilege(session_user,f.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE ns.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))) THEN RETURN false;END IF;
 SELECT * INTO b FROM snapshot_v1.customer_strategy_manifest_a02_binding x WHERE x.gate_login=session_user;
 IF NOT FOUND OR (b.tenant_id,b.subject,b.request_key,b.job_id) IS DISTINCT FROM (t,s,k,j) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.manifest_a02_job',j,true);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR snapshot_v1.manifest_a02_effective_descriptor(t,s,k,j,m.envelope->'A02') IS DISTINCT FROM w OR NOT snapshot_v1.manifest_a02_runtime_pins() OR w->>'provider' IS DISTINCT FROM 'openai' OR coalesce(w->>'model','')!~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR w->>'model' LIKE 'gpt-fixture%'
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan o WHERE (o.tenant_id,o.subject,o.request_key,o.job_id,o.owner_actor,o.execution_plan)=(t,s,k,j,m.owner_actor,p)) OR jsonb_typeof(p)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(p))<>2
 OR jsonb_typeof(p->'grant')<>'object' OR jsonb_typeof(p->'provider')<>'object' THEN RETURN false;END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p->'grant');provider:=p->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.policy_version,g.model,g.route,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed,g.reservation_generation)
 IS DISTINCT FROM (t,s,j,1::bigint,'A02'::text,'marketing-customer-research'::text,'w10-v1'::text,'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0'::text,'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'::text,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'::text,'role-artifact-v2'::text,w->>'model','gpt-primary'::text,false,true,true,true,1::bigint)
 OR g.worker_actor IS NULL OR g.scope_grant_id IS NULL OR g.scope_generation IS NULL OR g.scope_generation<1 OR g.reservation_id IS NULL OR g.idempotency_key IS NULL
 OR g.role_job_sha256 IS NULL OR g.authority_sha256 IS NULL OR g.role_job_sha256!~'^[a-f0-9]{64}$' OR g.authority_sha256!~'^[a-f0-9]{64}$'
 OR g.reserved_microusd IS NULL OR g.reserved_microusd<10000 OR g.reserved_microusd%10000<>0 OR g.reserved_microusd>(w->>'cap_micro')::bigint
 OR g.max_input_tokens IS NULL OR g.max_output_tokens IS NULL OR g.max_input_tokens<1 OR g.max_output_tokens NOT BETWEEN 1 AND 4096 OR g.max_input_tokens::bigint+g.max_output_tokens::bigint>1048576
 OR g.max_input_tokens>100000
 OR (SELECT count(*) FROM jsonb_object_keys(provider))<>3 OR coalesce(provider->>'request_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(provider->>'payload_sha256','')!~'^[a-f0-9]{64}$' OR jsonb_typeof(provider->'evidence_sha256')<>'array' THEN RETURN false;END IF;
 -- Same independently enrolled principal/member/grant locks and common tenant policy lock as metadata admission.
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A02')) ORDER BY x.subject FOR SHARE;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=g.worker_actor AND x.member_role='artifact_producer_A02')))<>4 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||t,0));
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,k) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.job_key,x.stage)=(t,s,k,j,'A02')) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) AND x.state='PLANNED' AND x.generation=0 FOR SHARE;
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a02_openai_config(t,s,k,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state,y.request_key)=(t,s,k,'A01','ACCEPTED',job.predecessor)) THEN RETURN false;END IF;
 proof:=snapshot_v1.manifest_a02_source_proof(t,s,j,g.worker_actor,1,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha'
 OR (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(proof->'digests') x) IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=least(floor(extract(epoch FROM least(m.expires_at,q.expires_at,l.valid_until,to_timestamp((cfg->>'expires_at')::bigint),job.deadline)))::bigint,(proof->>'expires')::bigint);
 IF g.lease_until IS NULL OR g.grant_expires_at IS NULL OR g.reservation_expires_at IS NULL OR g.lease_until<=n OR g.lease_until>n+60 OR g.lease_until>least(g.grant_expires_at,g.reservation_expires_at)
 OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>stop OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=n THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_hold_binding_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_manifest%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;h snapshot_v1.a02_hold_approval%ROWTYPE;p snapshot_v1.customer_strategy_manifest_a02_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;plan_key text;queue_until timestamptz;config_until timestamptz;job_until timestamptz;cfg jsonb;
BEGIN
 IF session_user<>'a02_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 -- The immutable approved plan is the authority marker, even if a mapped row is absent.
 SELECT x.request_key INTO plan_key FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN RETURN NEW;END IF;
 IF NOT snapshot_v1.manifest_a02_canonical_pins() OR NOT snapshot_v1.manifest_a02_runtime_pins() THEN RAISE EXCEPTION 'manifest A02 hold canonical source pin mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest mm WHERE (mm.tenant_id,mm.subject,mm.request_key)=(NEW.tenant_id,NEW.subject,plan_key);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold manifest missing' USING ERRCODE='42501';END IF;
 -- Same shared policy lock as all owner revocations, version changes and manifest approval.
 IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||NEW.tenant_id,0)) THEN RAISE EXCEPTION 'manifest A02 hold policy busy' USING ERRCODE='42501';END IF;
 w:=snapshot_v1.manifest_a02_effective_descriptor(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,m.envelope->'A02');
 IF w IS NULL THEN RAISE EXCEPTION 'manifest A02 late source not current' USING ERRCODE='42501';END IF;
 -- Canonical holder already holds the vault row by reference. Explicitly lock and bind
 -- the exact generation; a same-ref rotation cannot borrow the old plan.
 PERFORM 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold credential generation changed' USING ERRCODE='42501';END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')) ORDER BY x.subject FOR SHARE NOWAIT;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;

 SELECT x.expires_at INTO queue_until FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(NEW.tenant_id,NEW.subject) AND x.active AND x.expires_at>clock_timestamp() FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold queue grant changed' USING ERRCODE='42501';END IF;
 SELECT x.deadline INTO job_until FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key,x.state,x.generation)=(NEW.tenant_id,NEW.subject,NEW.job_id,'PLANNED',0) FOR SHARE NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 hold queue job changed' USING ERRCODE='42501';END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=NEW.tenant_id ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 OR least(l.valid_until,m.expires_at)<=clock_timestamp()
 OR NOT snapshot_v1.customer_strategy_manifest_map_exact(NEW.tenant_id,NEW.subject,m.request_key)
 OR NOT snapshot_v1.customer_strategy_run_open(NEW.tenant_id,NEW.subject,NEW.job_id)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(NEW.tenant_id,NEW.subject,m.request_key,'A01','ACCEPTED'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key)
 WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key) AND y.state IN ('UNKNOWN_EXTERNAL','FAILED','RETRY_WAIT'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,m.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=NEW.tenant_id AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=NEW.subject AND x.member_role='viewer')))<>3
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault x WHERE x.tenant_id=NEW.tenant_id AND x.active AND x.generation=(w->>'credential_generation')::bigint AND x.key_ref=w->>'credential_ref')
 THEN RAISE EXCEPTION 'manifest A02 hold authority changed' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_manifest_a02_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,(SELECT o.execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a02_plan o WHERE (o.tenant_id,o.subject,o.request_key,o.job_id)=(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id)));
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A02 preparation receipt missing' USING ERRCODE='42501';END IF;
 g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,p.execution_plan->'grant');
 cfg:=snapshot_v1.manifest_a02_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'OpenAI reviewed configuration changed' USING ERRCODE='42501';END IF;
 config_until:=to_timestamp((cfg->>'expires_at')::bigint);
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,queue_until,config_until,job_until)))::bigint
 OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION 'manifest A02 hold expiry bounds changed' USING ERRCODE='42501';END IF;
 SELECT * INTO h FROM snapshot_v1.a02_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 OR h.amount*10000>(w->>'cap_micro')::bigint OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used u WHERE
 (u.tenant_id,u.subject,u.request_key,u.stage,u.cap_micro)=(NEW.tenant_id,NEW.subject,m.request_key,'A02',h.amount*10000))
 THEN RAISE EXCEPTION 'manifest A02 hold receipt mismatch' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.manifest_a02_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.manifest_a02_canonical_pins() AND count(*)=17 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee=0 OR (v.private AND a.grantee<>x.proowner) OR (v.sig IN ('snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','snapshot_v1.revoke_manifest_a02_late_source(text,text,text)') AND a.grantee NOT IN (x.proowner,to_regrole('customer_strategy_limit_admin')::oid)))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a02_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','a3823b3c8886da59f84e0e6ee89dccc1ba474915749ba7e6cbff7a828fe64add',false,'v',true),
 ('snapshot_v1.manifest_a02_canonical_pins()','9a9d00f7455d65c6dcc5fdd96534c7860363a1f42d28ca4ba2b7ef0ca6811247',false,'s',true),
 ('snapshot_v1.manifest_a02_hold_binding_fence()','9c66e7f2432020fd5ca0a9edfe58469b047d72e83aafa18d5ef8437badb9859d',true,'v',true),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad',true,'v',true),
 ('snapshot_v1.manifest_a02_plan_shape(jsonb)','cd23e19bad830286229a3b083eac8ee24f724c409472be071088c9ecf44c817c',false,'i',true),
 ('snapshot_v1.manifest_a02_plan_current(text,text,text,text,jsonb,jsonb)','2cfd177dee554c747a39346c145cb27c0559b029aed06cc6ff3623f369bff9fa',false,'v',true),
 ('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)','11019871fb76850e607d8dd2dd428a8ffcbe1b737b285bf4037f972bf1b93e95',true,'v',false),
 ('snapshot_v1.derive_manifest_a02(text,text,text,text,jsonb,jsonb)','fac5c125170811c79c232ec3cf7d1b3b6542ffb2b7307c00024cfe27ba240fb5',true,'v',false),
 ('snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb)','deafca5d08559af6e77787b133f92964eef047090743e57b195da72028d4aae7',true,'v',false),
 ('snapshot_v1.a02_require_bound_hold()','ef4e0932046dce1b5e5c50660c4b4f9977199b06374aec23fef66c3d080d0dfe',true,'v',false),
 ('snapshot_v1.a02_require_bound_provider()','56908b18b84bcc783fd564656f2778f28b258131e5269dbe00635eb2806ee2b4',true,'v',false),
 ('snapshot_v1.claim_preapproved_a02(text,text,text,text,text,text,text)','82e6a0dfd150fd846e7cd063beb6dcb54e3368cfc6f1cbba93d1872bf345082d',true,'v',false),
 ('snapshot_v1.customer_vault_a02_ready(text,text,text,text,text,text)','ba12d1a60048dc720099416ad32402a311bdda43c1082f1900c8fd970e8c3c39',true,'v',false)
,
 ('snapshot_v1.manifest_a02_late_marker(text,text,text)','4f35d7fd138123e2e0d7adda44d2167eba6aa43229808f45eac351511366e721',false,'i',true),
 ('snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)','db92d8c0ebe014809c790f915cb1057eb1cc6e2ffb0a81ab380f94386f81d5d1',false,'v',true),
 ('snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','46f9b40c3872d6ea6f7705b9f3b203b4f4fa7c1c474d178abc6b172676d82add',true,'v',false),
 ('snapshot_v1.revoke_manifest_a02_late_source(text,text,text)','ffae3ae36fd01e48c42268a15923640728ca086da711e418ff043cbea467e6cb',true,'v',false)
 ) v(sig,digest,definer,volatility,private) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
DO $post$ BEGIN IF snapshot_v1.manifest_a02_runtime_pins() IS DISTINCT FROM true OR snapshot_v1.manifest_a02_runtime_seams() IS DISTINCT FROM true THEN RAISE EXCEPTION 'late A02 pins differ';END IF;END $post$;
COMMIT;
