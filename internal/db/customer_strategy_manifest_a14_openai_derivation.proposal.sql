-- Alternate OpenAI-only A14 canonical hold/current profile. Mutually exclusive with DeepSeek derivation.
-- Separate explicit opt-in: after current form2 hold bridge, atomically derive precisely owner-approved A14 attempt/provider approvals at the canonical HELD binding.
-- Not a general issuer. No new direct session-user grants, no provider send; canonical runtime rechecks source before claim and PRESEND.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.manifest_a14_derivation_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=16 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND x.proconfig IS NOT NULL AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a14_%' AND a.grantee<>x.proowner)))),false)
 FROM (VALUES
 ('snapshot_v1.a14_sources_current(text,text,text,text,bigint,text,bigint,text)','4b9fa1d142fef13adc81466aa334374261585efdd5a7828fc58f76fbc61bc098',false),
 ('snapshot_v1.a14_worker_source_rows(text,text,text,text,bigint,text,bigint,text)','7b0b52e27dbc7c02cc15280c90a9e371c472e7178c6ca2a619b341156b3be60d',false),
 ('snapshot_v1.a14_worker_ga4_current(text,text,text,text,bigint,text)','f7e1416c6436dc763a1735cee42e4cbca04bf99a3b92e3b0c6b250cb59c3b1ff',false),
 ('snapshot_v1.reserve_a14_operating(text,text,text,text,bigint,text,bigint,text)','295b3788de15613d584d44b1198fc09cb75855d0443f8860332bbc215be0c21e',true),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false),
 ('snapshot_v1.claim_preapproved_a14(text,text,text,text,text,text,text)','47b2b876cd647123599cb37ade8be8ab5d83056db1697ee31620b98ae7567219',true),
 ('snapshot_v1.a14_require_bound_hold()','c52962247b7e66d0699dfe7175af7a5a2bf5800e94d2ba1ce8f7123c65d77db2',true),
 ('snapshot_v1.a14_require_bound_provider()','c60225f3cf5d5ccfdac9eabfb3b90126849a65d1fda4dbeac2a1824fe630101d',true),
 ('snapshot_v1.customer_vault_a14_ready(text,text,text,text,text,text)','18f0e4443fb803ac0c7b0b206533bff63f04bbfd97fdc92badf07f09a348505c',true),
 ('snapshot_v1.manifest_a14_hold_binding_fence()','970f1e09c4eb51e1f90ae69ac40d0e7c99772e315aee9252396412e87caabb3d',true),
 ('snapshot_v1.manifest_a14_latest_ga4_fence()','3cdbad85d77f4f048f330eb4d2e338515517a26eece84c9a5f52cb139a5220c6',true),
 ('snapshot_v1.manifest_a14_dispatch_stopped()','9007bceab3a21665980da5bcb09a20e80182f48d62d932c3014011b82483ea49',true)
,
 ('snapshot_v1.manifest_a14_openai_config(text,text,text,text,jsonb,snapshot_v1.role_attempt_grant)','e1b81466a57caf6fc4f3de657fa0cf817202937fe1601c5671257a586394c46e',false),
 ('snapshot_v1.manifest_a13_openai_config_revocation_lock()','eccc70fa3347c7177505a74908d072409f6eb3227dce964ed82a98fc1debc0a1',true),
 ('snapshot_v1.manifest_a14_plan_current(text,text,text,text,jsonb,jsonb)','a8468255d5d3bbb197d639eade44dcfe34d4f4fb9e9ebd96c40d8008ad1b8bac',false),
 ('snapshot_v1.prepare_manifest_a14(text,text,text,text,jsonb,jsonb)','2e6727190e8016c8ff1ce72edb4a1d5cc44148cc7a9700c20005fc97f08a5c7f',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_derivation_pins() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a14_derivation_pins() THEN RAISE EXCEPTION 'manifest A14 derivation canonical pins differ';END IF;END $p$;

DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['role_attempt_grant','production_provider_approval'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_derived_insert ON snapshot_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''a14_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.manifest_a14_derived_job'',true),'''') AND lease_generation=1 AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan p WHERE (p.tenant_id,p.subject,p.job_id)=(%I.tenant_id,%I.subject,%I.job_id) AND p.execution_plan->''grant''->>''role''=''A14''))',tab,tab,tab,tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_used','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.manifest_a14_runtime_plan'',true),''''))',tab);
 END LOOP;
 CREATE POLICY manifest_a14_runtime_read ON snapshot_v1.customer_strategy_manifest_a14_prepared FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND request_key=nullif(current_setting('smarton.manifest_a14_runtime_plan',true),'') AND job_id=nullif(current_setting('smarton.manifest_a14_runtime_job',true),''));
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof'] LOOP
 EXECUTE format('CREATE POLICY manifest_a14_runtime_form2_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND encode(receipt_sha256,''hex'')=nullif(current_setting(''smarton.manifest_a14_ga4_receipt'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a14_runtime_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a14_runtime_credential_read ON snapshot_v1.ga4_live_credential FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND account=nullif(current_setting('smarton.manifest_a14_ga4_account',true),'') AND grant_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_grant',true),'') AND binding_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_binding',true),''));
CREATE POLICY manifest_a14_runtime_credential_lock ON snapshot_v1.ga4_live_credential FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND account=nullif(current_setting('smarton.manifest_a14_ga4_account',true),'') AND grant_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_grant',true),'') AND binding_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_binding',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a14_derive_at_hold() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;prep snapshot_v1.customer_strategy_manifest_a14_prepared%ROWTYPE;g snapshot_v1.role_attempt_grant%ROWTYPE;w jsonb;provider jsonb;cfg jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;
BEGIN
 IF session_user<>'a14_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF NOT FOUND THEN RETURN NEW;END IF;
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() THEN RAISE EXCEPTION 'manifest A14 derivation prerequisite changed' USING ERRCODE='42501';END IF;
 -- The two pinned-scope BEFORE guards have just secured exact current plan, source seal, form2 credential and tenant policy. Existing reserve has actually written HELD, and binding is now present for canonical issuer guards.
 SELECT * INTO prep FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(plan.tenant_id,plan.subject,plan.request_key,plan.job_id,plan.execution_plan_sha,plan.execution_plan);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 derivation prepared proof missing' USING ERRCODE='42501';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(plan.tenant_id,plan.subject,plan.request_key,plan.owner_actor);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 derivation owner manifest missing' USING ERRCODE='42501';END IF;
 w:=m.envelope->'A14';g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,prep.execution_plan->'grant');provider:=prep.execution_plan->'provider';
 SELECT * INTO h FROM snapshot_v1.a14_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND OR (g.tenant_id,g.subject,g.job_id,g.lease_generation,g.role,g.model,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed) IS DISTINCT FROM (NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,'A14'::text,w->>'model',false,true,true,true)
 OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until)
 THEN RAISE EXCEPTION 'manifest A14 derivation bound hold mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(NEW.tenant_id,NEW.reservation_id) FOR SHARE;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RAISE EXCEPTION 'manifest A14 derivation current hold mismatch' USING ERRCODE='42501';END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(NEW.tenant_id,NEW.reservation_id) FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RAISE EXCEPTION 'manifest A14 derivation not HELD' USING ERRCODE='42501';END IF;
 cfg:=snapshot_v1.manifest_a14_openai_config(NEW.tenant_id,NEW.subject,m.request_key,NEW.job_id,w,g);IF cfg IS NULL THEN RAISE EXCEPTION 'manifest A14 OpenAI review changed' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.manifest_a14_derived_job',NEW.job_id,true);
 INSERT INTO snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,worker_actor,lease_generation,role,skill,version,skill_sha256,envelope_sha256,manifest_sha256,role_job_sha256,authority_sha256,policy_version,scope_grant_id,scope_generation,reservation_id,reservation_generation,reserved_microusd,model,route,idempotency_key,deadline,lease_until,grant_expires_at,reservation_expires_at,max_input_tokens,max_output_tokens,fixture_only,active,kill_switch_clear,inputs_reviewed)
 VALUES(g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role,g.skill,g.version,g.skill_sha256,g.envelope_sha256,g.manifest_sha256,g.role_job_sha256,g.authority_sha256,g.policy_version,g.scope_grant_id,g.scope_generation,g.reservation_id,g.reservation_generation,g.reserved_microusd,g.model,g.route,g.idempotency_key,g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,g.max_input_tokens,g.max_output_tokens,g.fixture_only,g.active,g.kill_switch_clear,g.inputs_reviewed);
 INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at)
 VALUES(NEW.tenant_id,NEW.subject,NEW.job_id,1,g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until));
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_derive_at_hold() FROM PUBLIC;
CREATE TRIGGER manifest_a14_derive_at_hold AFTER INSERT ON snapshot_v1.a14_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_derive_at_hold();
CREATE FUNCTION snapshot_v1.manifest_a14_runtime_form2_current(t text,s text,j text,gen bigint,rid text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE h snapshot_v1.a14_aggregate_handoff%ROWTYPE;l snapshot_v1.a13_ga4_lineage%ROWTYPE;
 b snapshot_v1.ga4_live_binding%ROWTYPE;o snapshot_v1.ga4_live_observation%ROWTYPE;
 f snapshot_v1.ga4_live_request_form%ROWTYPE;p snapshot_v1.ga4_live_setup_proof%ROWTYPE;
 v snapshot_v1.ga4_live_credential%ROWTYPE;approval snapshot_v1.a14_hold_approval%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 -- The earlier manifest_a14_hold_binding_fence and canonical reserve already proved the exact source seal,
 -- independent result consent, accepted A13 artifact and current GA4 scope/binding/grant under locks.
 SELECT * INTO approval FROM snapshot_v1.a14_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(t,s,j,gen,rid);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 hold approval missing' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a14_history_subject',s,true);PERFORM set_config('smarton.aggregate_subject',s,true);
 SELECT * INTO h FROM snapshot_v1.a14_aggregate_handoff x WHERE (x.tenant_id,x.subject,x.target_job,x.worker_actor)=(t,s,j,approval.worker_actor);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 handoff missing' USING ERRCODE='42501';END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,h.source_job,h.source_generation);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 lineage missing' USING ERRCODE='42501';END IF;
 -- This is the same exact GA4 scope lock as canonical lineage and credential insertion.
 PERFORM snapshot_v1.ga4_scope_lock(t,s,l.account);
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256)=(t,s,l.account,l.grant_generation,l.binding_generation,l.binding_sha256) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT b.active THEN RAISE EXCEPTION 'manifest A14 form2 binding missing' USING ERRCODE='42501';END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok k USING(tenant_id,subject,receipt_sha256) WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256,x.receipt_sha256)=(t,s,l.account,l.grant_generation,l.binding_generation,l.binding_sha256,l.source_receipt_sha256) AND k.decision='OK';
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 receipt missing' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.manifest_a14_ga4_receipt',encode(l.source_receipt_sha256,'hex'),true);
 PERFORM set_config('smarton.manifest_a14_ga4_account',l.account,true);
 PERFORM set_config('smarton.manifest_a14_ga4_grant',l.grant_generation::text,true);
 PERFORM set_config('smarton.manifest_a14_ga4_binding',l.binding_generation::text,true);
 SELECT * INTO f FROM snapshot_v1.ga4_live_request_form x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(t,s,l.source_receipt_sha256);
 IF NOT FOUND OR f.form<>2 THEN RAISE EXCEPTION 'manifest A14 form2 request missing' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.ga4_live_setup_proof x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(t,s,l.source_receipt_sha256);
 IF NOT FOUND OR p.observed_at>o.as_of OR p.observed_at<o.as_of-120 OR p.request_sha256 IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RAISE EXCEPTION 'manifest A14 form2 setup proof invalid' USING ERRCODE='42501';END IF;
 SELECT * INTO v FROM snapshot_v1.ga4_live_credential x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation)=(t,s,l.account,l.grant_generation,l.binding_generation) ORDER BY x.credential_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT v.active OR (v.credential_generation,v.credential_sha256,v.property_id,v.stream_id) IS DISTINCT FROM (f.credential_generation,f.credential_sha256,b.property_id,b.stream_id)
 OR v.expires_at<=clock_timestamp() OR greatest(approval.lease_until,approval.grant_expiry,approval.reservation_expiry)>floor(extract(epoch FROM v.expires_at))::bigint THEN RAISE EXCEPTION 'manifest A14 form2 credential changed' USING ERRCODE='42501';END IF;
 IF o.receipt_sha256 IS DISTINCT FROM sha256(convert_to(jsonb_build_array('ga4-stream-proven-1',t,s,o.account,o.grant_generation,o.binding_generation,encode(o.binding_sha256,'hex'),b.property_id,b.stream_id,b.platform,encode(o.request_sha256,'hex'),encode(o.response_sha256,'hex'),to_char(o.day,'YYYY-MM-DD'),o.as_of,o.total,encode(f.credential_sha256,'hex'),f.credential_generation,encode(p.request_sha256,'hex'),encode(p.response_sha256,'hex'),p.observed_at,'OK')::text,'UTF8')) THEN RAISE EXCEPTION 'manifest A14 form2 receipt proof mismatch' USING ERRCODE='42501';END IF;
  RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_runtime_form2_current(text,text,text,bigint,text) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.manifest_a14_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a14_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg jsonb;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a14_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof text;digests text[];
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A14'));
 END IF;
 PERFORM set_config('smarton.manifest_a14_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a14_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key,x.owner_actor)=(t,s,plan.request_key,plan.owner_actor);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RETURN false;END IF;
 w:=m.envelope->'A14';g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A14'::text) OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A14')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A14')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key,x.stage,y.state)=(t,s,plan.request_key,'A13','ACCEPTED')) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 cfg:=snapshot_v1.manifest_a14_openai_config(t,s,plan.request_key,j,w,g);IF cfg IS NULL THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,to_timestamp((cfg->>'expires_at')::bigint))))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A14',g.reserved_microusd)) THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,(cfg->>'input_rate_microusd_per_million')::bigint,(cfg->>'output_rate_microusd_per_million')::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'openai'::text) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen)) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a14_hold_approval a JOIN snapshot_v1.a14_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 -- Same canonical source verifier and locks with its original runtime session identity; do not reimplement canonical history/lineage/result consent.
 src_expiry:=snapshot_v1.a14_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(x.source_kind,x.receipt_id,x.digest,x.producer_id) ORDER BY x.source_kind)::text,'UTF8')),'hex'),array_agg(x.digest ORDER BY x.digest)
 INTO proof,digests FROM snapshot_v1.a14_worker_source_rows(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) x;
 IF cardinality(digests) IS DISTINCT FROM 3 OR proof IS DISTINCT FROM w->>'source_version_sha' OR digests IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_array_elements_text(provider->'evidence_sha256') x) THEN RETURN false;END IF;
 RETURN snapshot_v1.manifest_a14_runtime_form2_current(t,s,j,gen,g.reservation_id);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a14_claim_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state='RUNNING' AND OLD.state<>'RUNNING' AND NOT snapshot_v1.manifest_a14_runtime_current(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.lease_owner,NEW.generation,NULL) THEN RAISE EXCEPTION 'manifest A14 current claim authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_claim_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a14_claim_fence BEFORE UPDATE OF state ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_claim_fence();
CREATE FUNCTION snapshot_v1.manifest_a14_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a14_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A14 current attempt authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_attempt_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a14_attempt_fence BEFORE INSERT OR UPDATE OF state ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_attempt_fence();
-- Exact catalog identity, not merely trigger names: row/event/timing/target/function and enabled origin status.
CREATE FUNCTION snapshot_v1.manifest_a14_derivation_seams() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (
 SELECT count(*)=8 FROM (VALUES
 ('snapshot_v1.a14_hold_binding','manifest_a14_hold_binding_fence','snapshot_v1.manifest_a14_hold_binding_fence()',7,false),
 ('snapshot_v1.a14_hold_binding','manifest_a14_latest_ga4_fence','snapshot_v1.manifest_a14_latest_ga4_fence()',7,false),
 ('snapshot_v1.production_dispatch','manifest_a14_dispatch_stopped','snapshot_v1.manifest_a14_dispatch_stopped()',7,false),
 ('snapshot_v1.role_attempt_grant','a14_require_bound_hold','snapshot_v1.a14_require_bound_hold()',7,false),
 ('snapshot_v1.production_provider_approval','a14_require_bound_provider','snapshot_v1.a14_require_bound_provider()',7,false),
 ('snapshot_v1.a14_hold_binding','manifest_a14_derive_at_hold','snapshot_v1.manifest_a14_derive_at_hold()',5,false),
 ('snapshot_v1.queue_job','manifest_a14_claim_fence','snapshot_v1.manifest_a14_claim_fence()',19,true),
 ('snapshot_v1.role_attempt','manifest_a14_attempt_fence','snapshot_v1.manifest_a14_attempt_fence()',23,true)
 ) v(rel,n,sig,typ,has_state)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig) AND x.tgtype=v.typ
 WHERE x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0
 AND x.tgattr::text=CASE WHEN v.has_state THEN (SELECT a.attnum::text FROM pg_attribute a WHERE a.attrelid=x.tgrelid AND a.attname='state' AND NOT a.attisdropped) ELSE '' END
 ) AND (
 SELECT count(*)=7 AND coalesce(bool_and(r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a14_derivation_pins()',false,'s'),
 ('snapshot_v1.manifest_a14_derivation_seams()',false,'s'),
 ('snapshot_v1.manifest_a14_derive_at_hold()',true,'v'),
 ('snapshot_v1.manifest_a14_runtime_form2_current(text,text,text,bigint,text)',false,'v'),
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)',false,'v'),
 ('snapshot_v1.manifest_a14_claim_fence()',true,'v'),
 ('snapshot_v1.manifest_a14_attempt_fence()',true,'v')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 );
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_derivation_seams() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a14_derivation_seams() THEN RAISE EXCEPTION 'manifest A14 exact derivation seams differ';END IF;END $p$;
COMMIT;
