-- A13 runtime-current review overlay. No provider dispatch enabled, no new login or EXECUTE grants.
-- Explicit opt-in only after the A13 independent exact plan and HOLD derivation.
-- Only independently validated GA4 aggregate has source provenance; two other digests remain owner committed.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.manifest_a13_runtime_pins() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=10 AND coalesce(bool_and(encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=v.digest AND x.prosecdef=v.definer AND x.provolatile='v' AND r.rolname='snapshot_owner' AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE (a.grantee=0 OR (v.sig LIKE 'snapshot_v1.manifest_a13_%' AND a.grantee<>x.proowner)))),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a13_source_proof(text,text,text,snapshot_v1.role_attempt_grant)','452f5f46b979f3ecd1e997f3264b7ab08afc6aeb0237b455b909123523a5e89b',false),
 ('snapshot_v1.manifest_a13_plan_current(text,text,text,text,jsonb,jsonb)','9d3d61f6997bcbd0fc2aff686a92a3672d2d80a2d6dc8e966320ef5784d6b9b9',false),
 ('snapshot_v1.manifest_a13_hold_binding_fence()','0bd6e969b76e7f02506aa46e39194a10ddd65825189fe2f3247323e2c31c8430',true),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',true),
 ('snapshot_v1.a13_sources_current(text,text,text,text,bigint,text,bigint,text)','4ea1ceb1a94ff171d8ee06941d68271fbd11b16a3fb0960bdfde096e0ee58a96',false),
 ('snapshot_v1.a13_grant_covered(text,text,text,text,bigint)','d7bd9eee9764d775d5d8e0b789f456d2553952367f087c99fed3fb0279220dc7',false),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b',false),
 ('snapshot_v1.claim_preapproved_a13(text,text,text,text,text,text,text)','fc0d9ff90b6416532c5d82861b880cd652c435ef99fafafbf664e7dfe4f78287',true),
 ('snapshot_v1.customer_strategy_manifest_map_exact(text,text,text)','f1624dd10d35027a4005dec9b8011142d88469e1c8d625c47a851ed6ea1c60e2',false),
 ('snapshot_v1.customer_vault_worker_ready(text,text,text,text,text,text)','4b53faf9f24490300baa55df91640017822e40bd5e17375efb0f9f21b127a617',true)
 ) v(sig,digest,definer) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_runtime_pins() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a13_runtime_pins() THEN RAISE EXCEPTION 'manifest A13 runtime canonical pins differ';END IF;END $p$;
-- Security-definer owner-only RLS reads for the current exact stage. No caller receives schema/table/function grant.
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_principal','customer_strategy_limit'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_used','customer_strategy_manifest_revoked'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.manifest_a13_runtime_plan'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_a13_binding','customer_strategy_manifest_a13_prepared'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_runtime_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND request_key=nullif(current_setting(''smarton.manifest_a13_runtime_plan'',true),'''') AND job_id=nullif(current_setting(''smarton.manifest_a13_runtime_job'',true),''''))',tab);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof'] LOOP
 EXECUTE format('CREATE POLICY manifest_a13_runtime_form2_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''role_attempt_runtime'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND encode(receipt_sha256,''hex'')=nullif(current_setting(''smarton.manifest_a13_ga4_receipt'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a13_runtime_principal_lock ON snapshot_v1.customer_strategy_principal FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'')) WITH CHECK(false);
CREATE POLICY manifest_a13_runtime_credential_read ON snapshot_v1.ga4_live_credential FOR SELECT TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND account=nullif(current_setting('smarton.manifest_a13_ga4_account',true),'') AND grant_generation::text=nullif(current_setting('smarton.manifest_a13_ga4_grant',true),'') AND binding_generation::text=nullif(current_setting('smarton.manifest_a13_ga4_binding',true),''));
CREATE POLICY manifest_a13_runtime_credential_lock ON snapshot_v1.ga4_live_credential FOR UPDATE TO snapshot_owner USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND account=nullif(current_setting('smarton.manifest_a13_ga4_account',true),'') AND grant_generation::text=nullif(current_setting('smarton.manifest_a13_ga4_grant',true),'') AND binding_generation::text=nullif(current_setting('smarton.manifest_a13_ga4_binding',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a13_runtime_source_proof(t text,s text,j text,g snapshot_v1.role_attempt_grant) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c snapshot_v1.a13_provider_consent%ROWTYPE;o snapshot_v1.ga4_live_observation%ROWTYPE;b snapshot_v1.ga4_live_binding%ROWTYPE;
 x snapshot_v1.connector_grant%ROWTYPE;f snapshot_v1.ga4_live_request_form%ROWTYPE;p snapshot_v1.ga4_live_setup_proof%ROWTYPE;v snapshot_v1.ga4_live_credential%ROWTYPE;stop bigint;n bigint;normalized text;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR g.worker_actor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) THEN RETURN NULL;END IF;
 SELECT * INTO c FROM snapshot_v1.a13_provider_consent z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,1);
 IF NOT FOUND OR (c.worker_actor,c.scope_grant_id,c.scope_generation,c.job_sha256,c.provider) IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,'deepseek'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,1)) THEN RETURN NULL;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(jsonb_build_array('smarton-ga4-v1',t,s,c.ga4_account)::text,0)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.connector_subject',s,true);
 SELECT z.* INTO o FROM snapshot_v1.ga4_live_observation z JOIN snapshot_v1.ga4_live_ok k USING(tenant_id,subject,receipt_sha256)
 WHERE (z.tenant_id,z.subject,z.account,z.receipt_sha256)=(t,s,c.ga4_account,c.ga4_receipt_sha256) AND k.decision='OK';
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding z WHERE (z.tenant_id,z.subject,z.account,z.grant_generation,z.binding_generation,z.binding_sha256)=(t,s,o.account,o.grant_generation,o.binding_generation,o.binding_sha256) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT b.active OR (b.property_id,b.stream_id) IS DISTINCT FROM (c.ga4_property_id,c.ga4_stream_id) THEN RETURN NULL;END IF;
 SELECT * INTO x FROM snapshot_v1.connector_grant z WHERE (z.tenant_id,z.subject,z.source,z.account,z.generation)=(t,s,'ga4_firebase',o.account,o.grant_generation) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT x.active OR x.scope<>'property:read:sessions'
 OR x.generation IS DISTINCT FROM (SELECT max(z.generation) FROM snapshot_v1.connector_grant z WHERE (z.tenant_id,z.subject,z.source,z.account)=(t,s,'ga4_firebase',o.account))
 OR b.binding_generation IS DISTINCT FROM (SELECT max(z.binding_generation) FROM snapshot_v1.ga4_live_binding z WHERE (z.tenant_id,z.subject,z.account,z.grant_generation)=(t,s,o.account,o.grant_generation)) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.manifest_a13_ga4_receipt',encode(o.receipt_sha256,'hex'),true);
 PERFORM set_config('smarton.manifest_a13_ga4_account',o.account,true);
 PERFORM set_config('smarton.manifest_a13_ga4_grant',o.grant_generation::text,true);
 PERFORM set_config('smarton.manifest_a13_ga4_binding',o.binding_generation::text,true);
 SELECT * INTO f FROM snapshot_v1.ga4_live_request_form z WHERE (z.tenant_id,z.subject,z.receipt_sha256)=(t,s,o.receipt_sha256);
 IF NOT FOUND OR f.form<>2 THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.ga4_live_setup_proof z WHERE (z.tenant_id,z.subject,z.receipt_sha256)=(t,s,o.receipt_sha256);
 IF NOT FOUND OR p.observed_at>o.as_of OR p.observed_at<o.as_of-120 OR p.request_sha256 IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RETURN NULL;END IF;
 SELECT * INTO v FROM snapshot_v1.ga4_live_credential z WHERE (z.tenant_id,z.subject,z.account,z.grant_generation,z.binding_generation)=(t,s,o.account,o.grant_generation,o.binding_generation) ORDER BY z.credential_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT v.active OR (v.credential_generation,v.credential_sha256,v.property_id,v.stream_id) IS DISTINCT FROM (f.credential_generation,f.credential_sha256,b.property_id,b.stream_id) THEN RETURN NULL;END IF;
 IF o.receipt_sha256 IS DISTINCT FROM sha256(convert_to(jsonb_build_array('ga4-stream-proven-1',t,s,o.account,o.grant_generation,o.binding_generation,encode(o.binding_sha256,'hex'),b.property_id,b.stream_id,b.platform,encode(o.request_sha256,'hex'),encode(o.response_sha256,'hex'),to_char(o.day,'YYYY-MM-DD'),o.as_of,o.total,encode(f.credential_sha256,'hex'),f.credential_generation,encode(p.request_sha256,'hex'),encode(p.response_sha256,'hex'),p.observed_at,'OK')::text,'UTF8')) THEN RETURN NULL;END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));stop:=least(c.consent_until,floor(extract(epoch FROM b.expires_at))::bigint,floor(x.expires_at)::bigint,o.as_of+172800,floor(extract(epoch FROM v.expires_at))::bigint);
 IF o.as_of>n OR stop<=n THEN RETURN NULL;END IF;
 normalized:=format('{"asOf":"%s","day":"%s","provider":"GA4 Data API","quality":"observed_not_final","receiptSha":"%s","sessions":%s}',to_char(to_timestamp(o.as_of) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),to_char(o.day,'YYYY-MM-DD'),encode(o.receipt_sha256,'hex'),o.total);
 RETURN jsonb_build_object('sha',encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(o),to_jsonb(b),to_jsonb(x),to_jsonb(f),to_jsonb(p),to_jsonb(v))::text,'UTF8')),'hex'),'digest',encode(sha256(convert_to(normalized,'UTF8')),'hex'),'expires',stop);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_runtime_source_proof(text,text,text,snapshot_v1.role_attempt_grant) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a13_runtime_current(t text,s text,j text,wactor text,gen bigint,req text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE plan snapshot_v1.customer_strategy_manifest_a13_plan%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 g snapshot_v1.role_attempt_grant%ROWTYPE;current_g snapshot_v1.role_attempt_grant%ROWTYPE;pa snapshot_v1.production_provider_approval%ROWTYPE;da snapshot_v1.deepseek_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;cfg snapshot_v1.deepseek_execution_configuration%ROWTYPE;l snapshot_v1.customer_strategy_limit%ROWTYPE;w jsonb;provider jsonb;h snapshot_v1.a13_hold_approval%ROWTYPE;r snapshot_v1.reservation%ROWTYPE;o snapshot_v1.outbox%ROWTYPE;src_expiry bigint;proof jsonb;budget_row snapshot_v1.budget%ROWTYPE;job snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR wactor IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'') THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',t,true);PERFORM set_config('smarton.request_subject',s,true);
 SELECT * INTO plan FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND THEN
  RETURN NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.customer_strategy_manifest mm USING(tenant_id,subject,request_key) WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(t,s,j,'A13'));
 END IF;
 PERFORM set_config('smarton.manifest_a13_runtime_plan',plan.request_key,true);PERFORM set_config('smarton.manifest_a13_runtime_job',j,true);
 IF NOT snapshot_v1.manifest_a13_runtime_pins() OR NOT snapshot_v1.manifest_a13_runtime_seams() OR NOT snapshot_v1.recovery_is_open() OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||t,0)) THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key);
 IF NOT FOUND OR NOT snapshot_v1.customer_strategy_manifest_map_exact(t,s,plan.request_key) OR NOT snapshot_v1.customer_strategy_run_open(t,s,j)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key))
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a13_binding x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id)=(t,s,plan.request_key,j) AND ((x.gate_login='customer_strategy_manifest_a13_owner' AND x.actor=m.owner_actor) OR (x.gate_login='customer_strategy_manifest_a13_gate' AND x.actor=m.operator_actor)))<>2
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_prepared x WHERE (x.tenant_id,x.subject,x.request_key,x.job_id,x.execution_plan_sha,x.execution_plan)=(t,s,plan.request_key,j,plan.execution_plan_sha,plan.execution_plan)) THEN RETURN false;END IF;
 w:=m.envelope->'A13';g:=jsonb_populate_record(NULL::snapshot_v1.role_attempt_grant,plan.execution_plan->'grant');provider:=plan.execution_plan->'provider';
 IF (g.tenant_id,g.subject,g.job_id,g.worker_actor,g.lease_generation,g.role) IS DISTINCT FROM (t,s,j,wactor,gen,'A13'::text) OR (req IS NOT NULL AND req IS DISTINCT FROM provider->>'request_sha256') THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)) ORDER BY x.duty FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal x WHERE x.tenant_id=t AND x.active AND ((x.duty='POLICY' AND x.actor=m.owner_actor) OR (x.duty='START' AND x.actor=m.operator_actor)))<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A13')) ORDER BY x.subject FOR SHARE NOWAIT;
 IF (SELECT count(*) FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.active AND ((x.subject=m.owner_actor AND x.member_role='customer_strategy_owner') OR (x.subject=m.operator_actor AND x.member_role='customer_strategy_operator') OR (x.subject=s AND x.member_role='viewer') OR (x.subject=wactor AND x.member_role='artifact_producer_A13')))<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) ORDER BY x.stage FOR SHARE OF y NOWAIT;
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job y ON (x.tenant_id,x.subject,x.job_key)=(y.tenant_id,y.subject,y.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key) AND y.state IN ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT')) THEN RETURN false;END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=t ORDER BY x.version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>m.limit_version OR l.max_open=0 OR l.max_day=0 THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) AND x.active FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO job FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j);
 IF NOT FOUND OR g.deadline IS DISTINCT FROM floor(extract(epoch FROM job.deadline))::bigint OR NOT ((req IS NULL AND job.state='PLANNED' AND job.generation=0) OR (req IS NOT NULL AND job.state='RUNNING' AND job.generation=gen AND job.lease_owner=wactor AND job.lease_until=to_timestamp(g.lease_until))) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204)) OR NOT pg_try_advisory_xact_lock(hashtextextended(t,172017)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.deepseek_vault x WHERE x.tenant_id=t AND x.active AND x.key_ref=w->>'credential_ref' AND x.generation=(w->>'credential_generation')::bigint FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO cfg FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=t AND x.configuration_sha256=w->>'config_sha' AND x.active AND x.rate_version='deepseek-peak-2026-12-24' FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 IF greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>floor(extract(epoch FROM least(m.expires_at,l.valid_until,q.expires_at,cfg.expires_at,job.deadline)))::bigint OR least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.cap_micro)=(t,s,plan.request_key,'A13',g.reserved_microusd))
 OR coalesce((SELECT sum(x.cap_micro) FROM snapshot_v1.customer_strategy_manifest_used x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,plan.request_key)),0)>m.total_cap_micro
 OR g.reserved_microusd>(w->>'cap_micro')::bigint THEN RETURN false;END IF;
 SELECT * INTO current_g FROM snapshot_v1.role_attempt_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR current_g IS DISTINCT FROM g THEN RETURN false;END IF;
 SELECT * INTO pa FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (pa.authority_sha256,pa.model,pa.request_sha256,pa.payload_sha256,pa.configuration_sha256,pa.credential_ref,pa.approved_input_tokens,pa.input_rate_microusd_per_million,pa.output_rate_microusd_per_million,pa.owner_cap_microusd,pa.expires_at,pa.active,pa.provider) IS DISTINCT FROM (g.authority_sha256,g.model,provider->>'request_sha256',provider->>'payload_sha256',w->>'config_sha',w->>'credential_ref',g.max_input_tokens,300000::bigint,1200000::bigint,g.reserved_microusd,to_timestamp(g.lease_until),true,'deepseek'::text) THEN RETURN false;END IF;
 SELECT * INTO da FROM snapshot_v1.deepseek_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(t,s,j,gen) FOR SHARE NOWAIT;
 IF NOT FOUND OR (da.credential_generation,da.evidence_sha256,da.expires_at,da.active) IS DISTINCT FROM ((w->>'credential_generation')::bigint,ARRAY(SELECT jsonb_array_elements_text(provider->'evidence_sha256')),to_timestamp(g.lease_until),true) THEN RETURN false;END IF;
 SELECT a.* INTO h FROM snapshot_v1.a13_hold_approval a JOIN snapshot_v1.a13_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id) WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(t,s,j,gen);
 IF NOT FOUND OR (h.worker_actor,h.scope_id,h.scope_generation,h.job_sha,h.authority_sha,h.reservation_id,h.amount*10000,h.model,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
 IS DISTINCT FROM (g.worker_actor,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,g.reservation_id,g.reserved_microusd,g.model,w->>'config_sha',w->>'credential_ref',g.grant_expires_at,g.reservation_expires_at,g.lease_until) THEN RETURN false;END IF;
 IF NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||g.reservation_id,289547)) THEN RETURN false;END IF;
 SELECT * INTO r FROM snapshot_v1.reservation x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;
 IF NOT FOUND OR (r.kind,r.currency,r.period_start,r.amount) IS DISTINCT FROM ('operating'::text,'USD'::text,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,h.amount) THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.outbox x WHERE (x.tenant_id,x.request_key)=(t,g.reservation_id) FOR SHARE NOWAIT;IF NOT FOUND OR o.state<>'HELD' THEN RETURN false;END IF;
 SELECT * INTO budget_row FROM snapshot_v1.budget x WHERE (x.tenant_id,x.kind,x.period_start,x.currency)=(t,'operating',r.period_start,'USD') FOR SHARE NOWAIT;
 IF NOT FOUND OR budget_row.held<r.amount THEN RETURN false;END IF;
 -- Same canonical source verifier and lock identity; do not issue downstream consent.
 src_expiry:=snapshot_v1.a13_sources_current(t,s,j,wactor,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF src_expiry IS NULL OR greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>src_expiry THEN RETURN false;END IF;
 proof:=snapshot_v1.manifest_a13_runtime_source_proof(t,s,j,g);
 IF proof IS NULL OR proof->>'sha' IS DISTINCT FROM w->>'source_version_sha' OR (proof->>'expires')::bigint<greatest(g.lease_until,g.grant_expires_at,g.reservation_expires_at)
 OR jsonb_array_length(provider->'evidence_sha256')<>3 OR NOT (provider->'evidence_sha256' ? (proof->>'digest')) THEN RETURN false;END IF;
 RETURN snapshot_v1.a13_grant_covered(t,s,j,wactor,gen) AND snapshot_v1.customer_vault_worker_ready(t,s,j,wactor,w->>'credential_ref',w->>'config_sha');
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.manifest_a13_claim_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state='RUNNING' AND OLD.state<>'RUNNING' AND NOT snapshot_v1.manifest_a13_runtime_current(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.lease_owner,NEW.generation,NULL) THEN RAISE EXCEPTION 'manifest A13 current claim authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_claim_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a13_claim_fence BEFORE UPDATE OF state ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a13_claim_fence();
CREATE FUNCTION snapshot_v1.manifest_a13_attempt_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='role_attempt_runtime' AND NEW.state IN ('CLAIMED','PRESEND') AND NOT snapshot_v1.manifest_a13_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) THEN RAISE EXCEPTION 'manifest A13 current attempt authority changed' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_attempt_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a13_attempt_fence BEFORE INSERT OR UPDATE OF state ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a13_attempt_fence();

CREATE FUNCTION snapshot_v1.manifest_a13_runtime_seams() RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*)=4 FROM (VALUES
 ('snapshot_v1.a13_hold_binding','manifest_a13_hold_binding_fence','snapshot_v1.manifest_a13_hold_binding_fence()',7,''),
 ('snapshot_v1.production_dispatch','manifest_a13_dispatch_stopped','snapshot_v1.manifest_a13_dispatch_stopped()',7,''),
 ('snapshot_v1.queue_job','manifest_a13_claim_fence','snapshot_v1.manifest_a13_claim_fence()',19,'state'),
 ('snapshot_v1.role_attempt','manifest_a13_attempt_fence','snapshot_v1.manifest_a13_attempt_fence()',23,'state')
 ) v(rel,n,sig,typ,col)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig) AND x.tgtype=v.typ
 WHERE x.tgenabled='O' AND NOT x.tgisinternal AND x.tgnargs=0 AND x.tgqual IS NULL
 AND (CASE WHEN v.col='' THEN x.tgattr::text='' ELSE x.tgattr::text=(SELECT a.attnum::text FROM pg_attribute a WHERE a.attrelid=x.tgrelid AND a.attname=v.col) END))
 AND (SELECT count(*)=6 AND coalesce(bool_and(r.rolname='snapshot_owner' AND x.prosecdef=v.definer AND x.provolatile::text=v.volatility AND cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE a.grantee<>x.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a13_runtime_pins()',false,'s'),
 ('snapshot_v1.manifest_a13_runtime_source_proof(text,text,text,snapshot_v1.role_attempt_grant)',false,'v'),
 ('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)',false,'v'),
 ('snapshot_v1.manifest_a13_claim_fence()',true,'v'),
 ('snapshot_v1.manifest_a13_attempt_fence()',true,'v'),
 ('snapshot_v1.manifest_a13_runtime_seams()',false,'s')
 ) v(sig,definer,volatility) JOIN pg_proc x ON x.oid=to_regprocedure(v.sig) JOIN pg_roles r ON r.oid=x.proowner)
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a13_runtime_seams() FROM PUBLIC;
DO $p$ BEGIN IF NOT snapshot_v1.manifest_a13_runtime_seams() THEN RAISE EXCEPTION 'manifest A13 runtime catalog seams differ';END IF;END $p$;
COMMIT;
