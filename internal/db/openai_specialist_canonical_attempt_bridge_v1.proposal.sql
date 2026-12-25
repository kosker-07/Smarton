-- Exact predecessor-body bridge for the actual prospective canonical profile.
-- No production installation/approval or grant issuance. Existing five-role
-- path and all other current checks unchanged. New role is denied unless
-- independent exact source/mapped owner+queue and existing canonical checks.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $bridge$
DECLARE prior constant text:=$prior$
 DECLARE
   r snapshot_v1.role_attempt_grant%ROWTYPE;
   j snapshot_v1.queue_job%ROWTYPE;
   m snapshot_v1.membership%ROWTYPE;
   q snapshot_v1.queue_grant%ROWTYPE;
   h snapshot_v1.reservation%ROWTYPE;
   b snapshot_v1.budget%ROWTYPE;
   o snapshot_v1.outbox%ROWTYPE;
   instant numeric;
   actor_role text;
   p snapshot_v1.production_provider_approval%ROWTYPE;
   v snapshot_v1.customer_api_vault%ROWTYPE;
   dv snapshot_v1.deepseek_vault%ROWTYPE;
   da snapshot_v1.deepseek_approval%ROWTYPE;
   dc snapshot_v1.deepseek_execution_configuration%ROWTYPE;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
   SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk
    AND worker_actor=worker AND lease_generation=gen FOR SHARE;
   IF NOT FOUND OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.inputs_reviewed THEN RETURN; END IF;
   IF NOT r.fixture_only AND r.role NOT IN ('A01','A02','A13','A14','GM') THEN RETURN; END IF;
   PERFORM set_config('smarton.union_subject',sub,true);
   IF NOT r.fixture_only THEN
      SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
      IF NOT FOUND OR NOT p.active OR p.authority_sha256<>r.authority_sha256 OR p.model<>r.model OR p.expires_at<=clock_timestamp()
       OR p.approved_input_tokens>r.max_input_tokens
       OR ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million + r.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000) > least(r.reserved_microusd,p.owner_cap_microusd)
       THEN RETURN; END IF;
   END IF;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT m.active THEN RETURN; END IF;
   actor_role:=CASE WHEN r.role='A15' THEN 'artifact_reviewer_A15' ELSE 'artifact_producer_'||r.role END;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
   IF NOT FOUND OR NOT m.active OR m.member_role<>actor_role THEN RETURN; END IF;
   SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT q.active THEN RETURN; END IF;
   SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR SHARE;
   IF NOT FOUND OR j.state<>'RUNNING' OR j.generation<>gen OR j.lease_owner IS DISTINCT FROM worker
    OR floor(extract(epoch FROM j.deadline))<>r.deadline OR floor(extract(epoch FROM j.lease_until))<>r.lease_until THEN RETURN; END IF;
   IF NOT r.fixture_only AND NOT snapshot_v1.owner_model_cap_current(t) THEN RETURN; END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD'
    OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
   IF NOT FOUND OR b.held<h.amount THEN RETURN; END IF;
   IF NOT r.fixture_only AND r.model='deepseek-flash' THEN
      IF r.role NOT IN ('A01','A02','A13','A14','GM') THEN RETURN; END IF;
      SELECT * INTO dc FROM snapshot_v1.deepseek_execution_configuration WHERE tenant_id=t AND configuration_sha256=p.configuration_sha256 FOR SHARE;
      IF NOT FOUND OR NOT dc.active OR dc.expires_at<=clock_timestamp() THEN RETURN; END IF;
      SELECT * INTO da FROM snapshot_v1.deepseek_approval WHERE (tenant_id,subject,job_id,lease_generation)=(t,sub,jk,gen) FOR SHARE;
      IF NOT FOUND OR NOT da.active OR da.expires_at<=clock_timestamp() THEN RETURN; END IF;
      SELECT * INTO dv FROM snapshot_v1.deepseek_vault WHERE tenant_id=t FOR SHARE;
      IF NOT FOUND OR NOT dv.active OR dv.key_ref<>p.credential_ref
        OR h.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
        OR b.cap>dv.monthly_cap_minor OR p.owner_cap_microusd::numeric>dv.monthly_cap_minor::numeric*10000
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.tenant_model_allocation a WHERE a.tenant_id=t AND a.period_start=h.period_start AND a.allocation_minor=dv.monthly_cap_minor)
        OR da.credential_generation<>dv.generation OR da.expires_at<=clock_timestamp()
        OR p.input_rate_microusd_per_million<>300000 OR p.output_rate_microusd_per_million<>1200000
        THEN RETURN; END IF;
   ELSIF NOT r.fixture_only THEN
      SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
      IF NOT FOUND OR NOT v.active OR v.key_ref<>p.credential_ref OR v.monthly_cap_minor IS NULL
        OR h.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
        OR b.cap>v.monthly_cap_minor OR p.owner_cap_microusd::numeric>v.monthly_cap_minor::numeric*10000
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.tenant_model_allocation a WHERE a.tenant_id=t AND a.period_start=h.period_start AND a.allocation_minor=v.monthly_cap_minor)
        THEN RETURN; END IF;
   END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR o.state<>'HELD' THEN RETURN; END IF;
   instant:=extract(epoch FROM clock_timestamp());
   IF instant>=least(r.deadline,r.lease_until,r.grant_expires_at,r.reservation_expires_at,extract(epoch FROM q.expires_at))
     THEN RETURN; END IF;
   IF NOT r.fixture_only AND (p.expires_at<=clock_timestamp() OR (r.model='deepseek-flash' AND (da.expires_at<=clock_timestamp() OR dc.expires_at<=clock_timestamp()))) THEN RETURN; END IF;
   IF r.role='A01' AND NOT r.fixture_only AND
     (r.skill<>'marketing-competitor-profiling' OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2'
       OR r.skill_sha256<>'29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2'
       OR r.envelope_sha256<>'e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853'
       OR snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,r.scope_grant_id,r.scope_generation,r.role_job_sha256) IS NULL)
     THEN RETURN; END IF;
   IF r.role='A01' AND NOT r.fixture_only AND NOT EXISTS(
     SELECT 1 FROM snapshot_v1.a01_hold_approval ha JOIN snapshot_v1.a01_hold_binding hb
     USING(tenant_id,subject,job_id,generation,reservation_id)
     WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.worker_actor=worker
      AND ha.scope_id=r.scope_grant_id AND ha.scope_generation=r.scope_generation AND ha.job_sha=r.role_job_sha256
      AND ha.reservation_id=r.reservation_id AND ha.authority_sha=r.authority_sha256
      AND ha.amount::numeric*10000=r.reserved_microusd AND ha.model=r.model AND ha.credential_ref=p.credential_ref
      AND ha.config_sha=p.configuration_sha256 AND ha.grant_expiry=r.grant_expires_at
      AND ha.reservation_expiry=r.reservation_expires_at AND ha.lease_until=r.lease_until)
     THEN RETURN; END IF;
   IF r.role='A02' AND NOT r.fixture_only AND
     (r.skill<>'marketing-customer-research' OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2'
       OR r.skill_sha256<>'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0'
       OR r.envelope_sha256<>'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'
       OR snapshot_v1.a02_sources_current(t,sub,jk,worker,gen,r.scope_grant_id,r.scope_generation,r.role_job_sha256) IS NULL)
     THEN RETURN; END IF;
   IF r.role='A02' AND NOT r.fixture_only AND NOT EXISTS(
     SELECT 1 FROM snapshot_v1.a02_hold_approval ha JOIN snapshot_v1.a02_hold_binding hb
     USING(tenant_id,subject,job_id,generation,reservation_id)
     WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.worker_actor=worker
      AND ha.scope_id=r.scope_grant_id AND ha.scope_generation=r.scope_generation AND ha.job_sha=r.role_job_sha256
      AND ha.reservation_id=r.reservation_id AND ha.authority_sha=r.authority_sha256
      AND ha.amount::numeric*10000=r.reserved_microusd AND ha.model=r.model AND ha.credential_ref=p.credential_ref
      AND ha.config_sha=p.configuration_sha256 AND ha.grant_expiry=r.grant_expires_at
      AND ha.reservation_expiry=r.reservation_expires_at AND ha.lease_until=r.lease_until)
     THEN RETURN; END IF;
   IF r.role='A13' AND NOT r.fixture_only AND snapshot_v1.a13_grant_covered(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
   IF r.role='A14' AND NOT r.fixture_only AND
     (r.skill<>'marketing-analytics' OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2'
       OR r.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'
       OR r.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
       OR snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,r.scope_grant_id,r.scope_generation,r.role_job_sha256) IS NULL
       OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_hold_approval ha JOIN snapshot_v1.a14_hold_binding hb USING(tenant_id,subject,job_id,generation,reservation_id) WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.reservation_id=r.reservation_id AND ha.authority_sha=r.authority_sha256))
     THEN RETURN; END IF;
   IF r.role='GM' AND NOT r.fixture_only AND
     (r.skill<>'marketing-marketing-plan' OR r.version<>'w10-v1' OR r.route<>'gpt-primary' OR r.policy_version<>'gm-strategy-v2'
       OR r.skill_sha256<>'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30'
       OR r.envelope_sha256<>'50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca'
       OR r.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
       OR snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,r.scope_grant_id,r.scope_generation,r.role_job_sha256,r.authority_sha256,'RUNNING') IS NULL)
     THEN RETURN; END IF;
   IF r.role='GM' AND NOT r.fixture_only AND NOT EXISTS(
     SELECT 1 FROM snapshot_v1.gm_hold_approval ha JOIN snapshot_v1.gm_hold_binding hb
     USING(tenant_id,subject,job_id,generation,reservation_id)
     WHERE ha.tenant_id=t AND ha.subject=sub AND ha.job_id=jk AND ha.generation=gen AND ha.worker_actor=worker
      AND ha.scope_id=r.scope_grant_id AND ha.scope_generation=r.scope_generation AND ha.job_sha=r.role_job_sha256
      AND ha.reservation_id=r.reservation_id AND ha.authority_sha=r.authority_sha256
      AND ha.amount::numeric*10000=r.reserved_microusd AND ha.model=r.model AND ha.credential_ref=p.credential_ref
      AND ha.config_sha=p.configuration_sha256 AND ha.provider_owner_ceiling_microusd=p.owner_cap_microusd
      AND ha.grant_expiry=r.grant_expires_at AND ha.reservation_expiry=r.reservation_expires_at AND ha.lease_until=r.lease_until)
     THEN RETURN; END IF;
   RETURN NEXT r;
 END;
 $prior$;
 old_guard constant text:=$guard$   IF NOT r.fixture_only AND r.role NOT IN ('A01','A02','A13','A14','GM') THEN RETURN; END IF;$guard$;
 new_guard constant text:=$guard$   IF NOT r.fixture_only AND r.role NOT IN ('A01','A02','A13','A14','GM') THEN
      -- Explicit later eight-role path only: existing five remain byte-for-byte
      -- unchanged except this formerly unconditional denial branch.
      IF r.role NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
       OR r.model !~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR r.model LIKE 'gpt-fixture%'
       OR r.route<>'gpt-primary' OR r.policy_version<>'specialist-draft-v1'
       OR r.job_id !~ '^sp1-[a-f0-9]{48}-A(03|06|07|08|09|10|11|12)$'
       OR snapshot_v1.specialist_job_claim_source_current(t,sub,jk,r.role,worker) IS DISTINCT FROM true
       OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_binding specialist_bound
        WHERE (specialist_bound.tenant_id,specialist_bound.subject,specialist_bound.job_id,specialist_bound.role,specialist_bound.worker_actor,specialist_bound.role_job_sha)=(t,sub,jk,r.role,worker,r.role_job_sha256))
       THEN RETURN; END IF;
   END IF;$guard$;
 current_body text;prior_acl aclitem[];new_body text;
BEGIN
 SELECT p.prosrc,p.proacl INTO current_body,prior_acl FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.attempt_current_row(text,text,text,text,bigint)')
 AND pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT p.prosecdef AND p.provolatile='v'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner);
 IF NOT FOUND OR current_body IS DISTINCT FROM prior OR to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') IS NULL
 OR length(prior)-length(replace(prior,old_guard,''))<>length(old_guard)
 THEN RAISE EXCEPTION 'specialist exact current predecessor unavailable';END IF;
 new_body:=replace(prior,old_guard,new_guard);
 EXECUTE format('CREATE OR REPLACE FUNCTION snapshot_v1.attempt_current_row(t text,sub text,jk text,worker text,gen bigint) RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS %L',new_body);
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.attempt_current_row(text,text,text,text,bigint)')
    AND p.prosrc=new_body AND p.proacl IS NOT DISTINCT FROM prior_acl AND pg_get_userbyid(p.proowner)='snapshot_owner')
 THEN RAISE EXCEPTION 'specialist current bridge differs';END IF;
END $bridge$;
COMMIT;
