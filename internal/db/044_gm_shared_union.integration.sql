-- REVIEW FIXTURE ONLY: exact 043 role union + 044 GM worker with prior synthetic six history.
-- Final product must require 042 real A02/A14 independent lineage supplementary gate before adoption.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('snapshot_v1.attempt_current_row(text,text,text,text,bigint)','e44fecdaf6f54862443764d312553a5280e30215ac5144fd19c4748a8c19631f'),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','79089dc8a7b76cd957ff45438955bf55977d8bfeab7809ad4c8231d1b29b8d5f'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','21e285323c989f1c62136be9606727753ae01ae88d65118e02b8253a57cb2da8')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature)
 AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha AND pg_get_userbyid(x.proowner)='snapshot_owner')
 THEN RAISE EXCEPTION '044 prior union drift: %',p.signature; END IF;
 END LOOP;
END $pin$;
CREATE OR REPLACE FUNCTION snapshot_v1.attempt_current_row(t text,sub text,jk text,worker text,gen bigint)
 RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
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
   IF NOT r.fixture_only THEN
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
   IF NOT r.fixture_only AND p.expires_at<=clock_timestamp() THEN RETURN; END IF;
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
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.consume_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A02' THEN
   source_deadline:=snapshot_v1.a02_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='GM' THEN
   source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint,source_deadline),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.reverify_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE; source_deadline bigint;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 IF g.role='A01' THEN
   source_deadline:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A02' THEN
   source_deadline:=snapshot_v1.a02_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='A14' THEN
   source_deadline:=snapshot_v1.a14_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
   IF source_deadline IS NULL THEN RETURN; END IF;
 ELSIF g.role='GM' THEN
   source_deadline:=snapshot_v1.gm_bound_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256,g.authority_sha256,'RUNNING');
   IF source_deadline IS NULL THEN RETURN; END IF;
 END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk
   AND d.request_sha256=request_hash AND d.payload_sha256=payload_hash AND d.configuration_sha256=p.configuration_sha256)
 THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint,source_deadline),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('snapshot_v1.attempt_current_row(text,text,text,text,bigint)','2c118096c070842abf54ff1f7d0bcb663689330a70383f24131d6bb56b14f396'),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','90771624e86d6ea39997a03eff6421da30f7c99302a82a0480eaea6a5933fe8e'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','1fd9dfb7aee699323fb873cf612729b5f7bb5e1bbbee613af9a405510aff6094')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature)
 AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha AND pg_get_userbyid(x.proowner)='snapshot_owner')
 THEN RAISE EXCEPTION '044 final union drift: %',p.signature; END IF;
 END LOOP;
END $pin$;

REVOKE ALL ON FUNCTION snapshot_v1.attempt_current_row(text,text,text,text,bigint), snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text), snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text) FROM PUBLIC;
RESET ROLE;
COMMIT;
