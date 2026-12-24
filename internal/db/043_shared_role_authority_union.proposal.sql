-- Review-only 043 shared authority union, after exact 025..041 proposals.
-- No production GM permit/dispatch. Existing canonical A13 helper untouched.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint)','4ce68e62db2f3f290f3e6a60f7880fce29056111210d3b9f4bb003c64c5714fc'),
 ('snapshot_v1.attempt_current_row(text,text,text,text,bigint)','384a8ed127a96f4fa5104efdb8b85da58f293d691bcc0afee78ebb4a3900f19f'),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','a1ddeb0722307bcedcd60aa0b50ee58934f7620b929ae57e380f2a61a7588138'),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','95494c1903b0eaf583d896f14f028e5566154d5843b7cf5a866a6f3c88fb2747'),
 ('snapshot_v1.a01_derived_bind(text,text)','1635361abe35c38e2cefc8401c9d16eff0b6613e2abce18565348eb0f201d5ae'),
 ('snapshot_v1.a01_sources_current(text,text,text,text,bigint,text,bigint,text)','d13aa04c6f3819e30e5feadbd14c14fe6c5e2a4ce7531a29211daa5e7f5b205c'),
 ('snapshot_v1.a02_sources_current(text,text,text,text,bigint,text,bigint,text)','821a3c9e2b5db2a0ec977fb79d7fe83a24b1c45bfd241b974d8038d200865a52'),
 ('snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)','d2cc15a89445bc0624938e31f23c4ecd73a6392350e89411681f8fccd483aa6e'),
 ('snapshot_v1.gm_scoped_input_proof(text,text,text,text,text,bigint,text)','b14f2cf2b7121f1c49062f30278dd4d26ec988045aa383dc86eb81c53d053de4'),
 ('snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)','8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature)
 AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha
 AND pg_get_userbyid(x.proowner)='snapshot_owner')
 THEN RAISE EXCEPTION '043 prior helper drift: %',p.signature; END IF;
 END LOOP;
END $pin$;
-- Narrow owner-only hold proof reads. No direct role/table grants.
DO $rls$ DECLARE role_value text;tab text; extra text; BEGIN
 FOREACH role_value IN ARRAY ARRAY['a01','a02'] LOOP
  FOREACH tab IN ARRAY ARRAY[role_value||'_hold_approval',role_value||'_hold_binding'] LOOP
   extra:=CASE WHEN tab LIKE '%_approval' THEN ' AND worker_actor=nullif(current_setting(''smarton.attempt_worker'',true),'''')' ELSE '' END;
   EXECUTE format($sql$CREATE POLICY shared_attempt_bound_hold ON snapshot_v1.%I FOR SELECT TO snapshot_owner
    USING(session_user='role_attempt_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
     AND subject=nullif(current_setting('smarton.union_subject',true),'')%s)$sql$,tab,extra);
  END LOOP;
 END LOOP;
END $rls$;
CREATE OR REPLACE FUNCTION snapshot_v1.budget_apply(t text,subject_value text,k text,kind_value text,period_value date,currency_value text,
 amount_value bigint,op text,enabled boolean,digest bytea,actual_value bigint)
 RETURNS TABLE(decision text,reservation_state text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE b snapshot_v1.budget%ROWTYPE;
 r snapshot_v1.reservation%ROWTYPE;
 evidence_row snapshot_v1.budget_receipt%ROWTYPE;
 s text;
 d text;
 BEGIN
   IF NOT ((session_user='budget_runtime' AND op IN ('reserve','unknown'))
      OR (session_user IN ('a01_hold_writer','a14_hold_writer','gm_hold_writer','a02_hold_writer') AND op='reserve' AND kind_value='operating' AND currency_value='USD')
      OR (session_user='budget_receipt_issuer' AND op='receipt')
      OR (session_user='budget_reconciler' AND op='settle'))
      OR t IS NULL OR length(t)>256 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
      OR subject_value IS NULL OR length(subject_value)>256 OR subject_value IS DISTINCT FROM nullif(current_setting('smarton.budget_subject',true),'')
      OR k IS NULL OR k !~ '^[A-Za-z0-9_-]{1,96}$' OR kind_value IS NULL OR kind_value NOT IN ('operating','ads')
      OR period_value IS NULL OR currency_value IS NULL OR currency_value !~ '^[A-Z]{3}$'
      OR amount_value IS NULL OR amount_value<=0 OR op IS NULL
      OR (op='receipt' AND (digest IS NULL OR octet_length(digest)<>32 OR actual_value IS NULL OR actual_value<0))
      OR (op<>'receipt' AND (digest IS NOT NULL OR actual_value IS NOT NULL))
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN; END IF;
   IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=subject_value AND m.active)
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN; END IF;
   -- Serialize same request across budgets, then serialize the budget row.
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,289547));
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=kind_value
       AND period_start=period_value AND currency=currency_value FOR UPDATE;
   IF NOT FOUND THEN d:='missing_budget';
   -- Membership may change while waiting for a competing budget transaction.
   ELSIF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=subject_value AND m.active)
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN;
   ELSE
     SELECT * INTO r FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=k;
     IF FOUND THEN
       SELECT state INTO s FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=k;
       IF s IS NULL THEN RAISE EXCEPTION 'budget state integrity'; END IF;
       IF (r.kind,r.period_start,r.currency,r.amount) IS DISTINCT FROM (kind_value,period_value,currency_value,amount_value)
       THEN d:='conflict';s:=NULL;
       ELSIF op='reserve' THEN
         IF enabled IS DISTINCT FROM true THEN d:='stopped';s:=NULL;
         ELSIF kind_value='ads' THEN d:='approval_required';s:=NULL;
         ELSE d:='replay'; END IF;
       ELSIF op='unknown' THEN
         IF s='HELD' THEN
           UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' WHERE tenant_id=t AND request_key=k;
           d:='marked';s:='UNKNOWN_EXTERNAL';
         ELSIF s='UNKNOWN_EXTERNAL' THEN d:='replay';
         ELSE d:='conflict';s:=NULL; END IF;
       ELSIF op='receipt' THEN
         IF s='UNKNOWN_EXTERNAL' THEN d:='unknown_blocked';s:=NULL;
         ELSIF kind_value<>'operating' THEN d:='approval_required';s:=NULL;
         ELSIF actual_value>r.amount THEN d:='over_quote';s:=NULL;
         ELSE
           SELECT * INTO evidence_row FROM snapshot_v1.budget_receipt WHERE tenant_id=t AND request_key=k;
           IF FOUND THEN
             IF (evidence_row.receipt_digest,evidence_row.actual)=(digest,actual_value) THEN d:='replay';
             ELSE d:='receipt_conflict';s:=NULL; END IF;
           ELSIF s<>'HELD' THEN d:='conflict';s:=NULL;
           ELSE
             INSERT INTO snapshot_v1.budget_receipt(tenant_id,request_key,receipt_digest,actual)
                 VALUES(t,k,digest,actual_value) ON CONFLICT DO NOTHING;
             IF FOUND THEN d:='receipt_recorded'; ELSE d:='receipt_conflict';s:=NULL; END IF;
           END IF;
         END IF;
       ELSIF op='settle' THEN
         IF s='SETTLED' THEN d:='replay';
         ELSIF s='UNKNOWN_EXTERNAL' THEN d:='unknown_blocked';s:=NULL;
         ELSIF kind_value<>'operating' THEN d:='approval_required';s:=NULL;
         ELSE
           SELECT * INTO evidence_row FROM snapshot_v1.budget_receipt WHERE tenant_id=t AND request_key=k;
           IF NOT FOUND THEN d:='receipt_required';s:=NULL;
           ELSIF evidence_row.actual>r.amount OR b.held<r.amount THEN RAISE EXCEPTION 'budget evidence integrity';
           ELSE
             UPDATE snapshot_v1.budget SET settled=settled+evidence_row.actual,held=held-r.amount
                WHERE tenant_id=t AND kind=kind_value AND period_start=period_value AND currency=currency_value;
             UPDATE snapshot_v1.outbox SET state='SETTLED' WHERE tenant_id=t AND request_key=k;
             d:='settled';s:='SETTLED';
           END IF;
         END IF;
       END IF;
     ELSIF op<>'reserve' THEN d:='missing_hold';
     ELSIF enabled IS DISTINCT FROM true THEN d:='stopped';
     ELSIF amount_value>b.cap-b.settled-b.held THEN d:='limit';
     ELSIF kind_value='ads' THEN d:='approval_required';
     ELSE
       UPDATE snapshot_v1.budget SET held=held+amount_value WHERE tenant_id=t AND kind=kind_value
            AND period_start=period_value AND currency=currency_value;
       INSERT INTO snapshot_v1.reservation(tenant_id,request_key,kind,period_start,currency,amount)
          VALUES(t,k,kind_value,period_value,currency_value,amount_value);
       INSERT INTO snapshot_v1.outbox(tenant_id,request_key) VALUES(t,k);
       d:='reserved';s:='HELD';
     END IF;
   END IF;
   INSERT INTO snapshot_v1.budget_audit(tenant_id,actor_digest,request_digest,operation,decision)
      VALUES(t,sha256(convert_to(subject_value,'UTF8')),sha256(convert_to(k,'UTF8')),op,d);
   RETURN QUERY SELECT d,s;
 END;
 $fn$;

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
   IF NOT r.fixture_only AND r.role NOT IN ('A01','A02','A13','A14') THEN RETURN; END IF;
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

CREATE OR REPLACE FUNCTION snapshot_v1.a01_derived_bind(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a01_derived_projector','a01_derived_approver','a01_derived_reader','a01_review_source_reader','a02_plan_reader','role_attempt_runtime','a02_promotion_writer','a02_hold_writer')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR (session_user IN ('a02_plan_reader','role_attempt_runtime','a02_promotion_writer','a02_hold_writer')
    AND (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.a02_subject',true),'')))
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND q.active AND q.expires_at>clock_timestamp();
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint),
 snapshot_v1.attempt_current_row(text,text,text,text,bigint),
 snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text),
 snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text),
 snapshot_v1.a01_derived_bind(text,text) FROM PUBLIC;
RESET ROLE;
COMMIT;
