-- Review-only 030 A01 exact source-fenced worker. 027 + 023/024 prerequisites.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- Dedicated planned-evidence role and atomic promoter. Grant only their narrow entrypoints.
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a01_public_approval','a01_public_snapshot','a01_public_revocation'] LOOP
  EXECUTE format($q$CREATE POLICY a01_worker_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('a01_plan_reader','role_attempt_runtime','a01_promotion_writer')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY a01_plan_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='a01_plan_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a01_plan_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='a01_plan_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY a01_plan_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user='a01_plan_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_plan_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a01_plan_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),'')) WITH CHECK(false);
CREATE POLICY a01_plan_queue_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(session_user='a01_plan_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_plan_queue_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(session_user='a01_plan_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),'')) WITH CHECK(false);

CREATE FUNCTION snapshot_v1.a01_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE;
 ids text[]; rid text; k text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint;
 m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a01_plan_reader','role_attempt_runtime','a01_promotion_writer')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256
 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$'
 OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR g IS NULL OR g NOT BETWEEN 1 AND 2
 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR scope_gen IS NULL OR scope_gen<1
 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open()
 OR (session_user IN ('role_attempt_runtime','a01_promotion_writer') AND
    (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')))
 THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN NULL; END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a01_public_approval x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
   SELECT * INTO a FROM snapshot_v1.a01_public_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
    IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,'openai'::text)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=rid)
   THEN RETURN NULL; END IF;
   SELECT * INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256
   OR encode(sha256(v.content),'hex')<>a.normalized_sha256 OR a.kind=ANY(seen) THEN RETURN NULL; END IF;
   captured:=(convert_from(v.content,'UTF8')::jsonb->>'capturedAtUtcEpoch')::bigint;
   n:=floor(extract(epoch FROM clock_timestamp()));
   IF captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN NULL; END IF;
   expires:=least(expires,a.consent_until,captured+604800);seen:=array_append(seen,a.kind);
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(seen) AND 'lawful_ad_library_observations'=ANY(seen))
 OR expires<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expires;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a01_sources_current(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.a01_plan_ready(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; x snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user<>'a01_plan_reader' OR snapshot_v1.a01_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha) IS NULL THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state NOT IN ('PLANNED','RETRY_WAIT') OR q.generation+1<>g OR q.deadline<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND x.active AND x.expires_at>clock_timestamp();
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_read_planned_public(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,receipt text,k text,digest text)
 RETURNS TABLE(kind text,normalized_sha256 text,content bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE;
 BEGIN
 IF session_user<>'a01_plan_reader' OR NOT snapshot_v1.a01_plan_ready(t,s,j,w,g,scope_id,scope_gen,job_sha) THEN RETURN; END IF;
 SELECT x.* INTO a FROM snapshot_v1.a01_public_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=receipt;
 IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.kind,a.normalized_sha256) IS DISTINCT FROM
   (j,w,g,scope_id,scope_gen,job_sha,k,digest) THEN RETURN; END IF;
 SELECT x.* INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=receipt;
 IF NOT FOUND OR v.kind<>k OR v.normalized_sha256<>digest OR encode(sha256(v.content),'hex')<>digest THEN RETURN; END IF;
 RETURN QUERY SELECT v.kind,v.normalized_sha256,v.content;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a01_plan_ready(text,text,text,text,bigint,text,bigint,text),
 snapshot_v1.a01_read_planned_public(text,text,text,text,bigint,text,bigint,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a01_plan_reader,a01_promotion_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_plan_ready(text,text,text,text,bigint,text,bigint,text),
 snapshot_v1.a01_read_planned_public(text,text,text,text,bigint,text,bigint,text,text,text,text) TO a01_plan_reader;
CREATE FUNCTION snapshot_v1.customer_vault_a01_ready(t text,sub text,jk text,worker text,ref_value text,config_hash text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
  OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
  OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.owner_model_cap_current(t) THEN RETURN false; END IF;
 RETURN EXISTS(
   SELECT 1 FROM snapshot_v1.customer_api_vault v
   JOIN snapshot_v1.production_provider_approval p ON p.tenant_id=v.tenant_id AND p.credential_ref=v.key_ref
   JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(p.tenant_id,p.subject,p.job_id,p.lease_generation)
   JOIN snapshot_v1.budget b ON b.tenant_id=v.tenant_id AND b.kind='operating' AND b.currency='USD'
      AND b.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
   JOIN snapshot_v1.reservation r ON r.tenant_id=b.tenant_id AND (r.kind,r.period_start,r.currency)=(b.kind,b.period_start,b.currency) AND r.request_key=g.reservation_id
   JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(r.tenant_id,r.request_key)
   JOIN snapshot_v1.queue_grant q ON q.tenant_id=g.tenant_id AND q.subject=g.subject
   JOIN snapshot_v1.queue_job j ON j.tenant_id=g.tenant_id AND j.subject=g.subject AND j.request_key=g.job_id
   JOIN snapshot_v1.membership m ON m.tenant_id=g.tenant_id AND m.subject=g.subject
   JOIN snapshot_v1.membership w ON w.tenant_id=g.tenant_id AND w.subject=g.worker_actor
   WHERE v.tenant_id=t AND v.active AND v.monthly_cap_minor IS NOT NULL AND v.key_ref=ref_value
    AND p.subject=sub AND p.job_id=jk AND p.active AND p.configuration_sha256=config_hash AND p.expires_at>clock_timestamp()
    AND g.worker_actor=worker AND g.active AND g.kill_switch_clear AND NOT g.fixture_only AND g.authority_sha256=p.authority_sha256 AND g.model=p.model
    AND m.active AND w.active AND w.member_role='artifact_producer_A01' AND g.role='A01'
    AND j.deadline>clock_timestamp()
    AND ((j.state IN ('PLANNED','RETRY_WAIT') AND g.lease_generation=j.generation+1)
         OR (j.state='RUNNING' AND g.lease_generation=j.generation AND j.lease_owner=worker AND j.lease_until>clock_timestamp()))
    AND q.active AND q.expires_at>clock_timestamp() AND least(g.deadline,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
    AND b.cap<=v.monthly_cap_minor AND p.owner_cap_microusd::numeric<=v.monthly_cap_minor::numeric*10000
    AND o.state='HELD' AND r.amount::numeric*10000=g.reserved_microusd::numeric AND b.held>=r.amount
    AND snapshot_v1.a01_sources_current(t,sub,jk,worker,g.lease_generation,g.scope_grant_id,g.scope_generation,g.role_job_sha256) IS NOT NULL
 );
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_vault_a01_ready(text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.customer_vault_a01_ready(text,text,text,text,text,text) TO role_attempt_runtime;
CREATE FUNCTION snapshot_v1.claim_preapproved_a01(t text,sub text,jk text,worker text,scope_id text,ref_value text,config_hash text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 next_gen bigint; next_rev bigint; instant timestamptz; expiry timestamptz; source_expiry bigint;
 BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR worker !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR ref_value IS NULL OR ref_value !~ '^ref-[A-Za-z0-9_-]{1,90}$' OR config_hash IS NULL OR config_hash !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.claim_subject',sub,true);
 PERFORM set_config('smarton.claim_job',jk,true);
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 -- Lock combined owner cap before budget/membership/queue locks.
 IF NOT snapshot_v1.customer_vault_a01_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
 IF NOT FOUND OR j.state NOT IN ('PLANNED','RETRY_WAIT') OR j.generation>=2 THEN RETURN NULL; END IF;
 next_gen:=j.generation+1;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'A01' OR g.scope_grant_id<>scope_id OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-competitor-profiling' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2'
 OR g.envelope_sha256<>'e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853'
 OR g.policy_version<>'role-artifact-v2' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN NULL; END IF;
 source_expiry:=snapshot_v1.a01_sources_current(t,sub,jk,worker,next_gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF source_expiry IS NULL THEN RETURN NULL; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=next_gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model
 OR p.configuration_sha256<>config_hash OR p.credential_ref<>ref_value OR p.approved_input_tokens>g.max_input_tokens THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN NULL; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR UPDATE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.state NOT IN ('PLANNED','RETRY_WAIT') OR j.generation+1<>next_gen
 OR (j.retry_at IS NOT NULL AND j.retry_at>clock_timestamp())
 OR floor(extract(epoch FROM j.deadline))<>g.deadline
 OR (j.predecessor IS NOT NULL AND NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=sub AND z.request_key=j.predecessor AND z.state='ACCEPTED'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk) THEN RETURN NULL; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
 IF NOT FOUND OR b.held<h.amount THEN RETURN NULL; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN NULL; END IF;
 SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.customer_vault_a01_ready(t,sub,jk,worker,ref_value,config_hash) THEN RETURN NULL; END IF;
 instant:=clock_timestamp(); expiry:=to_timestamp(g.lease_until);
 -- A fixed whole-second value already present in signed authority. Never
 -- extend it, claim stale plans, or reduce required checks to a time tolerance.
 IF expiry<=instant+interval '15 seconds' OR expiry>instant+interval '60 seconds' OR expiry>j.deadline
 OR expiry>least(p.expires_at,q.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry)) THEN RETURN NULL; END IF;
 BEGIN
  UPDATE snapshot_v1.queue_job SET state='RUNNING',revision=revision+1,generation=next_gen,lease_owner=worker,
   lease_until=expiry,retry_at=NULL WHERE tenant_id=t AND subject=sub AND request_key=jk AND generation=next_gen-1
   AND state IN ('PLANNED','RETRY_WAIT') RETURNING revision INTO next_rev;
  IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,sub,jk,next_rev,'RUNNING');
  IF NOT snapshot_v1.recovery_is_open() OR expiry<=clock_timestamp()+interval '15 seconds'
  OR NOT snapshot_v1.customer_vault_a01_ready(t,sub,jk,worker,ref_value,config_hash)
  OR snapshot_v1.a01_sources_current(t,sub,jk,worker,next_gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) IS NULL
  THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN NULL;
 END;
 RETURN next_gen;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.claim_preapproved_a01(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.claim_preapproved_a01(text,text,text,text,text,text,text) TO role_attempt_runtime;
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
CREATE POLICY a01_promotion_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),'')));
CREATE POLICY a01_promotion_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject IN (nullif(current_setting('smarton.promotion_subject',true),''),nullif(current_setting('smarton.attempt_worker',true),''))) WITH CHECK(false);
DO $pol$ DECLARE tab text; col text; BEGIN
 FOREACH tab IN ARRAY ARRAY['queue_job','queue_grant','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt'] LOOP
  EXECUTE format($q$CREATE POLICY a01_promotion_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND subject=nullif(current_setting('smarton.promotion_subject',true),''))$q$,tab);
  IF tab IN ('queue_grant','role_attempt_grant','production_provider_approval') THEN
   EXECUTE format($q$CREATE POLICY a01_promotion_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
    USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
    AND subject=nullif(current_setting('smarton.promotion_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY a01_promotion_job_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='RUNNING'
 AND lease_owner=nullif(current_setting('smarton.attempt_worker',true),''))
 WITH CHECK(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING'
 AND producer=nullif(current_setting('smarton.attempt_worker',true),''));
CREATE POLICY a01_promotion_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.promotion_subject',true),'') AND state='REVIEW_PENDING');
CREATE POLICY a01_promotion_receipt_insert ON snapshot_v1.artifact_receipt FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),'') AND actor_id=nullif(current_setting('smarton.attempt_worker',true),'')
 AND actor_role='A01' AND provenance='AGENT_ARTIFACT' AND kind='A01_competitor_profile');
CREATE POLICY a01_promotion_receipt_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
 USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND job_subject=nullif(current_setting('smarton.promotion_subject',true),''));
CREATE TABLE snapshot_v1.a01_output_source(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL,
 artifact_receipt_id text NOT NULL,source_receipt_id text NOT NULL,source_sha256 text NOT NULL CHECK(source_sha256 ~ '^[a-f0-9]{64}$'),
 source_kind text NOT NULL CHECK(source_kind IN ('dated_public_source_snapshot','lawful_ad_library_observations')),
 PRIMARY KEY(tenant_id,subject,job_id,generation,source_kind),
 FOREIGN KEY(tenant_id,subject,source_receipt_id) REFERENCES snapshot_v1.a01_public_snapshot(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,artifact_receipt_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id)
);
ALTER TABLE snapshot_v1.a01_output_source ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.a01_output_source FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.a01_output_source FROM PUBLIC;
CREATE POLICY a01_output_lineage_read ON snapshot_v1.a01_output_source FOR SELECT TO snapshot_owner
 USING(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_output_lineage_insert ON snapshot_v1.a01_output_source FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_promotion_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE FUNCTION snapshot_v1.promote_a01_draft(t text,sub text,jk text,worker text,gen bigint,digest_value text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 h snapshot_v1.reservation%ROWTYPE; b snapshot_v1.budget%ROWTYPE; o snapshot_v1.outbox%ROWTYPE;
 source_expiry bigint;
 instant timestamptz; next_revision bigint; receipt_id_value text;
 BEGIN
 IF session_user<>'a01_promotion_writer' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR worker !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest_value IS NULL OR digest_value !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.promotion_subject',sub,true);
 -- Same attempt advisory lock, then lock mutable authority and queue. No external call.
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>worker OR g.role<>'A01' OR g.fixture_only OR NOT g.active OR NOT g.kill_switch_clear
 OR NOT g.inputs_reviewed OR g.skill<>'marketing-competitor-profiling' OR g.version<>'w10-v1' OR g.route<>'gpt-primary'
 OR g.skill_sha256<>'29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2'
 OR g.envelope_sha256<>'e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853'
 OR g.policy_version<>'role-artifact-v2' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590' THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>g.authority_sha256 OR p.model<>g.model THEN RETURN false; END IF;
 source_expiry:=snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256);
 IF source_expiry IS NULL THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active THEN RETURN false; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR UPDATE;
 IF NOT FOUND OR j.state<>'RUNNING' OR j.kind<>'strategy_draft' OR j.generation<>gen OR j.lease_owner IS DISTINCT FROM worker
 OR floor(extract(epoch FROM j.deadline))<>g.deadline OR floor(extract(epoch FROM j.lease_until))<>g.lease_until THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=jk;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.finished_at IS NULL OR a.lease_generation<>gen OR a.worker_actor<>worker
 OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id OR a.idempotency_key<>g.idempotency_key
 OR a.output_sha256 IS DISTINCT FROM digest_value OR a.raw_reply_sha256 IS NULL
 OR a.input_tokens IS NULL OR a.output_tokens IS NULL OR a.cost_microusd IS NULL
 OR a.input_tokens NOT BETWEEN 1 AND g.max_input_tokens OR a.output_tokens NOT BETWEEN 1 AND g.max_output_tokens
 OR a.cost_microusd NOT BETWEEN 0 AND g.reserved_microusd THEN RETURN false; END IF;
 IF p.request_sha256<>a.request_sha256 THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
 IF NOT FOUND OR b.held<h.amount THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>g.reserved_microusd::numeric THEN RETURN false; END IF;
 SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=g.reservation_id FOR SHARE;
 IF NOT FOUND OR o.state<>'HELD' THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd
 AND u.input_tokens<=x.approved_input_tokens AND u.output_tokens<=x.max_output_tokens
 AND u.cost_microusd<=least(x.quoted_ceiling_microusd,x.owner_cap_microusd,x.reserved_microusd)) THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
 AND e.lease_generation=gen AND e.worker_actor=worker AND e.stage='PRECOMMIT' AND e.state='REVIEW_PENDING'
 AND e.request_sha256=a.request_sha256 AND e.output_sha256=digest_value)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit e WHERE e.tenant_id=t AND e.subject=sub AND e.job_id=jk
 AND e.lease_generation=gen AND e.worker_actor=worker AND e.stage='FINISH' AND e.state='REVIEW_PENDING'
 AND e.request_sha256=a.request_sha256 AND e.output_sha256=digest_value) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 IF instant>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry)) THEN RETURN false; END IF;
 receipt_id_value:='draft-'||digest_value;
 -- All mutations in one subtransaction. A conflict or expired fence rolls back the queue, event and receipt.
 BEGIN
  UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',revision=revision+1,producer=worker,
   draft_sha256=digest_value,lease_owner=NULL,lease_until=NULL
   WHERE tenant_id=t AND subject=sub AND request_key=jk AND state='RUNNING' AND generation=gen AND lease_owner=worker
   RETURNING revision INTO next_revision;
  IF NOT FOUND THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
  INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,sub,jk,next_revision,'REVIEW_PENDING');
  INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
   VALUES(t,receipt_id_value,sub,jk,gen,'A01_competitor_profile',digest_value,'AGENT_ARTIFACT',worker,'A01');
  INSERT INTO snapshot_v1.a01_output_source(tenant_id,subject,job_id,generation,artifact_receipt_id,source_receipt_id,source_sha256,source_kind)
  SELECT t,sub,jk,gen,receipt_id_value,x.receipt_id,x.normalized_sha256,x.kind FROM snapshot_v1.a01_public_approval x
  WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.generation=gen;
  IF (SELECT count(*) FROM snapshot_v1.a01_output_source x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.generation=gen)<>2
    THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
  PERFORM snapshot_v1.artifact_log(t,worker,jk,receipt_id_value,'draft','registered');
  IF NOT snapshot_v1.recovery_is_open() OR snapshot_v1.a01_sources_current(t,sub,jk,worker,gen,g.scope_grant_id,g.scope_generation,g.role_job_sha256) IS NULL OR clock_timestamp()>=least(j.deadline,j.lease_until,q.expires_at,p.expires_at,to_timestamp(g.grant_expires_at),to_timestamp(g.reservation_expires_at),to_timestamp(source_expiry))
  THEN RAISE EXCEPTION 'promotion unavailable' USING ERRCODE='P0002'; END IF;
 EXCEPTION WHEN unique_violation OR no_data_found THEN RETURN false;
 END;
 RETURN true;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.promote_a01_draft(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.promote_a01_draft(text,text,text,text,bigint,text) TO a01_promotion_writer;
RESET ROLE;
COMMIT;
