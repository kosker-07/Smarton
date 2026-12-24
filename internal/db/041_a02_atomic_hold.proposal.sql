-- 041 review-only atomic A02 pre-hold admission, after exact 037.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.a02_hold_approval(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope_id text NOT NULL CHECK(scope_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),scope_generation bigint NOT NULL CHECK(scope_generation>0),
 job_sha text NOT NULL CHECK(job_sha ~ '^[a-f0-9]{64}$'),authority_sha text NOT NULL CHECK(authority_sha ~ '^[a-f0-9]{64}$'),
 reservation_id text NOT NULL CHECK(reservation_id ~ '^[A-Za-z0-9_-]{1,96}$'),amount bigint NOT NULL CHECK(amount BETWEEN 1 AND 100000000),
 period_start date NOT NULL CHECK(extract(day FROM period_start)=1),
 model text NOT NULL CHECK(model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture'),
 config_sha text NOT NULL CHECK(config_sha ~ '^[a-f0-9]{64}$'),credential_ref text NOT NULL CHECK(credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$'),
 grant_expiry bigint NOT NULL,reservation_expiry bigint NOT NULL,lease_until bigint NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id,generation), UNIQUE(tenant_id,reservation_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.a02_hold_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,generation bigint NOT NULL,
 reservation_id text NOT NULL, PRIMARY KEY(tenant_id,subject,job_id,generation),UNIQUE(tenant_id,reservation_id),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.a02_hold_approval(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,reservation_id) REFERENCES snapshot_v1.reservation(tenant_id,request_key));
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a02_hold_approval','a02_hold_binding'] LOOP
 EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
 EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
 EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 EXECUTE format($q$CREATE POLICY hold_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('a02_hold_writer','production_grant_issuer','production_provider_approver') AND tenant_id=current_setting('smarton.tenant',true))$q$,tab);
 END LOOP;
END $pol$;
CREATE POLICY hold_approve_insert ON snapshot_v1.a02_hold_approval FOR INSERT TO production_grant_issuer WITH CHECK(tenant_id=current_setting('smarton.tenant',true));
GRANT INSERT ON snapshot_v1.a02_hold_approval TO production_grant_issuer;
CREATE POLICY hold_binding_insert ON snapshot_v1.a02_hold_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='a02_hold_writer' AND tenant_id=current_setting('smarton.tenant',true));
CREATE POLICY a02_hold_owner_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner USING(session_user='a02_hold_writer');
CREATE POLICY a02_hold_owner_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner USING(session_user='a02_hold_writer') WITH CHECK(false);
CREATE POLICY a02_hold_allocation_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(session_user='a02_hold_writer');
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a02_source_approval','a02_source_snapshot','a02_source_revocation','a01_public_derived','a01_public_derived_consent','a01_public_derived_revoke','a01_output_source','a01_public_approval','a01_public_snapshot','a01_public_revocation','queue_job','queue_grant'] LOOP
  EXECUTE format($q$CREATE POLICY a02_hold_source_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('a02_hold_writer')
   AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''))$q$,tab);
  IF tab IN ('queue_job','queue_grant') THEN
   EXECUTE format($q$CREATE POLICY a02_hold_source_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
   USING(session_user IN ('a02_hold_writer')
   AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),'')) WITH CHECK(false)$q$,tab);
  END IF;
 END LOOP;
END $pol$;
CREATE POLICY a02_hold_members_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('a02_hold_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a02_hold_members_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('a02_hold_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY a02_hold_artifact_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner
 USING(session_user IN ('a02_hold_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND job_subject=nullif(current_setting('smarton.a02_subject',true),''));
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

CREATE OR REPLACE FUNCTION snapshot_v1.a02_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE; src record;
 ids text[]; rid text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint; m snapshot_v1.membership%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; derived_ids text[];
 BEGIN
 IF session_user NOT IN ('a02_plan_reader','role_attempt_runtime','a02_promotion_writer','a02_hold_writer')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open()
 OR (session_user IN ('role_attempt_runtime','a02_promotion_writer') AND
     (t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))) THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a02_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' THEN RETURN NULL; END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a02_source_approval x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,330202));
   SELECT * INTO a FROM snapshot_v1.a02_source_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
       IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,'openai'::text)
       OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=rid) THEN RETURN NULL; END IF;
   SELECT * INTO v FROM snapshot_v1.a02_source_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>v.normalized_sha256
       OR a.kind=ANY(seen) THEN RETURN NULL; END IF;
   n:=floor(extract(epoch FROM clock_timestamp()));
   IF a.kind='adult_audience_aggregate' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'periodEndUtcEpoch')::bigint;
     IF captured>n OR captured<n-2419200 OR v.period_start+604800<>captured THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2419200);
   ELSIF a.kind='approved_market_priorities' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'effectiveAtUtcEpoch')::bigint;
     IF captured>n OR captured<n-2592000 THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2592000);
   ELSE RETURN NULL; END IF;
   seen:=array_append(seen,a.kind);
 END LOOP;
 IF NOT ('adult_audience_aggregate'=ANY(seen) AND 'approved_market_priorities'=ANY(seen)) THEN RETURN NULL; END IF;
 SELECT array_agg(x.derived_id ORDER BY x.derived_id) INTO derived_ids FROM snapshot_v1.a01_public_derived_consent x
 WHERE x.tenant_id=t AND x.subject=s AND x.target_job=j AND x.target_generation=g;
 IF cardinality(derived_ids) IS DISTINCT FROM 1 THEN RETURN NULL; END IF;
 rid:=derived_ids[1];
 SELECT x.* INTO d FROM snapshot_v1.a01_public_derived x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid;
 IF NOT FOUND OR d.source_producer=w OR encode(sha256(d.content),'hex')<>d.digest THEN RETURN NULL; END IF;
 -- 031 exact independent A15 proof, current original public source consents and
 -- accepted A01 predecessor; same lineage helper and locks, not a copied alias.
 SELECT * INTO src FROM snapshot_v1.a01_accepted_public_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content OR src.review_id<>d.review_receipt_id OR src.review_sha<>d.review_sha256
 OR src.proof_id<>d.proof_receipt_id OR src.proof_sha<>d.proof_sha256 OR src.producer<>d.source_producer THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid||':'||j||':'||g,310101));
 SELECT x.* INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g;
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider)
 IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,d.digest,'openai'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_revoke x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g) THEN RETURN NULL; END IF;
 SELECT x.* INTO q FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job THEN RETURN NULL; END IF;
 expires:=least(expires,c.expires_epoch,src.expiry);
 IF expires<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expires;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a02_sources_current(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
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
REVOKE ALL ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.reserve_a02_operating(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(decision text,reservation_state text) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_hold_approval%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE; x snapshot_v1.queue_grant%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; b snapshot_v1.budget%ROWTYPE;
 total numeric; allocated bigint; source_expiry bigint; seen boolean; result record;
 BEGIN
 IF session_user<>'a02_hold_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS NULL OR scope_id IS NULL OR scope_gen IS NULL OR job_sha IS NULL OR NOT snapshot_v1.recovery_is_open()
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 source_expiry:=snapshot_v1.a02_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha);
 IF source_expiry IS NULL THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO a FROM snapshot_v1.a02_hold_approval h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha)
 OR a.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job h WHERE h.tenant_id=t AND h.subject=s AND h.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state NOT IN ('PLANNED','RETRY_WAIT') OR q.generation+1<>g OR q.deadline<=clock_timestamp()
 OR to_timestamp(a.lease_until)>q.deadline THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.queue_grant h WHERE h.tenant_id=t AND h.subject=s FOR SHARE;
 IF NOT FOUND OR NOT x.active OR x.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 -- Match existing vault allocation lock order; budget_apply remains sole budget mutation.
 PERFORM pg_advisory_xact_lock(hashtextextended(t,172017));
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=a.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t) INTO total,allocated
 FROM snapshot_v1.tenant_model_allocation WHERE period_start=a.period_start;
 IF allocated IS NULL OR allocated<=0 OR total+p.server_charge_minor>p.cap_minor THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||a.reservation_id,289547));
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind='operating' AND period_start=a.period_start AND currency='USD' FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'missing_budget'::text,NULL::text; RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.key_ref<>a.credential_ref OR v.monthly_cap_minor IS NULL OR b.cap>v.monthly_cap_minor OR b.cap>allocated
 OR a.amount>v.monthly_cap_minor OR least(a.grant_expiry,a.reservation_expiry,a.lease_until,source_expiry)<=extract(epoch FROM clock_timestamp())
 THEN RETURN QUERY SELECT 'stopped'::text,NULL::text; RETURN; END IF;
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.a02_hold_binding h WHERE h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.generation=g AND h.reservation_id=a.reservation_id) INTO seen;
 IF NOT seen AND EXISTS(SELECT 1 FROM snapshot_v1.reservation h WHERE h.tenant_id=t AND h.request_key=a.reservation_id)
 THEN RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN; END IF;
 PERFORM set_config('smarton.budget_subject',s,true);
 SELECT * INTO result FROM snapshot_v1.budget_apply(t,s,a.reservation_id,'operating',a.period_start,'USD',a.amount,'reserve',true,NULL,NULL);
 IF result.reservation_state='HELD' AND result.decision='reserved' AND NOT seen THEN
 INSERT INTO snapshot_v1.a02_hold_binding VALUES(t,s,j,g,a.reservation_id);
 ELSIF result.decision='replay' AND (NOT seen OR result.reservation_state<>'HELD') THEN
 RETURN QUERY SELECT 'conflict'::text,NULL::text; RETURN;
 END IF;
 IF least(a.grant_expiry,a.reservation_expiry,a.lease_until,source_expiry)<=extract(epoch FROM clock_timestamp())
 OR q.deadline<=clock_timestamp() OR x.expires_at<=clock_timestamp()
 OR snapshot_v1.a02_sources_current(t,s,j,w,g,scope_id,scope_gen,job_sha) IS NULL THEN RAISE EXCEPTION 'atomic hold authority expired'; END IF;
 RETURN QUERY SELECT result.decision,result.reservation_state;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.reserve_a02_operating(text,text,text,text,bigint,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a02_hold_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.reserve_a02_operating(text,text,text,text,bigint,text,bigint,text) TO a02_hold_writer;

-- The existing generic operating hold remains available for other roles, but
-- cannot be adopted by a NEW production A02 grant without this bound receipt.
CREATE FUNCTION snapshot_v1.a02_require_bound_hold() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_hold_approval%ROWTYPE;
 BEGIN
 IF NEW.role<>'A02' OR NEW.fixture_only THEN RETURN NEW; END IF;
 SELECT h.* INTO a FROM snapshot_v1.a02_hold_approval h JOIN snapshot_v1.a02_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE h.tenant_id=NEW.tenant_id AND h.subject=NEW.subject AND h.job_id=NEW.job_id AND h.generation=NEW.lease_generation;
 IF NOT FOUND OR (a.worker_actor,a.scope_id,a.scope_generation,a.job_sha,a.authority_sha,a.reservation_id,a.amount*10000,a.model,a.grant_expiry,a.reservation_expiry,a.lease_until)
 IS DISTINCT FROM (NEW.worker_actor,NEW.scope_grant_id,NEW.scope_generation,NEW.role_job_sha256,NEW.authority_sha256,NEW.reservation_id,NEW.reserved_microusd,NEW.model,NEW.grant_expires_at,NEW.reservation_expires_at,NEW.lease_until)
 OR NEW.route<>'gpt-primary' OR NEW.policy_version<>'role-artifact-v2'
 THEN RAISE EXCEPTION 'A02 bound hold required' USING ERRCODE='42501'; END IF;
 RETURN NEW;
 END;$fn$;
CREATE TRIGGER a02_require_bound_hold BEFORE INSERT ON snapshot_v1.role_attempt_grant FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a02_require_bound_hold();
CREATE FUNCTION snapshot_v1.a02_require_bound_provider() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_hold_approval%ROWTYPE;
 BEGIN
 -- Only grants generated under this additive proposal have a binding;
 -- pre-041 historical grants are not silently rewritten.
 SELECT h.* INTO a FROM snapshot_v1.a02_hold_approval h JOIN snapshot_v1.a02_hold_binding b USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE h.tenant_id=NEW.tenant_id AND h.subject=NEW.subject AND h.job_id=NEW.job_id AND h.generation=NEW.lease_generation;
 IF FOUND AND (a.authority_sha,a.model,a.config_sha,a.credential_ref) IS DISTINCT FROM (NEW.authority_sha256,NEW.model,NEW.configuration_sha256,NEW.credential_ref)
 THEN RAISE EXCEPTION 'A02 provider approval mismatch' USING ERRCODE='42501'; END IF;
 RETURN NEW;
 END;$fn$;
CREATE TRIGGER a02_require_bound_provider BEFORE INSERT ON snapshot_v1.production_provider_approval FOR EACH ROW EXECUTE FUNCTION snapshot_v1.a02_require_bound_provider();
REVOKE ALL ON FUNCTION snapshot_v1.a02_require_bound_hold(),snapshot_v1.a02_require_bound_provider() FROM PUBLIC;
RESET ROLE;
COMMIT;
