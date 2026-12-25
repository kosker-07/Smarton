-- Review-only independent Higgsfield media authorization/hold proposal.
-- Install only as snapshot_owner on independently reviewed disposable PG.
-- Precreate dedicated NOINHERIT login roles media_gateway_runtime and
-- media_budget_reserver; neither receives table privileges or other roles.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA media_v1;
REVOKE ALL ON SCHEMA media_v1 FROM PUBLIC;
CREATE TABLE media_v1.account (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 period_start date NOT NULL CHECK(extract(day from period_start)=1),
 approval_generation bigint NOT NULL CHECK(approval_generation>0),
 cap_microusd bigint NOT NULL CHECK(cap_microusd BETWEEN 0 AND 1000000000000),
 funded_microusd bigint NOT NULL CHECK(funded_microusd BETWEEN 0 AND 1000000000000),
 held_microusd bigint NOT NULL DEFAULT 0 CHECK(held_microusd BETWEEN 0 AND 1000000000000),
 cap_evidence text NOT NULL CHECK(cap_evidence ~ '^[a-f0-9]{64}$'),
 funding_evidence text NOT NULL CHECK(funding_evidence ~ '^[a-f0-9]{64}$'),
 valid_until timestamptz NOT NULL,
 active boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,period_start)
);
CREATE TABLE media_v1.credential (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 environment text NOT NULL CHECK(environment IN ('development','production')),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 enrollment_sha256 text NOT NULL CHECK(enrollment_sha256 ~ '^[a-f0-9]{64}$'),
 configured boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,subject,environment,generation),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE UNIQUE INDEX media_one_credential ON media_v1.credential(tenant_id,subject,environment) WHERE configured;
CREATE TABLE media_v1.launch (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL, worker_actor snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation BETWEEN 1 AND 2),
 role text NOT NULL CHECK(role IN ('A04','A05')),
 grant_id text NOT NULL CHECK(grant_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[a-f0-9]{64}$'),
 idempotency_key text NOT NULL CHECK(idempotency_key ~ '^[A-Za-z0-9_-]{1,96}$'),
 evidence_sha256 text[] NOT NULL, source_refs text[] NOT NULL,
 reviewer snapshot_v1.label NOT NULL, rights_sha256 text NOT NULL CHECK(rights_sha256 ~ '^[a-f0-9]{64}$'),
 reviewer_decision_sha256 text NOT NULL CHECK(reviewer_decision_sha256 ~ '^[a-f0-9]{64}$'),
 account_generation bigint NOT NULL CHECK(account_generation>0),
 period_start date NOT NULL,
 credential_environment text NOT NULL,
 credential_generation bigint NOT NULL,
 request_deadline bigint NOT NULL CHECK(request_deadline>0),
 grant_expires_at timestamptz NOT NULL,
 active boolean NOT NULL DEFAULT false, estimate_allowed boolean NOT NULL DEFAULT false,
 generation_allowed boolean NOT NULL DEFAULT false,
 status_allowed boolean NOT NULL DEFAULT false, cancel_allowed boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(tenant_id,grant_id),
 UNIQUE(tenant_id,idempotency_key), UNIQUE(tenant_id,request_sha256),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,reviewer) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,period_start) REFERENCES media_v1.account(tenant_id,period_start),
 FOREIGN KEY(tenant_id,subject,credential_environment,credential_generation)
  REFERENCES media_v1.credential(tenant_id,subject,environment,generation),
 CHECK(reviewer<>worker_actor AND reviewer<>subject),
 CHECK(cardinality(evidence_sha256)=CASE role WHEN 'A04' THEN 4 ELSE 5 END
 AND rights_sha256=evidence_sha256[CASE role WHEN 'A04' THEN 3 ELSE 4 END]
 AND cardinality(source_refs)=cardinality(evidence_sha256)
 AND array_position(evidence_sha256,NULL) IS NULL AND array_position(source_refs,NULL) IS NULL)
);
CREATE TABLE media_v1.operation (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 operation text NOT NULL CHECK(operation IN ('estimate','submit','status','cancel')),
 state text NOT NULL CHECK(state IN ('PRESEND','UNKNOWN_EXTERNAL','QUOTED','QUEUED','IN_PROGRESS','COMPLETED','FAILED','NSFW','CANCELED','CANCEL_ACCEPTED')),
 request_id text CHECK(request_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
 receipt_sha256 text CHECK(receipt_sha256 ~ '^[a-f0-9]{64}$'),
 quote_microusd bigint CHECK(quote_microusd BETWEEN 1 AND 1000000000000),
 quote_expires_at timestamptz, output_count integer NOT NULL DEFAULT 0 CHECK(output_count BETWEEN 0 AND 8),
 presend_at timestamptz NOT NULL DEFAULT clock_timestamp(), recorded_at timestamptz,
 PRIMARY KEY(tenant_id,subject,job_id,operation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES media_v1.launch(tenant_id,subject,job_id),
 CHECK((state='PRESEND')=(recorded_at IS NULL)),
 CHECK((state='QUOTED')=(quote_microusd IS NOT NULL AND quote_expires_at IS NOT NULL)),
 CHECK((operation='estimate') OR quote_microusd IS NULL)
);
CREATE UNIQUE INDEX media_provider_request ON media_v1.operation(request_id) WHERE operation='submit' AND request_id IS NOT NULL;
CREATE TABLE media_v1.hold (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 period_start date NOT NULL, amount_microusd bigint NOT NULL CHECK(amount_microusd BETWEEN 1 AND 1000000000000),
 quote_sha256 text NOT NULL CHECK(quote_sha256 ~ '^[a-f0-9]{64}$'),
 state text NOT NULL CHECK(state IN ('HELD','UNKNOWN_EXTERNAL')),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES media_v1.launch(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,period_start) REFERENCES media_v1.account(tenant_id,period_start)
);
-- Keep receipt, funding and rights authority independent of runtime. The
-- offline snapshot migration owner is the only principal able to issue rows.
DO $p$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['account','credential','launch','operation','hold'] LOOP
   EXECUTE format('ALTER TABLE media_v1.%I ENABLE ROW LEVEL SECURITY',rel);
   EXECUTE format('ALTER TABLE media_v1.%I FORCE ROW LEVEL SECURITY',rel);
   EXECUTE format('CREATE POLICY media_owner_tenant ON media_v1.%I TO snapshot_owner USING(tenant_id=nullif(current_setting(''smarton.tenant'',true),'''')) WITH CHECK(tenant_id=nullif(current_setting(''smarton.tenant'',true),''''))',rel);
 END LOOP;
END;$p$;
-- Add only internal owner read/lock policy; existing consumer ACL unchanged.
DO $p$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['source','membership','queue_job','queue_grant','artifact_receipt'] LOOP
 EXECUTE format('CREATE POLICY media_current_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND session_user IN (''media_gateway_runtime'',''media_budget_reserver''))',rel);
 EXECUTE format('CREATE POLICY media_current_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND session_user IN (''media_gateway_runtime'',''media_budget_reserver'')) WITH CHECK(false)',rel);
 END LOOP;
END;$p$;
-- Immutable launch/credential identity, one-way revocation, monotonic account
-- generation; no administrative DELETE/re-arm of consumed jobs through APIs.
CREATE FUNCTION media_v1.guard_launch() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'media immutable'; END IF;
 IF NOT OLD.active OR NEW.active OR (to_jsonb(OLD)-'active') IS DISTINCT FROM (to_jsonb(NEW)-'active') THEN RAISE EXCEPTION 'media immutable'; END IF;
 RETURN NEW;
END;$f$;
CREATE TRIGGER media_launch_guard BEFORE UPDATE OR DELETE ON media_v1.launch
 FOR EACH ROW EXECUTE FUNCTION media_v1.guard_launch();
CREATE FUNCTION media_v1.guard_credential() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'media immutable'; END IF;
 IF NOT OLD.configured OR NEW.configured OR (to_jsonb(OLD)-'configured') IS DISTINCT FROM (to_jsonb(NEW)-'configured') THEN RAISE EXCEPTION 'media immutable'; END IF;
 RETURN NEW;
END;$f$;
CREATE TRIGGER media_credential_guard BEFORE UPDATE OR DELETE ON media_v1.credential
 FOR EACH ROW EXECUTE FUNCTION media_v1.guard_credential();
CREATE FUNCTION media_v1.guard_account() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_OP='DELETE' OR NEW.tenant_id<>OLD.tenant_id OR NEW.period_start<>OLD.period_start OR NEW.held_microusd<OLD.held_microusd THEN RAISE EXCEPTION 'media immutable'; END IF;
 IF (to_jsonb(OLD)-'held_microusd') IS DISTINCT FROM (to_jsonb(NEW)-'held_microusd')
 AND (NEW.approval_generation<=OLD.approval_generation OR NEW.held_microusd<>OLD.held_microusd)
 THEN RAISE EXCEPTION 'media generation'; END IF;
 RETURN NEW;
END;$f$;
CREATE TRIGGER media_account_guard BEFORE UPDATE OR DELETE ON media_v1.account
 FOR EACH ROW EXECUTE FUNCTION media_v1.guard_account();

-- Internal lock and evidence gate. Single account-row lock serializes reserves
-- and presend for the whole tenant-month (zero default budget, no ad or GPT cap).
-- Explicit bound worker/subject/role/lease and exact evidence from independent
-- protected request launch; no arbitrary model/URL or credential input.
CREATE FUNCTION media_v1.current_permit(t text,s text,j text,w text,g bigint,r text,d text,idem text,
 ev text[],dl bigint,env text,op text,handle text)
 RETURNS TABLE(grant_id text, grant_expiry bigint, credential_generation bigint, cap bigint, funds bigint,
 reserved bigint, quoted bigint, quote_sha text, quote_expiry bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a media_v1.account%ROWTYPE; l media_v1.launch%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 b snapshot_v1.queue_grant%ROWTYPE; c media_v1.credential%ROWTYPE;
 o media_v1.operation%ROWTYPE; h media_v1.hold%ROWTYPE; i integer; x snapshot_v1.source%ROWTYPE;
 src_art snapshot_v1.artifact_receipt%ROWTYPE; producer_job snapshot_v1.queue_job%ROWTYPE;
 producer_role text; accepted_verdict snapshot_v1.artifact_receipt%ROWTYPE;
BEGIN
 IF session_user NOT IN ('media_gateway_runtime','media_budget_reserver') OR
    t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL OR g IS NULL OR d IS NULL OR idem IS NULL OR
    ev IS NULL OR dl IS NULL OR env IS NULL OR op IS NULL OR r IS NULL OR op NOT IN ('estimate','submit','status','cancel') OR
    r NOT IN ('A04','A05') OR dl<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 IF session_user='media_budget_reserver' AND op<>'submit' THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 SELECT * INTO l FROM media_v1.launch WHERE tenant_id=t AND subject=s AND job_id=j FOR SHARE;
 IF NOT FOUND OR NOT l.active OR l.worker_actor<>w OR l.lease_generation<>g OR l.role<>r
 OR l.request_sha256<>d OR l.idempotency_key<>idem OR l.evidence_sha256<>ev
 OR l.request_deadline<>dl OR l.credential_environment<>env OR l.grant_expires_at<=clock_timestamp()
 OR l.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 OR NOT (CASE op WHEN 'estimate' THEN l.estimate_allowed WHEN 'submit' THEN l.generation_allowed
  WHEN 'status' THEN l.status_allowed WHEN 'cancel' THEN l.cancel_allowed ELSE false END)
 THEN RETURN; END IF;
 SELECT * INTO a FROM media_v1.account WHERE tenant_id=t AND period_start=l.period_start FOR UPDATE;
 IF NOT FOUND OR NOT a.active OR a.approval_generation<>l.account_generation OR a.valid_until<=clock_timestamp() THEN RETURN; END IF;
 SELECT * INTO c FROM media_v1.credential WHERE tenant_id=t AND subject=s AND environment=env
 AND generation=l.credential_generation FOR SHARE;
 IF NOT FOUND OR NOT c.configured THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner<>w
 OR q.lease_until<=clock_timestamp() OR q.deadline<=clock_timestamp()
 OR dl>extract(epoch FROM least(q.deadline,q.lease_until)) THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<=clock_timestamp() THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>('artifact_producer_'||r) THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=l.reviewer FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_reviewer_A15' THEN RETURN; END IF;
 FOR i IN 1..cardinality(l.evidence_sha256) LOOP
   IF l.evidence_sha256[i] !~ '^[a-f0-9]{64}$' THEN RETURN; END IF;
   SELECT * INTO x FROM snapshot_v1.source WHERE tenant_id=t AND source_ref=l.source_refs[i] FOR SHARE;
   IF NOT FOUND OR x.state<>'verified' THEN RETURN; END IF;
 END LOOP;
 -- A05 must retain actual accepted A04 image and A06 factual script lineage,
 -- not a fabricated source hash. Independent PASS and active reviewer required.
 IF r='A05' THEN
  FOR i IN 2..3 LOOP
   producer_role:=CASE i WHEN 2 THEN 'A04' ELSE 'A06' END;
   SELECT * INTO src_art FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND digest=l.evidence_sha256[i]
    AND provenance='AGENT_ARTIFACT' AND actor_role=producer_role FOR SHARE;
   IF NOT FOUND THEN RETURN; END IF;
   SELECT * INTO producer_job FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=src_art.job_subject
    AND request_key=src_art.job_key FOR SHARE;
   IF NOT FOUND OR producer_job.state<>'ACCEPTED' OR producer_job.draft_sha256<>src_art.digest
    OR producer_job.producer<>src_art.actor_id OR producer_job.generation<>src_art.generation THEN RETURN; END IF;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=src_art.actor_id FOR SHARE;
   IF NOT FOUND OR NOT m.active OR m.member_role<>('artifact_producer_'||producer_role) THEN RETURN; END IF;
   SELECT * INTO accepted_verdict FROM snapshot_v1.artifact_receipt WHERE tenant_id=t
    AND provenance='INDEPENDENT_VERDICT' AND verdict='PASS' AND target_id=src_art.receipt_id
    AND target_sha256=src_art.digest AND target_producer=src_art.actor_id AND actor_id=producer_job.reviewer FOR SHARE;
   IF NOT FOUND THEN RETURN; END IF;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=accepted_verdict.actor_id FOR SHARE;
   IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_reviewer_A15' THEN RETURN; END IF;
  END LOOP;
 END IF;
 IF op IN ('status','cancel') THEN
   IF handle IS NULL OR NOT EXISTS(SELECT 1 FROM media_v1.operation z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j
       AND z.operation='submit' AND z.state='QUEUED' AND z.request_id=handle) THEN RETURN; END IF;
 ELSIF handle IS NOT NULL THEN RETURN; END IF;
 IF op='cancel' AND EXISTS(SELECT 1 FROM media_v1.operation z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j
     AND z.operation='status' AND z.state<>'QUEUED') THEN RETURN; END IF;
 -- Never return a second permit for a consumed operation on replay/restart.
 IF EXISTS(SELECT 1 FROM media_v1.operation z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.operation=op) THEN RETURN; END IF;
 SELECT * INTO o FROM media_v1.operation z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.operation='estimate' AND z.state='QUOTED';
 SELECT * INTO h FROM media_v1.hold z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j;
 RETURN QUERY SELECT l.grant_id, floor(extract(epoch FROM least(l.grant_expires_at,b.expires_at,a.valid_until,q.lease_until,q.deadline)))::bigint,
 c.generation,a.cap_microusd,a.funded_microusd,
 CASE WHEN h.state='HELD' AND h.quote_sha256=o.receipt_sha256 AND a.held_microusd<=least(a.cap_microusd,a.funded_microusd) THEN h.amount_microusd ELSE 0::bigint END,
 coalesce(o.quote_microusd,0),coalesce(o.receipt_sha256,''),coalesce(floor(extract(epoch FROM o.quote_expires_at))::bigint,0);
END;$f$;

-- Reservation requires a separate DB principal. No raw funding or cap update
-- comes from the worker. Atomic monthly account-held increment plus exact quote.
CREATE FUNCTION media_v1.reserve(t text,s text,j text,w text,g bigint,r text,d text,idem text,ev text[],dl bigint,env text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p record; a media_v1.account%ROWTYPE; l media_v1.launch%ROWTYPE;
BEGIN
 IF session_user<>'media_budget_reserver' THEN RETURN false; END IF;
 SELECT * INTO p FROM media_v1.current_permit(t,s,j,w,g,r,d,idem,ev,dl,env,'submit',NULL);
 IF NOT FOUND OR p.quoted<=0 OR p.quote_expiry<=extract(epoch FROM clock_timestamp()) OR p.quote_sha !~ '^[a-f0-9]{64}$' OR p.reserved<>0 THEN RETURN false; END IF;
 SELECT * INTO l FROM media_v1.launch WHERE tenant_id=t AND subject=s AND job_id=j;
 SELECT * INTO a FROM media_v1.account WHERE tenant_id=t AND period_start=l.period_start FOR UPDATE;
 IF NOT FOUND OR a.held_microusd+p.quoted>least(a.cap_microusd,a.funded_microusd) THEN RETURN false; END IF;
 INSERT INTO media_v1.hold VALUES(t,s,j,l.period_start,p.quoted,p.quote_sha,'HELD') ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 UPDATE media_v1.account SET held_microusd=held_microusd+p.quoted WHERE tenant_id=t AND period_start=l.period_start;
 RETURN true;
END;$f$;

-- Exact post-TLS recheck and durable one-shot before any HTTP bytes.
CREATE FUNCTION media_v1.consume(t text,s text,j text,w text,g bigint,r text,d text,idem text,ev text[],dl bigint,env text,
 op text,handle text,grant_value text,grant_expiry bigint,cred bigint,cap bigint,funds bigint,reserved bigint,quoted bigint,quote_sha text,quote_expiry bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p record;
BEGIN
 IF session_user<>'media_gateway_runtime' THEN RETURN false; END IF;
 SELECT * INTO p FROM media_v1.current_permit(t,s,j,w,g,r,d,idem,ev,dl,env,op,handle);
 IF NOT FOUND OR ROW(p.grant_id,p.grant_expiry,p.credential_generation,p.cap,p.funds,p.reserved,p.quoted,p.quote_sha,p.quote_expiry)
 IS DISTINCT FROM ROW(grant_value,grant_expiry,cred,cap,funds,reserved,quoted,quote_sha,quote_expiry) THEN RETURN false; END IF;
 IF op='submit' AND (p.quoted<=0 OR p.reserved<>p.quoted OR p.quote_expiry<=extract(epoch FROM clock_timestamp())
 OR p.reserved>least(p.cap,p.funds)) THEN RETURN false; END IF;
 INSERT INTO media_v1.operation(tenant_id,subject,job_id,operation,state) VALUES(t,s,j,op,'PRESEND') ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 IF op='submit' THEN
  UPDATE media_v1.hold SET state='UNKNOWN_EXTERNAL' WHERE tenant_id=t AND subject=s AND job_id=j AND state='HELD';
  IF NOT FOUND THEN RAISE EXCEPTION 'media hold missing'; END IF;
 END IF;
 RETURN true;
END;$f$;

-- Record redacted exact outcome only after already committed presend. No
-- settlement, release, revision or accepted media artifact can result.
CREATE FUNCTION media_v1.record(t text,s text,j text,w text,g bigint,r text,d text,idem text,ev text[],dl bigint,env text,
 op text,grant_value text,cred bigint,state_value text,rid text,quote bigint,receipt text,outputs integer)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE l media_v1.launch%ROWTYPE; expiry timestamptz;
BEGIN
 IF session_user<>'media_gateway_runtime' OR outputs IS NULL OR outputs<0 OR outputs>8 THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 SELECT * INTO l FROM media_v1.launch WHERE tenant_id=t AND subject=s AND job_id=j FOR SHARE;
 IF NOT FOUND OR ROW(l.worker_actor,l.lease_generation,l.role,l.request_sha256,l.idempotency_key,l.evidence_sha256,l.request_deadline,l.credential_environment,l.grant_id,l.credential_generation)
 IS DISTINCT FROM ROW(w,g,r,d,idem,ev,dl,env,grant_value,cred) THEN RETURN false; END IF;
 IF state_value='UNKNOWN_EXTERNAL' THEN
  IF rid IS NOT NULL OR quote IS NOT NULL OR receipt IS NOT NULL OR outputs<>0 THEN RETURN false; END IF;
 ELSIF op='estimate' AND state_value='QUOTED' THEN
  IF rid IS NOT NULL OR quote IS NULL OR quote<=0 OR receipt IS NULL OR receipt !~ '^[a-f0-9]{64}$' OR outputs<>0 THEN RETURN false; END IF;
  expiry:=least(l.grant_expires_at,to_timestamp(l.request_deadline),clock_timestamp()+interval '5 minutes');
  IF expiry<=clock_timestamp() THEN RETURN false; END IF;
 ELSIF op='submit' AND state_value='QUEUED' THEN
  IF rid IS NULL OR quote IS NOT NULL OR receipt IS NULL OR receipt !~ '^[a-f0-9]{64}$' OR outputs<>0 THEN RETURN false; END IF;
 ELSIF op='status' AND state_value IN ('QUEUED','IN_PROGRESS','COMPLETED','FAILED','NSFW','CANCELED') THEN
  IF quote IS NOT NULL OR receipt IS NULL OR receipt !~ '^[a-f0-9]{64}$' OR
   (state_value='COMPLETED')<>(outputs>0) OR NOT EXISTS(SELECT 1 FROM media_v1.operation z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.operation='submit' AND z.request_id=rid) THEN RETURN false; END IF;
 ELSIF op='cancel' AND state_value='CANCEL_ACCEPTED' THEN
  IF quote IS NOT NULL OR receipt IS NOT NULL OR outputs<>0 OR NOT EXISTS(SELECT 1 FROM media_v1.operation z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.operation='submit' AND z.request_id=rid) THEN RETURN false; END IF;
 ELSE RETURN false; END IF;
 UPDATE media_v1.operation SET state=state_value,request_id=rid,receipt_sha256=receipt,quote_microusd=quote,
  quote_expires_at=expiry,output_count=outputs,recorded_at=clock_timestamp()
 WHERE tenant_id=t AND subject=s AND job_id=j AND operation=op AND state='PRESEND';
 RETURN FOUND;
END;$f$;
REVOKE ALL ON ALL TABLES IN SCHEMA media_v1 FROM PUBLIC,media_gateway_runtime,media_budget_reserver;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA media_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA media_v1 TO media_gateway_runtime,media_budget_reserver;
GRANT EXECUTE ON FUNCTION media_v1.current_permit(text,text,text,text,bigint,text,text,text,text[],bigint,text,text,text) TO media_gateway_runtime;
GRANT EXECUTE ON FUNCTION media_v1.consume(text,text,text,text,bigint,text,text,text,text[],bigint,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,text,bigint) TO media_gateway_runtime;
GRANT EXECUTE ON FUNCTION media_v1.record(text,text,text,text,bigint,text,text,text,text[],bigint,text,text,text,bigint,text,text,bigint,text,integer) TO media_gateway_runtime;
GRANT EXECUTE ON FUNCTION media_v1.reserve(text,text,text,text,bigint,text,text,text,text[],bigint,text) TO media_budget_reserver;
COMMIT;
