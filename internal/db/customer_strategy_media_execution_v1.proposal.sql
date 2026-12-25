-- Review-only DEVELOPER fixture execution/custody. No production media claim.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE media_v1.canonical_asset(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 role text NOT NULL CHECK(role IN ('A04','A05')),request_id text NOT NULL,
 response_sha256 text NOT NULL CHECK(response_sha256~'^[a-f0-9]{64}$'),
 digest text NOT NULL CHECK(digest~'^[a-f0-9]{64}$'), content bytea NOT NULL CHECK(octet_length(content) BETWEEN 32 AND 65536),
 fixture_only boolean NOT NULL CHECK(fixture_only),
 PRIMARY KEY(tenant_id,subject,job_id), FOREIGN KEY(tenant_id,subject,job_id) REFERENCES media_v1.launch(tenant_id,subject,job_id),
 CHECK(digest=encode(sha256(content),'hex'))
);
ALTER TABLE media_v1.canonical_asset ENABLE ROW LEVEL SECURITY;
ALTER TABLE media_v1.canonical_asset FORCE ROW LEVEL SECURITY;
CREATE POLICY media_asset_private ON media_v1.canonical_asset TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON media_v1.canonical_asset FROM PUBLIC;

-- Definer-only scoped reads for gate roles, no direct table grants.
DO $p$
DECLARE tab text; who text:='session_user IN (''snapshot_owner'',''media_gateway_runtime'',''media_budget_reserver'',''media_canonical_operator'',''media_asset_custodian'',''queue_reviewer'',''artifact_writer'',''artifact_evidence_writer'',''artifact_reviewer'')';
 ts text:='tenant_id=nullif(current_setting(''smarton.specialist_tenant'',true),'''')'; ss text:=ts||' AND subject=nullif(current_setting(''smarton.specialist_subject'',true),'''')';
BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_media_policy','customer_strategy_media_job','customer_strategy_specialist_policy','customer_strategy_specialist_revocation','customer_strategy_specialist_job','customer_strategy_run','customer_strategy_run_job','customer_strategy_end','queue_job','queue_grant'] LOOP
  EXECUTE format('CREATE POLICY media_execution_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,ss,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run_policy','customer_strategy_limit','customer_strategy_principal','membership'] LOOP
  EXECUTE format('CREATE POLICY media_execution_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',tab,ts,who);
 END LOOP;
 FOREACH tab IN ARRAY ARRAY['membership','customer_strategy_principal'] LOOP
  EXECUTE format('CREATE POLICY media_execution_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s AND %s) WITH CHECK(false)',tab,ts,who);
 END LOOP;
 CREATE POLICY media_execution_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND session_user IN ('snapshot_owner','media_gateway_runtime','media_budget_reserver','media_canonical_operator','media_asset_custodian','queue_reviewer','artifact_writer','artifact_evidence_writer','artifact_reviewer')) WITH CHECK(false);
 CREATE POLICY media_execution_artifact_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND job_subject=nullif(current_setting('smarton.specialist_subject',true),'') AND session_user IN ('snapshot_owner','media_gateway_runtime','media_budget_reserver','media_canonical_operator','media_asset_custodian','queue_reviewer','artifact_writer','artifact_evidence_writer','artifact_reviewer'));
 CREATE POLICY media_execution_queue_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner USING(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'md1-%' AND session_user IN ('media_canonical_operator','media_asset_custodian')) WITH CHECK(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'md1-%' AND session_user IN ('media_canonical_operator','media_asset_custodian'));
 CREATE POLICY media_execution_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'md1-%' AND session_user IN ('media_canonical_operator','media_asset_custodian'));
END $p$;
CREATE FUNCTION snapshot_v1.media_canonical_dependencies(t text,s text,j text,r text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_media_job%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF r IS NULL OR r NOT IN ('A04','A05') THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,r);
 IF NOT FOUND OR NOT snapshot_v1.media_plan_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j);
 IF NOT FOUND OR q.deadline<=clock_timestamp() OR q.predecessor<>(CASE WHEN r='A04' THEN 'sp1-'||m.request_key||'-A06' ELSE 'md1-'||m.request_key||'-A04' END) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,'sp1-'||m.request_key||'-A06','A06','A06_fact_checked_copy')) THEN RETURN false;END IF;
 IF r='A05' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,'md1-'||m.request_key||'-A04','A04','A04_approved_image_artifact')) THEN RETURN false;END IF;
 RETURN true;
END $f$;

-- Offline independent owner launch only. Production remains explicitly denied.
CREATE FUNCTION media_v1.canonical_launch_gate() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_media_job%ROWTYPE;g record;copy_row record;img record;a media_v1.account%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF NEW.job_id NOT LIKE 'md1-%' THEN RETURN NEW;END IF;
 IF session_user<>'snapshot_owner' OR NEW.credential_environment<>'development' OR NOT NEW.active
 OR NOT snapshot_v1.media_canonical_dependencies(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.role) THEN RAISE EXCEPTION 'media fixture launch denied';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.job_key)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF q.state<>'PLANNED' OR q.generation<>0 OR NEW.lease_generation<>1 OR NEW.request_deadline>extract(epoch FROM q.deadline) THEN RAISE EXCEPTION 'media fixture launch denied';END IF;
 SELECT * INTO g FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,m.request_key,'GM','GM_strategy');
 SELECT * INTO copy_row FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,'sp1-'||m.request_key||'-A06','A06','A06_fact_checked_copy');
 IF NEW.evidence_sha256[1] IS DISTINCT FROM g.digest THEN RAISE EXCEPTION 'media brief mismatch';END IF;
 IF NEW.role='A05' THEN
  SELECT * INTO img FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,'md1-'||m.request_key||'-A04','A04','A04_approved_image_artifact');
  IF NEW.evidence_sha256[2] IS DISTINCT FROM img.digest OR NEW.evidence_sha256[3] IS DISTINCT FROM copy_row.digest THEN RAISE EXCEPTION 'media lineage mismatch';END IF;
 END IF;
 PERFORM set_config('smarton.tenant',NEW.tenant_id,true);
 SELECT * INTO a FROM media_v1.account x WHERE x.tenant_id=NEW.tenant_id AND x.period_start=NEW.period_start FOR SHARE;
 IF NOT FOUND OR NOT a.active OR a.valid_until<=clock_timestamp() OR a.approval_generation<>NEW.account_generation OR least(a.cap_microusd,a.funded_microusd)<=a.held_microusd
 OR NEW.evidence_sha256[cardinality(NEW.evidence_sha256)] IS DISTINCT FROM a.cap_evidence THEN RAISE EXCEPTION 'media funds or cap mismatch';END IF;
 IF NOT EXISTS(SELECT 1 FROM media_v1.credential c WHERE c.tenant_id=NEW.tenant_id AND c.subject=NEW.subject AND c.environment='development' AND c.generation=NEW.credential_generation AND c.configured) THEN RAISE EXCEPTION 'media credential unavailable';END IF;
 RETURN NEW;
END $f$;
DROP TRIGGER media_plan_launch_hold ON media_v1.launch;
CREATE TRIGGER media_canonical_launch_gate BEFORE INSERT ON media_v1.launch FOR EACH ROW EXECUTE FUNCTION media_v1.canonical_launch_gate();

-- Canonical queue transitions only via dedicated role-gated functions and
-- independent exact artifact review. Old GPT dispatch HOLD unchanged.
CREATE OR REPLACE FUNCTION snapshot_v1.media_plan_queue_guard() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE l media_v1.launch%ROWTYPE;asset media_v1.canonical_asset%ROWTYPE;r text;
BEGIN
 IF NEW.request_key NOT LIKE 'md1-%' THEN RETURN NEW;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'customer_strategy_specialist_planner' OR NEW.request_key!~'^md1-[a-f0-9]{48}-A0[45]$' THEN RAISE EXCEPTION 'media plan reserved key';END IF;
  RETURN NEW;
 END IF;
 r:=right(NEW.request_key,3);
 IF NOT snapshot_v1.media_canonical_dependencies(NEW.tenant_id,NEW.subject,NEW.request_key,r) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.tenant',NEW.tenant_id,true);
 SELECT * INTO l FROM media_v1.launch x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.request_key);
 IF NOT FOUND OR NOT l.active OR l.credential_environment<>'development' OR l.grant_expires_at<=clock_timestamp() THEN RETURN NULL;END IF;
 IF session_user='media_canonical_operator' AND OLD.state='PLANNED' AND NEW.state='RUNNING' AND OLD.generation=0 AND NEW.generation=1 AND NEW.lease_owner=l.worker_actor AND NEW.lease_until<=NEW.deadline THEN RETURN NEW;END IF;
 SELECT * INTO asset FROM media_v1.canonical_asset x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.request_key);
 IF NOT FOUND OR asset.digest IS DISTINCT FROM NEW.draft_sha256 OR NEW.producer IS DISTINCT FROM l.worker_actor OR NEW.generation<>1 THEN RETURN NULL;END IF;
 IF session_user='media_asset_custodian' AND OLD.state='RUNNING' AND NEW.state='REVIEW_PENDING' THEN RETURN NEW;END IF;
 IF session_user='queue_reviewer' AND OLD.state='REVIEW_PENDING' AND NEW.state='ACCEPTED' AND EXISTS(
 SELECT 1 FROM snapshot_v1.artifact_receipt a JOIN snapshot_v1.artifact_receipt v ON (a.tenant_id,a.job_key,a.generation)=(v.tenant_id,v.job_key,v.generation)
 JOIN snapshot_v1.artifact_receipt e ON (v.tenant_id,v.job_key,v.generation,v.evidence_id)=(e.tenant_id,e.job_key,e.generation,e.receipt_id)
 JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
 JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
 JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
 WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.generation)
 AND a.digest=asset.digest AND a.actor_id=NEW.producer AND a.actor_role=r AND a.provenance='AGENT_ARTIFACT'
 AND a.kind=CASE r WHEN 'A04' THEN 'A04_approved_image_artifact' ELSE 'A05_approved_video_artifact' END
 AND v.actor_id=NEW.reviewer AND v.actor_role='A15' AND v.verdict='PASS' AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
 AND e.actor_role='EVIDENCE' AND e.kind='exact_test_evidence' AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id
 AND v.actor_id<>a.actor_id AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id
 AND pm.active AND pm.member_role='artifact_producer_'||r AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
 FOR SHARE OF pm,rm,em) THEN RETURN NEW;END IF;
 RETURN NULL;
END $f$;
CREATE FUNCTION media_v1.claim_canonical(t text,s text,j text,w text,d text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE l media_v1.launch%ROWTYPE;a media_v1.account%ROWTYPE;rev bigint;
BEGIN
 IF session_user<>'media_canonical_operator' OR j NOT LIKE 'md1-%' OR NOT snapshot_v1.media_canonical_dependencies(t,s,j,right(j,3)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);
 SELECT * INTO l FROM media_v1.launch x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j) FOR SHARE;
 IF NOT FOUND OR NOT l.active OR l.credential_environment<>'development' OR l.worker_actor<>w OR l.request_sha256<>d OR l.grant_expires_at<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO a FROM media_v1.account x WHERE x.tenant_id=t AND x.period_start=l.period_start FOR SHARE;
 IF NOT FOUND OR NOT a.active OR a.approval_generation<>l.account_generation OR a.valid_until<=clock_timestamp() OR least(a.cap_microusd,a.funded_microusd)<=a.held_microusd THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM media_v1.credential c WHERE c.tenant_id=t AND c.subject=s AND c.environment='development' AND c.generation=l.credential_generation AND c.configured) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=w AND m.active AND m.member_role='artifact_producer_'||l.role) THEN RETURN false;END IF;
 UPDATE snapshot_v1.queue_job SET state='RUNNING',generation=1,revision=revision+1,lease_owner=w,
 lease_until=least(deadline,to_timestamp(l.request_deadline),l.grant_expires_at)
 WHERE (tenant_id,subject,request_key)=(t,s,j) AND state='PLANNED' AND generation=0 RETURNING revision INTO rev;
 IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,j,rev,'RUNNING');
 RETURN true;
END $f$;
-- Actual private synthetic bytes only, bound to completed gateway receipt;
-- no URL download, no fabricated record, no settlement or production action.
CREATE FUNCTION media_v1.custody_fixture(t text,s text,j text,rid text,receipt text,raw bytea) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE l media_v1.launch%ROWTYPE;o media_v1.operation%ROWTYPE;digest_value text;rev bigint;
BEGIN
 IF session_user<>'media_asset_custodian' OR j NOT LIKE 'md1-%' OR raw IS NULL OR octet_length(raw) NOT BETWEEN 32 AND 65536
 OR NOT snapshot_v1.media_canonical_dependencies(t,s,j,right(j,3)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);
 SELECT * INTO l FROM media_v1.launch x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j);
 IF NOT FOUND OR NOT l.active OR l.credential_environment<>'development' THEN RETURN false;END IF;
 SELECT * INTO o FROM media_v1.operation x WHERE (x.tenant_id,x.subject,x.job_id,x.operation)=(t,s,j,'status');
 IF NOT FOUND OR o.state<>'COMPLETED' OR o.request_id IS DISTINCT FROM rid OR o.receipt_sha256 IS DISTINCT FROM receipt OR o.output_count<>1 THEN RETURN false;END IF;
 IF (l.role='A04' AND substring(raw from 1 for 8)<>decode('89504e470d0a1a0a','hex')) OR (l.role='A05' AND substring(raw from 5 for 4)<>convert_to('ftyp','UTF8')) THEN RETURN false;END IF;
 digest_value:=encode(sha256(raw),'hex');
 INSERT INTO media_v1.canonical_asset VALUES(t,s,j,l.role,rid,receipt,digest_value,raw,true) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',revision=revision+1,lease_owner=NULL,lease_until=NULL,producer=l.worker_actor,draft_sha256=digest_value
 WHERE (tenant_id,subject,request_key)=(t,s,j) AND state='RUNNING' AND generation=1 AND lease_owner=l.worker_actor AND lease_until>clock_timestamp() RETURNING revision INTO rev;
 IF NOT FOUND THEN RAISE EXCEPTION 'media custody not current';END IF;
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,j,rev,'REVIEW_PENDING');
 RETURN true;
END $f$;
CREATE FUNCTION media_v1.review_fixture_bytes(t text,s text,j text) RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE result bytea;actor text;
BEGIN
 IF session_user NOT IN ('artifact_evidence_writer','artifact_reviewer') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR NOT snapshot_v1.media_canonical_dependencies(t,s,j,right(j,3)) THEN RETURN NULL;END IF;
 actor:=nullif(current_setting('smarton.artifact_actor',true),'');
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=actor AND m.active AND m.member_role=CASE session_user WHEN 'artifact_evidence_writer' THEN 'artifact_evidence' ELSE 'artifact_reviewer_A15' END) THEN RETURN NULL;END IF;
 SELECT content INTO result FROM media_v1.canonical_asset x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j) AND x.fixture_only;
 RETURN result;
END $f$;
CREATE OR REPLACE FUNCTION media_v1.current_permit(t text,s text,j text,w text,g bigint,r text,d text,idem text,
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
 IF j LIKE 'md1-%' AND snapshot_v1.media_canonical_dependencies(t,s,j,r) IS DISTINCT FROM true THEN RETURN; END IF;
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


-- Existing generic draft writer deliberately denies pretend media. Preserve
-- that body; an exact development custody receipt has its own narrow path.
CREATE FUNCTION media_v1.record_fixture_draft(t text,s text,j text,a text,id_value text,kind_value text,digest_value text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x media_v1.canonical_asset%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;r text;
BEGIN
 r:=right(j,3);
 IF session_user<>'artifact_writer' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR a IS DISTINCT FROM nullif(current_setting('smarton.artifact_actor',true),'')
 OR id_value IS NULL OR id_value!~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}(text,text,text,text),media_v1.canonical_launch_gate(),media_v1.claim_canonical(text,text,text,text,text),media_v1.custody_fixture(text,text,text,text,text,bytea),media_v1.review_fixture_bytes(text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA media_v1 TO media_canonical_operator,media_asset_custodian,artifact_evidence_writer,artifact_reviewer;
GRANT EXECUTE ON FUNCTION media_v1.claim_canonical(text,text,text,text,text) TO media_canonical_operator;
GRANT EXECUTE ON FUNCTION media_v1.custody_fixture(text,text,text,text,text,bytea) TO media_asset_custodian;
GRANT EXECUTE ON FUNCTION media_v1.review_fixture_bytes(text,text,text) TO artifact_evidence_writer,artifact_reviewer;
COMMIT;
 OR NOT snapshot_v1.media_canonical_dependencies(t,s,j,r) THEN RETURN 'denied';END IF;
 SELECT * INTO x FROM media_v1.canonical_asset z WHERE (z.tenant_id,z.subject,z.job_id)=(t,s,j);
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE (z.tenant_id,z.subject,z.request_key)=(t,s,j);
 IF NOT FOUND OR x.digest IS DISTINCT FROM digest_value OR q.state<>'REVIEW_PENDING' OR q.generation<>1 OR q.producer IS DISTINCT FROM a OR q.draft_sha256 IS DISTINCT FROM digest_value
 OR kind_value IS DISTINCT FROM (CASE r WHEN 'A04' THEN 'A04_approved_image_artifact' ELSE 'A05_approved_video_artifact' END)
 OR NOT snapshot_v1.artifact_actor_role(t,a,r) THEN RETURN 'denied';END IF;
 INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,actor_id,actor_role)
 VALUES(t,id_value,s,j,1,kind_value,digest_value,'AGENT_ARTIFACT',a,r) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN 'denied';END IF;
 PERFORM snapshot_v1.artifact_log(t,a,j,id_value,'draft','registered');
 RETURN 'registered';
END $f$;
REVOKE ALL ON FUNCTION media_v1.record_fixture_draft(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA media_v1 TO artifact_writer;
GRANT EXECUTE ON FUNCTION media_v1.record_fixture_draft(text,text,text,text,text,text,text) TO artifact_writer;
REVOKE ALL ON FUNCTION snapshot_v1.media_canonical_dependencies(text,text,text,text),media_v1.canonical_launch_gate(),media_v1.claim_canonical(text,text,text,text,text),media_v1.custody_fixture(text,text,text,text,text,bytea),media_v1.review_fixture_bytes(text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA media_v1 TO media_canonical_operator,media_asset_custodian,artifact_evidence_writer,artifact_reviewer;
GRANT EXECUTE ON FUNCTION media_v1.claim_canonical(text,text,text,text,text) TO media_canonical_operator;
GRANT EXECUTE ON FUNCTION media_v1.custody_fixture(text,text,text,text,text,bytea) TO media_asset_custodian;
GRANT EXECUTE ON FUNCTION media_v1.review_fixture_bytes(text,text,text) TO artifact_evidence_writer,artifact_reviewer;
COMMIT;
