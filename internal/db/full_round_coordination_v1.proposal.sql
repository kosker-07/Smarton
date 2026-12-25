-- Full 15 specialists + GM coordination, default OFF. Journal only:
-- no queue mutation, source/launch grant, credential, media call or ad spend.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_strategy_run_job') IS NULL OR to_regclass('snapshot_v1.customer_strategy_specialist_job') IS NULL
 OR NOT EXISTS(SELECT FROM pg_roles r WHERE rolname='customer_strategy_full_round_reader' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'full round prerequisite unavailable';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.full_round_binding(
 reader_login name PRIMARY KEY CHECK(reader_login='customer_strategy_full_round_reader'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_run(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,owner_actor) REFERENCES snapshot_v1.membership(tenant_id,subject));
CREATE TABLE snapshot_v1.full_round_revocation(
 reader_login name PRIMARY KEY REFERENCES snapshot_v1.full_round_binding(reader_login),revoked_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE snapshot_v1.full_round_journal(
 reader_login name NOT NULL REFERENCES snapshot_v1.full_round_binding(reader_login),
 revision bigint NOT NULL CHECK(revision>=1),state_sha text NOT NULL CHECK(state_sha~'^[a-f0-9]{64}$'),
 state jsonb NOT NULL CHECK(jsonb_typeof(state)='array' AND jsonb_array_length(state)=16),
 noticed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(reader_login,revision));
DO $policy$ DECLARE tab text; q text;
 ts constant text:='session_user=''customer_strategy_full_round_reader'' AND tenant_id=nullif(current_setting(''smarton.full_round_tenant'',true),'''')';
 ss constant text:=ts||' AND subject=nullif(current_setting(''smarton.full_round_subject'',true),'''')';
BEGIN
 FOREACH tab IN ARRAY ARRAY['full_round_binding','full_round_revocation','full_round_journal'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  EXECUTE format('CREATE POLICY full_round_reader ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=reader_login OR session_user=''snapshot_owner'')',tab);
 END LOOP;
 CREATE POLICY binding_offline ON snapshot_v1.full_round_binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
 CREATE POLICY binding_lock ON snapshot_v1.full_round_binding FOR UPDATE TO snapshot_owner USING(session_user=reader_login OR session_user='snapshot_owner') WITH CHECK(false);
 CREATE POLICY revoke_offline ON snapshot_v1.full_round_revocation FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
 CREATE POLICY journal_append ON snapshot_v1.full_round_journal FOR INSERT TO snapshot_owner WITH CHECK(session_user=reader_login);
 FOREACH tab IN ARRAY ARRAY['customer_strategy_run','customer_strategy_run_job','customer_strategy_specialist_job','queue_job','membership','artifact_receipt'] LOOP
  q:=CASE tab WHEN 'membership' THEN ts WHEN 'artifact_receipt' THEN ts||' AND job_subject=nullif(current_setting(''smarton.full_round_subject'',true),'''')' ELSE ss END;
  EXECUTE format('CREATE POLICY full_round_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,q);
 END LOOP;
 IF to_regclass('snapshot_v1.customer_strategy_media_job') IS NOT NULL THEN
  EXECUTE format('CREATE POLICY full_round_scope_read ON snapshot_v1.customer_strategy_media_job FOR SELECT TO snapshot_owner USING(%s)',ss);
 END IF;
 IF to_regclass('media_v1.canonical_asset') IS NOT NULL THEN
  FOREACH tab IN ARRAY ARRAY['canonical_asset','launch','operation'] LOOP
   EXECUTE format('CREATE POLICY full_round_scope_read ON media_v1.%I FOR SELECT TO snapshot_owner USING(%s)',tab,ss);
  END LOOP;
 END IF;
END $policy$;
CREATE FUNCTION snapshot_v1.full_round_revoke_lock() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM FROM snapshot_v1.full_round_binding WHERE reader_login=NEW.reader_login FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'full round unavailable';END IF;RETURN NEW;
END;$f$;
CREATE TRIGGER full_round_revoke_lock BEFORE INSERT ON snapshot_v1.full_round_revocation FOR EACH ROW EXECUTE FUNCTION snapshot_v1.full_round_revoke_lock();
-- Exact stable role outputs. A06 reference-plan distinct from fact-checked child.
CREATE FUNCTION snapshot_v1.full_round_role_rules() RETURNS TABLE(role text,kind text,dependency text)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 VALUES ('A01','A01_competitor_profile','INITIAL'),('A02','A02_market_matrix','A01'),('A03','A03_social_calendar','A06_MATERIALIZED'),
 ('A04','A04_approved_image_artifact','A06'),('A05','A05_approved_video_artifact','A04+A06'),('A06','A06_copy_reference_plan','GM'),('A07','A07_seo_audit','GM'),
 ('A08','A08_aso_audit','GM'),('A09','A09_geo_audit','GM'),('A10','A10_referral_proposal','GM'),
 ('A11','draft_apple_ads_media_plan','GM+A13'),('A12','draft_adult_facing_partnership_shortlist','GM'),
 ('A13','A13_attribution_evidence','INITIAL'),('A14','A14_performance_report','A13'),('GM','GM_strategy','A01+A02+A13+A14'),('A15',NULL,'PER_ARTIFACT')
 $f$;
CREATE FUNCTION snapshot_v1.full_round_tick() RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.full_round_binding%ROWTYPE;u snapshot_v1.customer_strategy_run%ROWTYPE;
 rr record;j text; q snapshot_v1.queue_job%ROWTYPE; copyq snapshot_v1.queue_job%ROWTYPE; copy_review text;witnesses bigint;media_ok boolean;verdict text;st text;report jsonb:='[]';n int:=0;h text;old snapshot_v1.full_round_journal%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_full_round_reader' THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.full_round_binding WHERE reader_login=session_user FOR UPDATE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.full_round_revocation WHERE reader_login=session_user) THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.full_round_tenant',b.tenant_id,true);PERFORM set_config('smarton.full_round_subject',b.subject,true);
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(b.tenant_id,b.subject,b.request_key);
 IF NOT FOUND OR u.deadline<=clock_timestamp() OR NOT EXISTS(SELECT FROM snapshot_v1.membership WHERE (tenant_id,subject)=(b.tenant_id,b.owner_actor) AND active AND member_role='customer_strategy_owner')
 OR NOT EXISTS(SELECT FROM snapshot_v1.membership WHERE (tenant_id,subject)=(b.tenant_id,b.subject) AND active) THEN RETURN NULL;END IF;
 FOR rr IN SELECT * FROM snapshot_v1.full_round_role_rules() WHERE role<>'A15' ORDER BY role LOOP
  j:=NULL;verdict:=NULL;
  IF rr.role IN ('GM','A01','A02','A13','A14') THEN
   SELECT x.job_key INTO j FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(b.tenant_id,b.subject,b.request_key,rr.role);
  ELSIF rr.role IN ('A04','A05') THEN
   IF to_regclass('snapshot_v1.customer_strategy_media_job') IS NOT NULL AND EXISTS(SELECT FROM pg_policy WHERE polrelid=to_regclass('snapshot_v1.customer_strategy_media_job') AND polname='full_round_scope_read') THEN
    EXECUTE 'SELECT job_key FROM snapshot_v1.customer_strategy_media_job WHERE (tenant_id,subject,request_key,role)=($1,$2,$3,$4)' INTO j USING b.tenant_id,b.subject,b.request_key,rr.role;
   END IF;
  ELSE
   SELECT x.job_key INTO j FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.request_key,x.role)=(b.tenant_id,b.subject,b.request_key,rr.role);
  END IF;
  IF rr.role IN ('A04','A05') AND j IS NULL THEN st:='MEDIA_ADMISSION_HOLD';
  ELSIF j IS NULL THEN st:='WAIT_CANONICAL_ADMISSION';
  ELSE
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(b.tenant_id,b.subject,j);
   IF NOT FOUND THEN st:='MAPPING_INVALID';
   ELSIF q.state IN ('PLANNED','RETRY_WAIT') AND rr.role IN ('A04','A05') THEN st:='MEDIA_EXECUTION_HOLD';
   ELSIF q.state='ACCEPTED' THEN
    SELECT min(v.receipt_id::text),count(*) INTO verdict,witnesses FROM snapshot_v1.artifact_receipt a
    JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
    JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
    JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
    JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
    JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
    WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation,a.actor_id,a.actor_role,a.kind,a.digest)=(b.tenant_id,b.subject,j,q.generation,q.producer,rr.role,rr.kind,q.draft_sha256)
    AND a.provenance='AGENT_ARTIFACT' AND v.actor_id=q.reviewer AND v.actor_role='A15' AND v.kind='A15_exact_artifact_verdict' AND v.provenance='INDEPENDENT_VERDICT' AND v.verdict='PASS'
    AND (v.target_id,v.target_sha256,v.target_producer)=(a.receipt_id,a.digest,a.actor_id)
    AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id) AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE'
    AND a.actor_id<>v.actor_id AND e.actor_id NOT IN (a.actor_id,v.actor_id)
    AND pm.active AND pm.member_role='artifact_producer_'||rr.role AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence';
    IF witnesses<>1 THEN verdict:=NULL;END IF;
    IF verdict IS NOT NULL AND rr.role IN ('A04','A05') THEN
     media_ok:=false;
     IF to_regclass('media_v1.canonical_asset') IS NOT NULL AND EXISTS(SELECT FROM pg_policy WHERE polrelid=to_regclass('media_v1.canonical_asset') AND polname='full_round_scope_read') THEN
      EXECUTE 'SELECT count(*)=1 FROM media_v1.canonical_asset a JOIN media_v1.launch l USING(tenant_id,subject,job_id) JOIN media_v1.operation o USING(tenant_id,subject,job_id) WHERE (a.tenant_id,a.subject,a.job_id,a.role,a.digest)=($1,$2,$3,$4,$5) AND a.fixture_only AND a.digest=encode(sha256(a.content),''hex'') AND (l.role,l.worker_actor,l.lease_generation,l.credential_environment)=($4,$6,$7,''development'') AND (o.operation,o.state,o.request_id,o.receipt_sha256,o.output_count)=(''status'',''COMPLETED'',a.request_id,a.response_sha256,1)' INTO media_ok USING b.tenant_id,b.subject,j,rr.role,q.draft_sha256,q.producer,q.generation;
     END IF;
     IF media_ok THEN st:='EXACT_FIXTURE_MEDIA_ACCEPTED';n:=n+1; ELSE st:='MEDIA_CUSTODY_HOLD';verdict:=NULL;END IF;
    ELSIF verdict IS NOT NULL THEN st:='EXACT_DRAFT_ACCEPTED';n:=n+1; ELSE st:='ACCEPTANCE_UNVERIFIED';END IF;
    IF rr.role='A06' AND st='EXACT_DRAFT_ACCEPTED' THEN
     SELECT * INTO copyq FROM snapshot_v1.queue_job c WHERE (c.tenant_id,c.subject,c.request_key,c.predecessor,c.deadline)=(b.tenant_id,b.subject,'copy1-'||j,j,q.deadline) AND c.state='ACCEPTED' AND c.draft_sha256<>q.draft_sha256 AND c.producer=q.producer;
     IF FOUND THEN
      SELECT min(v.receipt_id::text),count(*) INTO copy_review,witnesses FROM snapshot_v1.artifact_receipt a
    JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
    JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
    JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
    JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
    JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
    WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation,a.actor_id,a.actor_role,a.kind,a.digest)=(b.tenant_id,b.subject,copyq.request_key,copyq.generation,copyq.producer,'A06','A06_fact_checked_copy',copyq.draft_sha256)
    AND a.provenance='AGENT_ARTIFACT' AND v.actor_id=copyq.reviewer AND v.actor_role='A15' AND v.kind='A15_exact_artifact_verdict' AND v.provenance='INDEPENDENT_VERDICT' AND v.verdict='PASS'
    AND (v.target_id,v.target_sha256,v.target_producer)=(a.receipt_id,a.digest,a.actor_id)
    AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id) AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE'
    AND a.actor_id<>v.actor_id AND e.actor_id NOT IN (a.actor_id,v.actor_id)
    AND pm.active AND pm.member_role='artifact_producer_A06' AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence';
      IF witnesses<>1 THEN copy_review:=NULL;END IF;
     END IF;
    END IF;
   ELSIF q.state IN ('PLANNED','RETRY_WAIT') THEN st:='WAIT_EXISTING_AUTHORITY';
   ELSE st:=q.state;END IF;
  END IF;
  report:=report||jsonb_build_array(jsonb_build_object('role',rr.role,'dependency',rr.dependency,'state',st,'job',j,'review',verdict,'fixture_only',st='EXACT_FIXTURE_MEDIA_ACCEPTED','digest',CASE WHEN st IN ('EXACT_DRAFT_ACCEPTED','EXACT_FIXTURE_MEDIA_ACCEPTED') THEN q.draft_sha256 ELSE NULL END));
 END LOOP;
 report:=report||jsonb_build_array(jsonb_build_object('role','A15','dependency','PER_ARTIFACT','state','INDEPENDENT_REVIEWS','verified',n,'required',15,'materialized_copy_verified',copy_review IS NOT NULL,'materialized_copy_review',copy_review));
 h:=encode(sha256(convert_to(report::text,'UTF8')),'hex');
 SELECT * INTO old FROM snapshot_v1.full_round_journal WHERE reader_login=session_user ORDER BY revision DESC LIMIT 1;
 IF NOT FOUND OR old.state_sha<>h THEN
  INSERT INTO snapshot_v1.full_round_journal(reader_login,revision,state_sha,state) VALUES(session_user,coalesce(old.revision,0)+1,h,report);
 END IF;
 RETURN report;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.full_round_revoke_lock(),snapshot_v1.full_round_role_rules(),snapshot_v1.full_round_tick() FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_strategy_full_round_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.full_round_tick() TO customer_strategy_full_round_reader;
COMMIT;
