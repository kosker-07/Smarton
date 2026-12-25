-- Review-only actual A06 deterministic-copy child handoff to media.
-- Does not alter A06, A03, original five, provider dispatch, or old vault.
-- Install only after the exact copy-child and media execution proposals;
-- refuse a pre-existing media mapping rather than rewriting any predecessor.
BEGIN;
DO $p$ BEGIN
 IF to_regprocedure('snapshot_v1.specialist_copy_lineage(text,text,text)') IS NULL OR
 to_regprocedure('snapshot_v1.media_canonical_dependencies(text,text,text,text)') IS NULL OR
 EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_media_job) THEN RAISE EXCEPTION 'media actual-copy handoff prerequisites';END IF;
END $p$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ DECLARE p text;
 who constant text:='session_user IN (''snapshot_owner'',''customer_strategy_specialist_owner'',''customer_strategy_specialist_planner'',''media_gateway_runtime'',''media_budget_reserver'',''media_canonical_operator'',''media_asset_custodian'',''queue_reviewer'',''artifact_writer'',''artifact_evidence_writer'',''artifact_reviewer'')';
 sc constant text:='tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND job_id LIKE ''sp1-%-A06''';
 ts constant text:='tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''')';
 bs constant text:='b.tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND b.subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND b.job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND b.role=''A06''';
BEGIN
 FOREACH p IN ARRAY ARRAY['specialist_source_binding','specialist_source_revoked'] LOOP
  EXECUTE format('CREATE POLICY media_actual_copy_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s AND %s)',p,sc,who);
  EXECUTE format('CREATE POLICY media_actual_copy_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s AND %s) WITH CHECK(false)',p,sc,who);
 END LOOP;
 p:=ts||' AND '||who||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=source.source_ref)';
 EXECUTE format('CREATE POLICY media_actual_copy_read ON snapshot_v1.source FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY media_actual_copy_lock ON snapshot_v1.source FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
 p:=ts||' AND '||who||' AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=read_grant.source_ref)';
 EXECUTE format('CREATE POLICY media_actual_copy_read ON snapshot_v1.read_grant FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY media_actual_copy_lock ON snapshot_v1.read_grant FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
END $p$;
-- Equivalent closed source checks to the accepted A06 lineage, but a separate
-- private media-only resolver. Do not widen the original A03 resolver ACL.
CREATE FUNCTION snapshot_v1.media_actual_copy_lineage(t text,s text,k text)
 RETURNS TABLE(copy_job text,copy_digest text,copy_review_id text,plan_digest text,plan_review_id text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p text;child text;q snapshot_v1.queue_job%ROWTYPE;b snapshot_v1.specialist_source_binding%ROWTYPE;
BEGIN
 IF session_user NOT IN ('snapshot_owner','customer_strategy_specialist_owner','customer_strategy_specialist_planner','media_gateway_runtime','media_budget_reserver','media_canonical_operator','media_asset_custodian','queue_reviewer','artifact_writer','artifact_evidence_writer','artifact_reviewer')
 OR k IS NULL OR k!~'^[a-f0-9]{48}$' THEN RETURN;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 p:='sp1-'||k||'-A06';child:='copy1-'||p;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(t,s,p);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.deadline<=clock_timestamp() THEN RETURN;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',p,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,p,'A06',q.producer) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR b.source_sha IS DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs)
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,p))
 OR jsonb_array_length(b.inputs)<>4 OR EXISTS(SELECT 1 FROM snapshot_v1.specialist_source_rules() rule WHERE rule.role='A06' AND NOT EXISTS(
 SELECT 1 FROM jsonb_array_elements(b.inputs) i WHERE (i->>'kind',i->>'provenance')=(rule.kind,rule.provenance) AND i->>'source_ref' IS NOT NULL AND i->>'producer_role' IS NULL)) THEN RETURN;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject,member_role,active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE;
 IF NOT FOUND THEN RETURN;END IF;
 IF EXISTS(SELECT FROM jsonb_array_elements(b.inputs) i WHERE NOT EXISTS(
 SELECT 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
 WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active
 AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g)) THEN RETURN;END IF;
 RETURN QUERY WITH exact AS (
 SELECT child AS cj,bx.digest AS cd,bx.review_id AS cr,a.digest AS pd,a.review_id AS pr,count(*) OVER() AS n
 FROM snapshot_v1.specialist_accepted(t,s,p,'A06','A06_copy_reference_plan') a
 CROSS JOIN snapshot_v1.specialist_accepted(t,s,child,'A06','A06_fact_checked_copy') bx
 JOIN snapshot_v1.queue_job x ON (x.tenant_id,x.subject,x.request_key)=(t,s,child)
 WHERE x.predecessor=p AND x.deadline=q.deadline AND x.created_at=q.created_at-interval '1 microsecond'
 AND x.producer=q.producer AND a.digest<>bx.digest AND a.review_id<>bx.review_id)
 SELECT e.cj,e.cd,e.cr,e.pd,e.pr FROM exact e WHERE e.n=1;
END $f$;
REVOKE ALL ON FUNCTION snapshot_v1.media_actual_copy_lineage(text,text,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.plan_customer_strategy_media(s text,k text) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;u snapshot_v1.customer_strategy_run%ROWTYPE;t text;n integer;
BEGIN
 IF session_user<>'customer_strategy_specialist_planner' THEN RETURN 'REFUSED';END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal('START');IF NOT FOUND THEN RETURN 'REFUSED';END IF;t:=p.tenant_id;
 IF NOT snapshot_v1.media_plan_current(t,s,k) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.media_actual_copy_lineage(t,s,k)) THEN RETURN 'REFUSED';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('media-plan:'||t||':'||s||':'||k,0));
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR u.operator<>p.actor OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.request_key,x.role)=(t,s,k,'A06')) THEN RETURN 'REFUSED';END IF;
 SELECT count(*) INTO n FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF n=2 THEN RETURN 'ALREADY';ELSIF n<>0 THEN RETURN 'REFUSED';END IF;
 INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,predecessor,created_at,deadline)
 VALUES(t,s,'md1-'||k||'-A04','copy1-sp1-'||k||'-A06',u.started_at-interval '30 microseconds',u.deadline),
 (t,s,'md1-'||k||'-A05','md1-'||k||'-A04',u.started_at-interval '29 microseconds',u.deadline);
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,'md1-'||k||'-A04',0,'PLANNED'),(t,s,'md1-'||k||'-A05',0,'PLANNED');
 INSERT INTO snapshot_v1.customer_strategy_media_job VALUES(t,s,k,'A04','md1-'||k||'-A04'),(t,s,k,'A05','md1-'||k||'-A05');
 IF NOT snapshot_v1.media_plan_current(t,s,k) OR NOT EXISTS(SELECT 1 FROM snapshot_v1.media_actual_copy_lineage(t,s,k)) THEN RAISE EXCEPTION 'media plan expired';END IF;
 RETURN 'PLANNED';
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.media_job_current(t text,s text,j text,r text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_media_job%ROWTYPE;a media_v1.account%ROWTYPE;p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner') THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal(CASE WHEN session_user='customer_strategy_specialist_owner' THEN 'POLICY' ELSE 'START' END);
 IF NOT FOUND OR p.tenant_id<>t THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,r);
 IF NOT FOUND OR NOT snapshot_v1.media_plan_current(t,s,m.request_key) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.media_actual_copy_lineage(t,s,m.request_key)) THEN RETURN false;END IF;
 IF r='A05' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,'md1-'||m.request_key||'-A04','A04','A04_approved_image_artifact')) THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);
 SELECT * INTO a FROM media_v1.account x WHERE x.tenant_id=t AND x.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date FOR SHARE;
 RETURN FOUND AND a.active AND a.valid_until>clock_timestamp() AND least(a.cap_microusd,a.funded_microusd)>a.held_microusd;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.media_canonical_dependencies(t text,s text,j text,r text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_media_job%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF r IS NULL OR r NOT IN ('A04','A05') THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,r);
 IF NOT FOUND OR NOT snapshot_v1.media_plan_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j);
 IF NOT FOUND OR q.deadline<=clock_timestamp() OR q.predecessor<>(CASE WHEN r='A04' THEN 'copy1-sp1-'||m.request_key||'-A06' ELSE 'md1-'||m.request_key||'-A04' END) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.media_actual_copy_lineage(t,s,m.request_key)) THEN RETURN false;END IF;
 IF r='A05' THEN
  PERFORM set_config('smarton.tenant',t,true);
  IF NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,'md1-'||m.request_key||'-A04','A04','A04_approved_image_artifact') v
    JOIN media_v1.canonical_asset a ON (a.tenant_id,a.subject,a.job_id,a.digest)=(t,s,'md1-'||m.request_key||'-A04',v.digest)
    WHERE a.fixture_only AND a.digest=encode(sha256(a.content),'hex')) THEN RETURN false;END IF;
 END IF;
 RETURN true;
END $f$;
CREATE OR REPLACE FUNCTION media_v1.canonical_launch_gate() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_media_job%ROWTYPE;g record;copy_row record;img record;a media_v1.account%ROWTYPE;q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF NEW.job_id NOT LIKE 'md1-%' THEN RETURN NEW;END IF;
 IF session_user<>'snapshot_owner' OR NEW.credential_environment<>'development' OR NOT NEW.active
 OR NOT snapshot_v1.media_canonical_dependencies(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.role) THEN RAISE EXCEPTION 'media fixture launch denied';END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.job_key)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id);
 IF q.state<>'PLANNED' OR q.generation<>0 OR NEW.lease_generation<>1 OR NEW.request_deadline>extract(epoch FROM q.deadline) THEN RAISE EXCEPTION 'media fixture launch denied';END IF;
 SELECT * INTO g FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,m.request_key,'GM','GM_strategy');
 SELECT copy_digest AS digest INTO copy_row FROM snapshot_v1.media_actual_copy_lineage(NEW.tenant_id,NEW.subject,m.request_key);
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
COMMIT;
