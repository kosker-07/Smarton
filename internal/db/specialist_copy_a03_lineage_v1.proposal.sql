-- Review-only narrow A03 exact deterministic copy lineage.
-- No change to broker, transport, provider grants, first-four or GM code.
BEGIN;
DO $guard$
BEGIN
 IF to_regprocedure('snapshot_v1.specialist_copy_child_guard()') IS NULL
 OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job WHERE request_key LIKE 'copy1-sp1-%')
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_copy_child_guard()') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old3$
DECLARE parent_key text; q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF NEW.request_key NOT LIKE 'copy1-sp1-%' THEN RETURN NEW;END IF;
 parent_key:=substring(NEW.request_key from 7);
 IF NEW.request_key !~ '^copy1-sp1-[a-f0-9]{48}-A06
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old1$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,snapshot_v1.specialist_stage_key(m.request_key,'A06'),'A06','A06_fact_checked_copy'));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $old1$)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old2$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$old2$)
 OR EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE p.oid IN (to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)'),to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)')) AND a.grantee<>p.proowner)
 THEN RAISE EXCEPTION 'exact old specialist gate prerequisites';END IF;
END $guard$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- Queue reviewer gains no raw rights. A definer-only exact parent A06 scope
-- is usable only for current downstream independent acceptance.
DO $read$ DECLARE p text;
 sc constant text:='session_user=''queue_reviewer'' AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND job_id LIKE ''sp1-%-A06''';
 ts constant text:='session_user=''queue_reviewer'' AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''')';
 bs constant text:='b.tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND b.subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND b.job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND b.role=''A06''';
BEGIN
 FOREACH p IN ARRAY ARRAY['specialist_source_binding','specialist_source_revoked'] LOOP
  EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',p,sc);
  EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p,sc);
 END LOOP;
 p:=ts||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=source.source_ref)';
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.source FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.source FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
 p:=ts||' AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=read_grant.source_ref)';
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.read_grant FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.read_grant FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
END $read$;

-- A06's four source refs are exclusively non-artifact; current bound inputs
-- must still exist, retain reviewed tuple and grants, and be unrevoked.
CREATE FUNCTION snapshot_v1.specialist_copy_parent_sources_current(t text,s text,j text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE;
BEGIN
 IF session_user NOT IN ('queue_runtime','queue_reviewer','role_attempt_runtime') OR j!~'^sp1-[a-f0-9]{48}-A06$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,'A06',w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR b.source_sha IS DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs)
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 OR jsonb_array_length(b.inputs)<>4 OR EXISTS(SELECT 1 FROM snapshot_v1.specialist_source_rules() rule WHERE rule.role='A06' AND NOT EXISTS(
  SELECT 1 FROM jsonb_array_elements(b.inputs) i WHERE (i->>'kind',i->>'provenance')=(rule.kind,rule.provenance)
   AND i->>'source_ref' IS NOT NULL AND i->>'producer_role' IS NULL)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject,member_role,active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM jsonb_array_elements(b.inputs) i WHERE NOT EXISTS(
  SELECT 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (g.tenant_id,g.source_ref)=(z.tenant_id,z.source_ref)
  WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active
    AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g)) THEN RETURN false;END IF;
 RETURN true;
END $f$;

CREATE FUNCTION snapshot_v1.specialist_copy_lineage(t text,s text,k text)
 RETURNS TABLE(copy_job text,copy_digest text,copy_review_id text,plan_digest text,plan_review_id text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p text; q snapshot_v1.queue_job%ROWTYPE;child text;
BEGIN
 IF session_user NOT IN ('queue_runtime','queue_reviewer','role_attempt_runtime') OR k!~'^[a-f0-9]{48}$' THEN RETURN;END IF;
 p:=snapshot_v1.specialist_stage_key(k,'A06');child:='copy1-'||p;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(t,s,p);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR NOT snapshot_v1.specialist_copy_parent_sources_current(t,s,p,q.producer) THEN RETURN;END IF;
 RETURN QUERY WITH exact AS (
 SELECT child AS cj,b.digest AS cd,b.review_id AS cr,a.digest AS pd,a.review_id AS pr,count(*) OVER() AS n
 FROM snapshot_v1.specialist_accepted(t,s,p,'A06','A06_copy_reference_plan') a
 CROSS JOIN snapshot_v1.specialist_accepted(t,s,child,'A06','A06_fact_checked_copy') b
 JOIN snapshot_v1.queue_job x ON (x.tenant_id,x.subject,x.request_key)=(t,s,child)
 WHERE x.predecessor=p AND x.deadline=q.deadline AND x.created_at=q.created_at-interval '1 microsecond'
 AND x.producer=q.producer AND a.digest<>b.digest AND a.review_id<>b.review_id)
 SELECT e.cj,e.cd,e.cr,e.pd,e.pr FROM exact e WHERE e.n=1;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_current(t text,s text,j text,role_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_copy_lineage(t,s,m.request_key));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_claim_source_current(t text,s text,j text,st text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int; lineage record; run_key text;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 IF st='A03' THEN
   SELECT m.request_key INTO run_key FROM snapshot_v1.customer_strategy_specialist_job m WHERE (m.tenant_id,m.subject,m.job_key,m.role)=(t,s,j,'A03');
   IF NOT FOUND THEN RETURN false;END IF;
   SELECT * INTO lineage FROM snapshot_v1.specialist_copy_lineage(t,s,run_key);
   IF NOT FOUND THEN RETURN false;END IF;
 END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   IF st='A03' THEN
    IF i->>'kind'='GM_strategy_brief' AND (a.job_key,a.kind) IS DISTINCT FROM (run_key,'GM_strategy') THEN RETURN false;END IF;
    IF i->>'kind'='A06_fact_checked_copy' AND (a.job_key,a.kind,a.digest) IS DISTINCT FROM (lineage.copy_job,'A06_fact_checked_copy',lineage.copy_digest) THEN RETURN false;END IF;
    IF i->>'kind'='A15_exact_artifact_verdict' AND (a.job_key,a.receipt_id) IS DISTINCT FROM (lineage.copy_job,lineage.copy_review_id) THEN RETURN false;END IF;
   END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_copy_child_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE parent_key text; q snapshot_v1.queue_job%ROWTYPE;
BEGIN
 IF NEW.request_key NOT LIKE 'copy1-sp1-%' THEN RETURN NEW;END IF;
 parent_key:=substring(NEW.request_key from 7);
 IF NEW.request_key !~ '^copy1-sp1-[a-f0-9]{48}-A06(text,text,text,text),snapshot_v1.specialist_copy_lineage(text,text,text) FROM PUBLIC;
COMMIT;
 OR NEW.predecessor IS DISTINCT FROM parent_key
  OR session_user NOT IN ('queue_runtime','queue_reviewer','customer_strategy_specialist_planner') THEN RETURN NULL;END IF;
 PERFORM snapshot_v1.specialist_scope(NEW.tenant_id,NEW.subject);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(NEW.tenant_id,NEW.subject,parent_key);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.deadline<>NEW.deadline OR q.deadline<=clock_timestamp()
  OR NOT snapshot_v1.specialist_job_current(NEW.tenant_id,NEW.subject,parent_key,'A06')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,parent_key,'A06','A06_copy_reference_plan')) THEN RETURN NULL;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'customer_strategy_specialist_planner' OR NEW.state<>'PLANNED' OR NEW.generation<>0 OR NEW.revision<>0 OR NEW.created_at<>q.created_at-interval '1 microsecond' THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF (NEW.predecessor,NEW.deadline) IS DISTINCT FROM (OLD.predecessor,OLD.deadline) THEN RETURN NULL;END IF;
 IF NEW.state IS NOT DISTINCT FROM OLD.state THEN
  IF (NEW.generation,NEW.lease_owner,NEW.lease_until,NEW.producer,NEW.reviewer,NEW.draft_sha256,NEW.revision)
     IS DISTINCT FROM (OLD.generation,OLD.lease_owner,OLD.lease_until,OLD.producer,OLD.reviewer,OLD.draft_sha256,OLD.revision) THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF NEW.state IN ('RUNNING','REVIEW_PENDING') THEN
  IF session_user<>'queue_runtime' OR NOT snapshot_v1.specialist_job_claim_source_current(NEW.tenant_id,NEW.subject,parent_key,'A06',q.producer) THEN RETURN NULL;END IF;
  IF NEW.state='RUNNING' AND (OLD.state<>'PLANNED' OR NEW.generation<>1 OR NEW.lease_owner IS DISTINCT FROM q.producer OR NEW.lease_until>NEW.deadline) THEN RETURN NULL;END IF;
  IF NEW.state='REVIEW_PENDING' AND (OLD.state<>'RUNNING' OR NEW.producer IS DISTINCT FROM q.producer) THEN RETURN NULL;END IF;
 ELSIF NEW.state='ACCEPTED' THEN
  IF session_user<>'queue_reviewer' OR OLD.state<>'REVIEW_PENDING' OR NEW.producer IS DISTINCT FROM q.producer
   OR NOT EXISTS(
   SELECT 1 FROM snapshot_v1.artifact_receipt a
   JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
   JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
   JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
   JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
   JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
   WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.generation)
    AND a.kind='A06_fact_checked_copy' AND a.actor_id=NEW.producer AND a.digest=NEW.draft_sha256 AND a.actor_role='A06' AND a.provenance='AGENT_ARTIFACT'
    AND v.actor_id=NEW.reviewer AND v.actor_role='A15' AND v.provenance='INDEPENDENT_VERDICT' AND v.kind='A15_exact_artifact_verdict' AND v.verdict='PASS'
    AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
    AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id AND e.actor_role='EVIDENCE' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.kind='exact_test_evidence'
    AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id
    AND pm.active AND pm.member_role='artifact_producer_A06' AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
   FOR SHARE OF pm,rm,em) THEN RETURN NULL;END IF;
 END IF;
 RETURN NEW;
END $old3$)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old1$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,snapshot_v1.specialist_stage_key(m.request_key,'A06'),'A06','A06_fact_checked_copy'));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $old1$)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old2$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$old2$)
 OR EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE p.oid IN (to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)'),to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)')) AND a.grantee<>p.proowner)
 THEN RAISE EXCEPTION 'exact old specialist gate prerequisites';END IF;
END $guard$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- Queue reviewer gains no raw rights. A definer-only exact parent A06 scope
-- is usable only for current downstream independent acceptance.
DO $read$ DECLARE p text;
 sc constant text:='session_user=''queue_reviewer'' AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND job_id LIKE ''sp1-%-A06''';
 ts constant text:='session_user=''queue_reviewer'' AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''')';
 bs constant text:='b.tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND b.subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND b.job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND b.role=''A06''';
BEGIN
 FOREACH p IN ARRAY ARRAY['specialist_source_binding','specialist_source_revoked'] LOOP
  EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',p,sc);
  EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p,sc);
 END LOOP;
 p:=ts||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=source.source_ref)';
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.source FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.source FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
 p:=ts||' AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=read_grant.source_ref)';
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.read_grant FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.read_grant FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
END $read$;

-- A06's four source refs are exclusively non-artifact; current bound inputs
-- must still exist, retain reviewed tuple and grants, and be unrevoked.
CREATE FUNCTION snapshot_v1.specialist_copy_parent_sources_current(t text,s text,j text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE;
BEGIN
 IF session_user NOT IN ('queue_runtime','queue_reviewer','role_attempt_runtime') OR j!~'^sp1-[a-f0-9]{48}-A06$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,'A06',w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR b.source_sha IS DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs)
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 OR jsonb_array_length(b.inputs)<>4 OR EXISTS(SELECT 1 FROM snapshot_v1.specialist_source_rules() rule WHERE rule.role='A06' AND NOT EXISTS(
  SELECT 1 FROM jsonb_array_elements(b.inputs) i WHERE (i->>'kind',i->>'provenance')=(rule.kind,rule.provenance)
   AND i->>'source_ref' IS NOT NULL AND i->>'producer_role' IS NULL)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject,member_role,active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM jsonb_array_elements(b.inputs) i WHERE NOT EXISTS(
  SELECT 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (g.tenant_id,g.source_ref)=(z.tenant_id,z.source_ref)
  WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active
    AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g)) THEN RETURN false;END IF;
 RETURN true;
END $f$;

CREATE FUNCTION snapshot_v1.specialist_copy_lineage(t text,s text,k text)
 RETURNS TABLE(copy_job text,copy_digest text,copy_review_id text,plan_digest text,plan_review_id text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p text; q snapshot_v1.queue_job%ROWTYPE;child text;
BEGIN
 IF session_user NOT IN ('queue_runtime','queue_reviewer','role_attempt_runtime') OR k!~'^[a-f0-9]{48}$' THEN RETURN;END IF;
 p:=snapshot_v1.specialist_stage_key(k,'A06');child:='copy1-'||p;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(t,s,p);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR NOT snapshot_v1.specialist_copy_parent_sources_current(t,s,p,q.producer) THEN RETURN;END IF;
 RETURN QUERY WITH exact AS (
 SELECT child AS cj,b.digest AS cd,b.review_id AS cr,a.digest AS pd,a.review_id AS pr,count(*) OVER() AS n
 FROM snapshot_v1.specialist_accepted(t,s,p,'A06','A06_copy_reference_plan') a
 CROSS JOIN snapshot_v1.specialist_accepted(t,s,child,'A06','A06_fact_checked_copy') b
 JOIN snapshot_v1.queue_job x ON (x.tenant_id,x.subject,x.request_key)=(t,s,child)
 WHERE x.predecessor=p AND x.deadline=q.deadline AND x.created_at=q.created_at-interval '1 microsecond'
 AND x.producer=q.producer AND a.digest<>b.digest AND a.review_id<>b.review_id)
 SELECT e.cj,e.cd,e.cr,e.pd,e.pr FROM exact e WHERE e.n=1;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_current(t text,s text,j text,role_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_copy_lineage(t,s,m.request_key));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_claim_source_current(t text,s text,j text,st text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int; lineage record; run_key text;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 IF st='A03' THEN
   SELECT m.request_key INTO run_key FROM snapshot_v1.customer_strategy_specialist_job m WHERE (m.tenant_id,m.subject,m.job_key,m.role)=(t,s,j,'A03');
   IF NOT FOUND THEN RETURN false;END IF;
   SELECT * INTO lineage FROM snapshot_v1.specialist_copy_lineage(t,s,run_key);
   IF NOT FOUND THEN RETURN false;END IF;
 END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   IF st='A03' THEN
    IF i->>'kind'='GM_strategy_brief' AND (a.job_key,a.kind) IS DISTINCT FROM (run_key,'GM_strategy') THEN RETURN false;END IF;
    IF i->>'kind'='A06_fact_checked_copy' AND (a.job_key,a.kind,a.digest) IS DISTINCT FROM (lineage.copy_job,'A06_fact_checked_copy',lineage.copy_digest) THEN RETURN false;END IF;
    IF i->>'kind'='A15_exact_artifact_verdict' AND (a.job_key,a.receipt_id) IS DISTINCT FROM (lineage.copy_job,lineage.copy_review_id) THEN RETURN false;END IF;
   END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.specialist_copy_parent_sources_current(text,text,text,text),snapshot_v1.specialist_copy_lineage(text,text,text) FROM PUBLIC;
COMMIT;
 OR NEW.predecessor IS DISTINCT FROM parent_key
  OR session_user NOT IN ('queue_runtime','queue_reviewer','customer_strategy_specialist_planner') THEN RETURN NULL;END IF;
 PERFORM snapshot_v1.specialist_scope(NEW.tenant_id,NEW.subject);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(NEW.tenant_id,NEW.subject,parent_key);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.deadline<>NEW.deadline OR q.deadline<=clock_timestamp()
  OR NOT snapshot_v1.specialist_job_current(NEW.tenant_id,NEW.subject,parent_key,'A06')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,parent_key,'A06','A06_copy_reference_plan')) THEN RETURN NULL;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'customer_strategy_specialist_planner' OR NEW.state<>'PLANNED' OR NEW.generation<>0 OR NEW.revision<>0 OR NEW.created_at<>q.created_at-interval '1 microsecond' THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF (NEW.predecessor,NEW.deadline) IS DISTINCT FROM (OLD.predecessor,OLD.deadline) THEN RETURN NULL;END IF;
 IF NEW.state IS NOT DISTINCT FROM OLD.state THEN
  IF (NEW.generation,NEW.lease_owner,NEW.lease_until,NEW.producer,NEW.reviewer,NEW.draft_sha256,NEW.revision)
     IS DISTINCT FROM (OLD.generation,OLD.lease_owner,OLD.lease_until,OLD.producer,OLD.reviewer,OLD.draft_sha256,OLD.revision) THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF NEW.state IN ('RUNNING','REVIEW_PENDING') THEN
  IF session_user<>'queue_runtime' OR NOT snapshot_v1.specialist_job_claim_source_current(NEW.tenant_id,NEW.subject,parent_key,'A06',q.producer) THEN RETURN NULL;END IF;
  IF NEW.state='RUNNING' AND (OLD.state<>'PLANNED' OR NEW.generation<>1 OR NEW.lease_owner IS DISTINCT FROM q.producer OR NEW.lease_until>NEW.deadline) THEN RETURN NULL;END IF;
  IF NEW.state='REVIEW_PENDING' AND (OLD.state<>'RUNNING' OR NEW.producer IS DISTINCT FROM q.producer) THEN RETURN NULL;END IF;
 ELSIF NEW.state='ACCEPTED' THEN
  IF session_user<>'queue_reviewer' OR OLD.state<>'REVIEW_PENDING' OR NEW.producer IS DISTINCT FROM q.producer
   OR NOT snapshot_v1.specialist_copy_parent_sources_current(NEW.tenant_id,NEW.subject,parent_key,q.producer)
   OR NOT EXISTS(
   SELECT 1 FROM snapshot_v1.artifact_receipt a
   JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
   JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
   JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
   JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
   JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
   WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.generation)
    AND a.kind='A06_fact_checked_copy' AND a.actor_id=NEW.producer AND a.digest=NEW.draft_sha256 AND a.actor_role='A06' AND a.provenance='AGENT_ARTIFACT'
    AND v.actor_id=NEW.reviewer AND v.actor_role='A15' AND v.provenance='INDEPENDENT_VERDICT' AND v.kind='A15_exact_artifact_verdict' AND v.verdict='PASS'
    AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
    AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id AND e.actor_role='EVIDENCE' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.kind='exact_test_evidence'
    AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id
    AND pm.active AND pm.member_role='artifact_producer_A06' AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
   FOR SHARE OF pm,rm,em) THEN RETURN NULL;END IF;
 END IF;
 RETURN NEW;
END $f$;
REVOKE ALL ON FUNCTION snapshot_v1.specialist_copy_parent_sources_current(text,text,text,text),snapshot_v1.specialist_copy_lineage(text,text,text) FROM PUBLIC;
COMMIT;
 OR NEW.predecessor IS DISTINCT FROM parent_key
  OR session_user NOT IN ('queue_runtime','queue_reviewer','customer_strategy_specialist_planner') THEN RETURN NULL;END IF;
 PERFORM snapshot_v1.specialist_scope(NEW.tenant_id,NEW.subject);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(NEW.tenant_id,NEW.subject,parent_key);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.deadline<>NEW.deadline OR q.deadline<=clock_timestamp()
  OR NOT snapshot_v1.specialist_job_current(NEW.tenant_id,NEW.subject,parent_key,'A06')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(NEW.tenant_id,NEW.subject,parent_key,'A06','A06_copy_reference_plan')) THEN RETURN NULL;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'customer_strategy_specialist_planner' OR NEW.state<>'PLANNED' OR NEW.generation<>0 OR NEW.revision<>0 OR NEW.created_at<>q.created_at-interval '1 microsecond' THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF (NEW.predecessor,NEW.deadline) IS DISTINCT FROM (OLD.predecessor,OLD.deadline) THEN RETURN NULL;END IF;
 IF NEW.state IS NOT DISTINCT FROM OLD.state THEN
  IF (NEW.generation,NEW.lease_owner,NEW.lease_until,NEW.producer,NEW.reviewer,NEW.draft_sha256,NEW.revision)
     IS DISTINCT FROM (OLD.generation,OLD.lease_owner,OLD.lease_until,OLD.producer,OLD.reviewer,OLD.draft_sha256,OLD.revision) THEN RETURN NULL;END IF;
  RETURN NEW;
 END IF;
 IF NEW.state IN ('RUNNING','REVIEW_PENDING') THEN
  IF session_user<>'queue_runtime' OR NOT snapshot_v1.specialist_job_claim_source_current(NEW.tenant_id,NEW.subject,parent_key,'A06',q.producer) THEN RETURN NULL;END IF;
  IF NEW.state='RUNNING' AND (OLD.state<>'PLANNED' OR NEW.generation<>1 OR NEW.lease_owner IS DISTINCT FROM q.producer OR NEW.lease_until>NEW.deadline) THEN RETURN NULL;END IF;
  IF NEW.state='REVIEW_PENDING' AND (OLD.state<>'RUNNING' OR NEW.producer IS DISTINCT FROM q.producer) THEN RETURN NULL;END IF;
 ELSIF NEW.state='ACCEPTED' THEN
  IF session_user<>'queue_reviewer' OR OLD.state<>'REVIEW_PENDING' OR NEW.producer IS DISTINCT FROM q.producer
   OR NOT EXISTS(
   SELECT 1 FROM snapshot_v1.artifact_receipt a
   JOIN snapshot_v1.artifact_receipt v ON (v.tenant_id,v.job_subject,v.job_key,v.generation)=(a.tenant_id,a.job_subject,a.job_key,a.generation)
   JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
   JOIN snapshot_v1.membership pm ON (pm.tenant_id,pm.subject)=(a.tenant_id,a.actor_id)
   JOIN snapshot_v1.membership rm ON (rm.tenant_id,rm.subject)=(v.tenant_id,v.actor_id)
   JOIN snapshot_v1.membership em ON (em.tenant_id,em.subject)=(e.tenant_id,e.actor_id)
   WHERE (a.tenant_id,a.job_subject,a.job_key,a.generation)=(NEW.tenant_id,NEW.subject,NEW.request_key,NEW.generation)
    AND a.kind='A06_fact_checked_copy' AND a.actor_id=NEW.producer AND a.digest=NEW.draft_sha256 AND a.actor_role='A06' AND a.provenance='AGENT_ARTIFACT'
    AND v.actor_id=NEW.reviewer AND v.actor_role='A15' AND v.provenance='INDEPENDENT_VERDICT' AND v.kind='A15_exact_artifact_verdict' AND v.verdict='PASS'
    AND v.target_id=a.receipt_id AND v.target_sha256=a.digest AND v.target_producer=a.actor_id
    AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id AND e.actor_role='EVIDENCE' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND e.kind='exact_test_evidence'
    AND e.target_id=a.receipt_id AND e.target_sha256=a.digest AND e.target_producer=a.actor_id
    AND pm.active AND pm.member_role='artifact_producer_A06' AND rm.active AND rm.member_role='artifact_reviewer_A15' AND em.active AND em.member_role='artifact_evidence'
   FOR SHARE OF pm,rm,em) THEN RETURN NULL;END IF;
 END IF;
 RETURN NEW;
END $old3$)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old1$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,snapshot_v1.specialist_stage_key(m.request_key,'A06'),'A06','A06_fact_checked_copy'));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $old1$)
 OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid=to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') AND r.rolname='snapshot_owner' AND p.prosecdef AND p.prosrc=$old2$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$old2$)
 OR EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE p.oid IN (to_regprocedure('snapshot_v1.specialist_job_current(text,text,text,text)'),to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)')) AND a.grantee<>p.proowner)
 THEN RAISE EXCEPTION 'exact old specialist gate prerequisites';END IF;
END $guard$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- Queue reviewer gains no raw rights. A definer-only exact parent A06 scope
-- is usable only for current downstream independent acceptance.
DO $read$ DECLARE p text;
 sc constant text:='session_user=''queue_reviewer'' AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND job_id LIKE ''sp1-%-A06''';
 ts constant text:='session_user=''queue_reviewer'' AND tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''')';
 bs constant text:='b.tenant_id=nullif(current_setting(''smarton.specialist_source_tenant'',true),'''') AND b.subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND b.job_id=nullif(current_setting(''smarton.specialist_source_job'',true),'''') AND b.role=''A06''';
BEGIN
 FOREACH p IN ARRAY ARRAY['specialist_source_binding','specialist_source_revoked'] LOOP
  EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(%s)',p,sc);
  EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p,sc);
 END LOOP;
 p:=ts||' AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=source.source_ref)';
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.source FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.source FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
 p:=ts||' AND subject=nullif(current_setting(''smarton.specialist_source_subject'',true),'''') AND EXISTS(SELECT FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i WHERE '||bs||' AND i->>''source_ref''=read_grant.source_ref)';
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_read ON snapshot_v1.read_grant FOR SELECT TO snapshot_owner USING(%s)',p);
 EXECUTE format('CREATE POLICY copy_lineage_reviewer_lock ON snapshot_v1.read_grant FOR UPDATE TO snapshot_owner USING(%s) WITH CHECK(false)',p);
END $read$;

-- A06's four source refs are exclusively non-artifact; current bound inputs
-- must still exist, retain reviewed tuple and grants, and be unrevoked.
CREATE FUNCTION snapshot_v1.specialist_copy_parent_sources_current(t text,s text,j text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE;
BEGIN
 IF session_user NOT IN ('queue_runtime','queue_reviewer','role_attempt_runtime') OR j!~'^sp1-[a-f0-9]{48}-A06$' THEN RETURN false;END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,'A06',w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR b.source_sha IS DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs)
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 OR jsonb_array_length(b.inputs)<>4 OR EXISTS(SELECT 1 FROM snapshot_v1.specialist_source_rules() rule WHERE rule.role='A06' AND NOT EXISTS(
  SELECT 1 FROM jsonb_array_elements(b.inputs) i WHERE (i->>'kind',i->>'provenance')=(rule.kind,rule.provenance)
   AND i->>'source_ref' IS NOT NULL AND i->>'producer_role' IS NULL)) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject,member_role,active)=(t,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM jsonb_array_elements(b.inputs) i WHERE NOT EXISTS(
  SELECT 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (g.tenant_id,g.source_ref)=(z.tenant_id,z.source_ref)
  WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active
    AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g)) THEN RETURN false;END IF;
 RETURN true;
END $f$;

CREATE FUNCTION snapshot_v1.specialist_copy_lineage(t text,s text,k text)
 RETURNS TABLE(copy_job text,copy_digest text,copy_review_id text,plan_digest text,plan_review_id text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p text; q snapshot_v1.queue_job%ROWTYPE;child text;
BEGIN
 IF session_user NOT IN ('queue_runtime','queue_reviewer','role_attempt_runtime') OR k!~'^[a-f0-9]{48}$' THEN RETURN;END IF;
 p:=snapshot_v1.specialist_stage_key(k,'A06');child:='copy1-'||p;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(t,s,p);
 IF NOT FOUND OR q.state<>'ACCEPTED' OR NOT snapshot_v1.specialist_copy_parent_sources_current(t,s,p,q.producer) THEN RETURN;END IF;
 RETURN QUERY WITH exact AS (
 SELECT child AS cj,b.digest AS cd,b.review_id AS cr,a.digest AS pd,a.review_id AS pr,count(*) OVER() AS n
 FROM snapshot_v1.specialist_accepted(t,s,p,'A06','A06_copy_reference_plan') a
 CROSS JOIN snapshot_v1.specialist_accepted(t,s,child,'A06','A06_fact_checked_copy') b
 JOIN snapshot_v1.queue_job x ON (x.tenant_id,x.subject,x.request_key)=(t,s,child)
 WHERE x.predecessor=p AND x.deadline=q.deadline AND x.created_at=q.created_at-interval '1 microsecond'
 AND x.producer=q.producer AND a.digest<>b.digest AND a.review_id<>b.review_id)
 SELECT e.cj,e.cd,e.cr,e.pd,e.pr FROM exact e WHERE e.n=1;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_current(t text,s text,j text,role_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_specialist_job%ROWTYPE; a13 text; u snapshot_v1.customer_strategy_run%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner','queue_runtime','queue_reviewer','role_attempt_runtime') OR
    t IS NULL OR s IS NULL OR j IS NULL OR role_value IS NULL THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,role_value);
 IF NOT FOUND OR j IS DISTINCT FROM snapshot_v1.specialist_stage_key(m.request_key,role_value) OR NOT snapshot_v1.specialist_policy_current(t,s,m.request_key) THEN RETURN false;END IF;
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,m.request_key);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(t,s,j) AND q.deadline=u.deadline
   AND q.predecessor=CASE WHEN role_value='A03' THEN snapshot_v1.specialist_stage_key(m.request_key,'A06') ELSE m.request_key END) THEN RETURN false;END IF;
 IF role_value='A03' THEN
   RETURN EXISTS(SELECT 1 FROM snapshot_v1.specialist_copy_lineage(t,s,m.request_key));
 ELSIF role_value='A11' THEN
   SELECT x.job_key INTO a13 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key,x.stage)=(t,s,m.request_key,'A13');
   RETURN FOUND AND EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,a13,'A13','A13_attribution_evidence'));
 END IF;
 RETURN true;
END $f$;
CREATE OR REPLACE FUNCTION snapshot_v1.specialist_job_claim_source_current(t text,s text,j text,st text,w text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b snapshot_v1.specialist_source_binding%ROWTYPE; i jsonb; a snapshot_v1.artifact_receipt%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; target jsonb; n int; lineage record; run_key text;
BEGIN
 IF session_user NOT IN ('queue_runtime','role_attempt_runtime') OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR j IS NULL OR w IS NULL OR st IS NULL OR st NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
 OR (session_user='role_attempt_runtime' AND w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),''))
 OR NOT snapshot_v1.recovery_is_open() OR snapshot_v1.specialist_job_current(t,s,j,st) IS DISTINCT FROM true THEN RETURN false;END IF;
 IF st='A03' THEN
   SELECT m.request_key INTO run_key FROM snapshot_v1.customer_strategy_specialist_job m WHERE (m.tenant_id,m.subject,m.job_key,m.role)=(t,s,j,'A03');
   IF NOT FOUND THEN RETURN false;END IF;
   SELECT * INTO lineage FROM snapshot_v1.specialist_copy_lineage(t,s,run_key);
   IF NOT FOUND THEN RETURN false;END IF;
 END IF;
 PERFORM set_config('smarton.specialist_source_tenant',t,true);
 PERFORM set_config('smarton.specialist_source_subject',s,true);
 PERFORM set_config('smarton.specialist_source_job',j,true);
 SELECT * INTO b FROM snapshot_v1.specialist_source_binding WHERE (tenant_id,subject,job_id,role,worker_actor)=(t,s,j,st,w) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM snapshot_v1.specialist_source_revoked WHERE (tenant_id,subject,job_id)=(t,s,j))
 THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,b.reviewer_actor) AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,w) AND active AND member_role='artifact_producer_'||st FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 n:=jsonb_array_length(b.inputs);
 IF (SELECT count(DISTINCT x->>'kind') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(b.inputs) x)<>n OR
    (SELECT count(DISTINCT x->>'digest') FROM jsonb_array_elements(b.inputs) x)<>n
 OR EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE r.role=st AND r.required AND NOT EXISTS(SELECT FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=r.kind))
 THEN RETURN false;END IF;
 FOR i IN SELECT value FROM jsonb_array_elements(b.inputs) LOOP
  -- Closed role-specific provenance/identity set. Canonical exact role envelope
  -- also independently validates verified artifact and job scope in Python.
  IF jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false;END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(i))<>11 OR NOT i ?& ARRAY['kind','id','digest','provenance','producer_role','producer_actor','reviewer_actor','target_sha','verdict','source_ref','receipt_id']
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
   OR EXISTS(SELECT FROM jsonb_each(i) e WHERE e.key IN ('kind','id','digest','provenance') AND jsonb_typeof(e.value)<>'string')
   OR (i->>'id'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR (i->>'digest'~'^[a-f0-9]{64}$') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_rules() r WHERE (r.role,r.kind,r.provenance)=(st,i->>'kind',i->>'provenance') AND r.producer_role IS NOT DISTINCT FROM i->>'producer_role')
  THEN RETURN false;END IF;
  IF i->>'provenance' NOT IN ('AGENT_ARTIFACT','INDEPENDENT_VERDICT') THEN
   IF i->>'producer_actor' IS NOT NULL OR i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR i->>'receipt_id' IS NOT NULL OR i->>'source_ref' IS NULL THEN RETURN false;END IF;
   PERFORM 1 FROM snapshot_v1.source z JOIN snapshot_v1.read_grant g ON (z.tenant_id,z.source_ref)=(g.tenant_id,g.source_ref)
    WHERE (z.tenant_id,g.subject,z.source_ref)=(t,s,i->>'source_ref') AND z.state='verified' AND g.active AND g.expires_at>extract(epoch FROM clock_timestamp()) FOR SHARE OF z,g;
   IF NOT FOUND THEN RETURN false;END IF;
  ELSE
   IF i->>'source_ref' IS NOT NULL OR i->>'id' IS DISTINCT FROM i->>'receipt_id' OR (i->>'producer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true THEN RETURN false;END IF;
   SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.receipt_id,x.digest,x.provenance,x.actor_role)=(t,i->>'receipt_id',i->>'digest',i->>'provenance',i->>'producer_role') FOR SHARE;
   IF NOT FOUND OR a.job_subject<>s THEN RETURN false;END IF;
   IF st='A03' THEN
    IF i->>'kind'='GM_strategy_brief' AND (a.job_key,a.kind) IS DISTINCT FROM (run_key,'GM_strategy') THEN RETURN false;END IF;
    IF i->>'kind'='A06_fact_checked_copy' AND (a.job_key,a.kind,a.digest) IS DISTINCT FROM (lineage.copy_job,'A06_fact_checked_copy',lineage.copy_digest) THEN RETURN false;END IF;
    IF i->>'kind'='A15_exact_artifact_verdict' AND (a.job_key,a.receipt_id) IS DISTINCT FROM (lineage.copy_job,lineage.copy_review_id) THEN RETURN false;END IF;
   END IF;
   SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,a.job_key) FOR SHARE;
   IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>a.generation THEN RETURN false;END IF;
   IF i->>'provenance'='AGENT_ARTIFACT' THEN
    IF i->>'reviewer_actor' IS NOT NULL OR i->>'target_sha' IS NOT NULL OR i->>'verdict' IS NOT NULL OR a.actor_id IS DISTINCT FROM i->>'producer_actor' OR q.draft_sha256 IS DISTINCT FROM i->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'producer_actor') AND active AND member_role='artifact_producer_'||(i->>'producer_role') FOR SHARE;
   ELSE
    SELECT x INTO target FROM jsonb_array_elements(b.inputs) x WHERE x->>'kind'=CASE st WHEN 'A03' THEN 'A06_fact_checked_copy' WHEN 'A11' THEN 'GM_strategy' ELSE '' END;
    IF NOT FOUND OR (i->>'reviewer_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$') IS DISTINCT FROM true OR i->>'verdict' IS DISTINCT FROM 'PASS'
     OR (a.target_id,a.target_sha256,a.target_producer,a.actor_id,a.verdict) IS DISTINCT FROM
       (target->>'receipt_id',target->>'digest',target->>'producer_actor',i->>'reviewer_actor','PASS')
     OR i->>'target_sha' IS DISTINCT FROM target->>'digest' OR i->>'producer_actor' IS DISTINCT FROM target->>'producer_actor'
     OR q.draft_sha256 IS DISTINCT FROM target->>'digest' THEN RETURN false;END IF;
    PERFORM 1 FROM snapshot_v1.membership WHERE (tenant_id,subject)=(t,i->>'reviewer_actor') AND active AND member_role='artifact_reviewer_A15' FOR SHARE;
   END IF;
   IF NOT FOUND THEN RETURN false;END IF;
  END IF;
 END LOOP;
 RETURN b.source_sha IS NOT DISTINCT FROM snapshot_v1.specialist_source_tuple_sha(b.inputs);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.specialist_copy_parent_sources_current(text,text,text,text),snapshot_v1.specialist_copy_lineage(text,text,text) FROM PUBLIC;
COMMIT;
