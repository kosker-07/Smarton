-- Review-only canonical media plan; never grants an execution lease or media launch.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.customer_strategy_media_policy(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 owner_actor snapshot_v1.label NOT NULL,gm_sha text NOT NULL CHECK(gm_sha~'^[0-9a-f]{64}$'),gm_review text NOT NULL,
 valid_until timestamptz NOT NULL,PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_specialist_policy(tenant_id,subject,request_key)
);
CREATE TABLE snapshot_v1.customer_strategy_media_job(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 role text NOT NULL CHECK(role IN ('A04','A05')),job_key snapshot_v1.label NOT NULL,
 PRIMARY KEY(tenant_id,subject,request_key,role),UNIQUE(tenant_id,subject,job_key),
 CHECK(job_key='md1-'||request_key||'-'||role),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_media_policy(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_key) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key)
);
DO $p$ DECLARE rel text; BEGIN
 FOREACH rel IN ARRAY ARRAY['customer_strategy_media_policy','customer_strategy_media_job'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY media_plan_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(tenant_id=nullif(current_setting(''smarton.specialist_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.specialist_subject'',true),'''') AND session_user IN (''customer_strategy_specialist_owner'',''customer_strategy_specialist_planner''))',rel);
 END LOOP;
END $p$;
CREATE POLICY media_plan_policy_add ON snapshot_v1.customer_strategy_media_policy FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_specialist_owner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),''));
CREATE POLICY media_plan_map_add ON snapshot_v1.customer_strategy_media_job FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_specialist_planner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),''));
CREATE POLICY media_plan_queue_add ON snapshot_v1.queue_job FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_specialist_planner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'md1-%' AND state='PLANNED' AND generation=0 AND revision=0);
CREATE POLICY media_plan_event_add ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_specialist_planner' AND tenant_id=nullif(current_setting('smarton.specialist_tenant',true),'') AND subject=nullif(current_setting('smarton.specialist_subject',true),'') AND request_key LIKE 'md1-%' AND state='PLANNED' AND revision=0);
-- Independent owner approval, distinct from the earlier eight GPT opt-in.
CREATE FUNCTION snapshot_v1.approve_customer_strategy_media(s text,k text,until_value timestamptz) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;g record;w snapshot_v1.customer_strategy_specialist_policy%ROWTYPE;
BEGIN
 IF session_user<>'customer_strategy_specialist_owner' OR until_value IS NULL THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal('POLICY');IF NOT FOUND OR p.actor=s THEN RETURN false;END IF;
 IF NOT snapshot_v1.specialist_policy_current(p.tenant_id,s,k) THEN RETURN false;END IF;
 SELECT * INTO w FROM snapshot_v1.customer_strategy_specialist_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(p.tenant_id,s,k);
 IF NOT FOUND OR until_value<=clock_timestamp() OR until_value>w.expires_at THEN RETURN false;END IF;
 SELECT * INTO g FROM snapshot_v1.specialist_accepted(p.tenant_id,s,k,'GM','GM_strategy');IF NOT FOUND THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.customer_strategy_media_policy VALUES(p.tenant_id,s,k,p.actor,g.digest,g.review_id,until_value) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END $f$;
CREATE FUNCTION snapshot_v1.media_plan_current(t text,s text,k text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_media_policy%ROWTYPE;g record;
BEGIN
 IF NOT snapshot_v1.specialist_policy_current(t,s,k) THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.customer_strategy_media_policy x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR p.valid_until<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO g FROM snapshot_v1.specialist_accepted(t,s,k,'GM','GM_strategy');
 RETURN FOUND AND (g.digest,g.review_id)=(p.gm_sha,p.gm_review);
END $f$;
CREATE FUNCTION snapshot_v1.plan_customer_strategy_media(s text,k text) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.customer_strategy_principal%ROWTYPE;u snapshot_v1.customer_strategy_run%ROWTYPE;t text;n integer;
BEGIN
 IF session_user<>'customer_strategy_specialist_planner' THEN RETURN 'REFUSED';END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal('START');IF NOT FOUND THEN RETURN 'REFUSED';END IF;t:=p.tenant_id;
 IF NOT snapshot_v1.media_plan_current(t,s,k) THEN RETURN 'REFUSED';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('media-plan:'||t||':'||s||':'||k,0));
 SELECT * INTO u FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF NOT FOUND OR u.operator<>p.actor OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_specialist_job x WHERE (x.tenant_id,x.subject,x.request_key,x.role)=(t,s,k,'A06')) THEN RETURN 'REFUSED';END IF;
 SELECT count(*) INTO n FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,k);
 IF n=2 THEN RETURN 'ALREADY';ELSIF n<>0 THEN RETURN 'REFUSED';END IF;
 INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,predecessor,created_at,deadline)
 VALUES(t,s,'md1-'||k||'-A04','sp1-'||k||'-A06',u.started_at-interval '30 microseconds',u.deadline),
 (t,s,'md1-'||k||'-A05','md1-'||k||'-A04',u.started_at-interval '29 microseconds',u.deadline);
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(t,s,'md1-'||k||'-A04',0,'PLANNED'),(t,s,'md1-'||k||'-A05',0,'PLANNED');
 INSERT INTO snapshot_v1.customer_strategy_media_job VALUES(t,s,k,'A04','md1-'||k||'-A04'),(t,s,k,'A05','md1-'||k||'-A05');
 IF NOT snapshot_v1.media_plan_current(t,s,k) THEN RAISE EXCEPTION 'media plan expired';END IF;
 RETURN 'PLANNED';
END $f$;
-- Readiness only, NEVER a claim or grant. Current A06 and GM, exact approved
-- input lineage, independent current media cap/funds; actual rights/quote/hold,
-- credential and asset custody remain mandatory in the existing media gateway.
CREATE FUNCTION snapshot_v1.media_job_current(t text,s text,j text,r text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m snapshot_v1.customer_strategy_media_job%ROWTYPE;a media_v1.account%ROWTYPE;p snapshot_v1.customer_strategy_principal%ROWTYPE;
BEGIN
 IF session_user NOT IN ('customer_strategy_specialist_owner','customer_strategy_specialist_planner') THEN RETURN false;END IF;
 SELECT * INTO p FROM snapshot_v1.specialist_principal(CASE WHEN session_user='customer_strategy_specialist_owner' THEN 'POLICY' ELSE 'START' END);
 IF NOT FOUND OR p.tenant_id<>t THEN RETURN false;END IF;
 PERFORM snapshot_v1.specialist_scope(t,s);
 SELECT * INTO m FROM snapshot_v1.customer_strategy_media_job x WHERE (x.tenant_id,x.subject,x.job_key,x.role)=(t,s,j,r);
 IF NOT FOUND OR NOT snapshot_v1.media_plan_current(t,s,m.request_key) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,'sp1-'||m.request_key||'-A06','A06','A06_fact_checked_copy')) THEN RETURN false;END IF;
 IF r='A05' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.specialist_accepted(t,s,'md1-'||m.request_key||'-A04','A04','A04_approved_image_artifact')) THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);
 SELECT * INTO a FROM media_v1.account x WHERE x.tenant_id=t AND x.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date FOR SHARE;
 RETURN FOUND AND a.active AND a.valid_until>clock_timestamp() AND least(a.cap_microusd,a.funded_microusd)>a.held_microusd;
END $f$;
-- Reserved namespace and deliberately closed execution seam. No canonical
-- media lease, GPT dispatch, or gateway launch is possible from this proposal.
CREATE FUNCTION snapshot_v1.media_plan_queue_guard() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NEW.request_key NOT LIKE 'md1-%' THEN RETURN NEW;END IF;
 IF TG_OP='INSERT' THEN
  IF session_user<>'customer_strategy_specialist_planner' OR NEW.request_key!~'^md1-[a-f0-9]{48}-A0[45]$' THEN RAISE EXCEPTION 'media plan reserved key';END IF;
  RETURN NEW;
 END IF;
 RETURN NULL;
END $f$;
CREATE TRIGGER media_plan_queue_guard BEFORE INSERT OR UPDATE ON snapshot_v1.queue_job FOR EACH ROW EXECUTE FUNCTION snapshot_v1.media_plan_queue_guard();
CREATE FUNCTION snapshot_v1.media_plan_dispatch_hold() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN IF NEW.job_id LIKE 'md1-%' THEN RAISE EXCEPTION 'canonical media execution HOLD';END IF;RETURN NEW;END $f$;
CREATE TRIGGER media_plan_gpt_hold BEFORE INSERT ON snapshot_v1.production_dispatch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.media_plan_dispatch_hold();
CREATE TRIGGER media_plan_launch_hold BEFORE INSERT ON media_v1.launch FOR EACH ROW EXECUTE FUNCTION snapshot_v1.media_plan_dispatch_hold();
REVOKE ALL ON FUNCTION snapshot_v1.approve_customer_strategy_media(text,text,timestamptz),snapshot_v1.media_plan_current(text,text,text),snapshot_v1.plan_customer_strategy_media(text,text),snapshot_v1.media_job_current(text,text,text,text),snapshot_v1.media_plan_queue_guard(),snapshot_v1.media_plan_dispatch_hold() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_customer_strategy_media(text,text,timestamptz) TO customer_strategy_specialist_owner;
GRANT EXECUTE ON FUNCTION snapshot_v1.plan_customer_strategy_media(text,text) TO customer_strategy_specialist_planner;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_job_current(text,text,text,text) TO customer_strategy_specialist_owner,customer_strategy_specialist_planner;
COMMIT;
