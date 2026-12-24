-- Review-only 033. Trusted adult-only aggregate and owner-market policy intake.
-- Distinct receipt kinds and approvers/importers. No external fetch, spend or ledger adoption.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;

CREATE TABLE snapshot_v1.a02_source_approval(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL CHECK(receipt_id ~ '^a02-[a-f0-9]{32}$'),
 job_id text NOT NULL,worker_actor text NOT NULL,generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope_grant_id text NOT NULL,scope_generation bigint NOT NULL CHECK(scope_generation>=1),job_sha256 text NOT NULL CHECK(job_sha256 ~ '^[a-f0-9]{64}$'),
 kind text NOT NULL CHECK(kind IN ('adult_audience_aggregate','approved_market_priorities')),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256 ~ '^[a-f0-9]{64}$'),
 provider text NOT NULL CHECK(provider='openai'),consent_until bigint NOT NULL,approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 UNIQUE(tenant_id,subject,receipt_id,kind), UNIQUE(tenant_id,subject,job_id,generation,kind),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.a02_source_snapshot(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('adult_audience_aggregate','approved_market_priorities')),
 period_start bigint,
 content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 1024),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256 ~ '^[a-f0-9]{64}$' AND normalized_sha256=encode(sha256(content),'hex')),
 imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 CHECK((kind='adult_audience_aggregate')=(period_start IS NOT NULL)),
 FOREIGN KEY(tenant_id,subject,receipt_id,kind) REFERENCES snapshot_v1.a02_source_approval(tenant_id,subject,receipt_id,kind)
);
-- One immutable aggregate observation per tenant, non-overlapping completed UTC
-- calendar week. Denies a second differencing slice, including another subject.
CREATE UNIQUE INDEX a02_one_aggregate_week ON snapshot_v1.a02_source_snapshot(tenant_id,period_start)
 WHERE kind='adult_audience_aggregate';
CREATE TABLE snapshot_v1.a02_source_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('adult_audience_aggregate','approved_market_priorities')),
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,receipt_id,kind) REFERENCES snapshot_v1.a02_source_approval(tenant_id,subject,receipt_id,kind)
);
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['a02_source_approval','a02_source_snapshot','a02_source_revocation'] LOOP
   EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',t);
   EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',t);
   EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',t);
   EXECUTE format($q$CREATE POLICY a02_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
    USING((session_user='a02_source_reader'
      OR (kind='adult_audience_aggregate' AND session_user IN ('a02_aggregate_approver','a02_aggregate_importer'))
      OR (kind='approved_market_priorities' AND session_user IN ('a02_market_approver','a02_market_importer')))
    AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''))$q$,t);
 END LOOP;
 EXECUTE $q$CREATE POLICY a02_approve_insert ON snapshot_v1.a02_source_approval FOR INSERT TO snapshot_owner
 WITH CHECK(((kind='adult_audience_aggregate' AND session_user='a02_aggregate_approver') OR (kind='approved_market_priorities' AND session_user='a02_market_approver'))
 AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY a02_snapshot_insert ON snapshot_v1.a02_source_snapshot FOR INSERT TO snapshot_owner
 WITH CHECK(((kind='adult_audience_aggregate' AND session_user='a02_aggregate_importer') OR (kind='approved_market_priorities' AND session_user='a02_market_importer'))
 AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY a02_revoke_insert ON snapshot_v1.a02_source_revocation FOR INSERT TO snapshot_owner
 WITH CHECK(((kind='adult_audience_aggregate' AND session_user='a02_aggregate_approver') OR (kind='approved_market_priorities' AND session_user='a02_market_approver'))
 AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''))$q$;
END $pol$;
CREATE POLICY a02_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('a02_aggregate_approver','a02_aggregate_importer','a02_market_approver','a02_market_importer','a02_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a02_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('a02_aggregate_approver','a02_aggregate_importer','a02_market_approver','a02_market_importer','a02_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY a02_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user='a02_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''));
CREATE POLICY a02_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a02_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),'')) WITH CHECK(false);
CREATE POLICY a02_queue_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(session_user='a02_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),''));
CREATE POLICY a02_queue_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(session_user='a02_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a02_subject',true),'')) WITH CHECK(false);

-- One non-sensitive broad needs category, one completed UTC Monday-to-Monday
-- sample. The source owner/importer explicitly attest adult-only verified, lawful,
-- no PII and complementary suppression. Small samples entirely denied. No
-- partial raw counts admitted for suppressed cells, and no arbitrary grouping.
CREATE FUNCTION snapshot_v1.a02_normalize_aggregate(start_epoch bigint,sample_count integer,need text,need_count integer,suppressed boolean) RETURNS bytea
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF start_epoch IS NULL OR start_epoch NOT BETWEEN 345600 AND 253401695999 OR mod(start_epoch-345600,604800)<>0
 OR sample_count IS NULL OR sample_count NOT BETWEEN 40 AND 1000000
 OR need IS NULL OR need NOT IN ('learning_support','parent_resources','teacher_resources','product_information','general_education')
 OR suppressed IS NULL OR (suppressed AND need_count IS NOT NULL)
 OR (NOT suppressed AND (need_count IS NULL OR need_count<20 OR sample_count::bigint-need_count::bigint<20)) THEN RETURN NULL; END IF;
 RETURN convert_to(format('{"schema":1,"kind":"adult_audience_aggregate","audience":"adult_verified_only","periodStartUtcEpoch":%s,"periodEndUtcEpoch":%s,"adultSampleCount":%s,"needCategory":"%s","needCount":%s,"suppressed":%s,"minimumCellCount":20}',
 start_epoch,start_epoch+604800,sample_count,need,coalesce(need_count::text,'null'),CASE WHEN suppressed THEN 'true' ELSE 'false' END),'UTF8');
 END;$fn$;
CREATE FUNCTION snapshot_v1.a02_normalize_market(effective bigint,primary_market text,secondary_market text,objective text,channel text,priority text) RETURNS bytea
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF effective IS NULL OR effective NOT BETWEEN 1 AND 253402300799
 OR primary_market IS NULL OR primary_market NOT IN ('TR','EU','US','MEA','APAC','GLOBAL')
 OR (secondary_market IS NOT NULL AND (secondary_market NOT IN ('TR','EU','US','MEA','APAC','GLOBAL') OR secondary_market=primary_market OR primary_market='GLOBAL' OR secondary_market='GLOBAL'))
 OR objective IS NULL OR objective NOT IN ('adult_awareness','adult_acquisition','adult_retention','measurement_quality')
 OR channel IS NULL OR channel NOT IN ('website','organic_search','email','organic_social','app_store','research','analytics')
 OR priority IS NULL OR priority NOT IN ('high','medium','low') THEN RETURN NULL; END IF;
 RETURN convert_to(format('{"schema":1,"kind":"approved_market_priorities","audience":"adult_only","effectiveAtUtcEpoch":%s,"primaryMarket":"%s","secondaryMarket":%s,"objective":"%s","channel":"%s","priority":"%s","executionAuthorized":false}',
 effective,primary_market,CASE WHEN secondary_market IS NULL THEN 'null' ELSE '"'||secondary_market||'"' END,objective,channel,priority),'UTF8');
 END;$fn$;

CREATE FUNCTION snapshot_v1.a02_bind(t text,s text,receipt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a02_aggregate_approver','a02_aggregate_importer','a02_market_approver','a02_market_importer','a02_source_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR t !~ '[^[:space:]]'
 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR receipt IS NULL OR receipt !~ '^a02-[a-f0-9]{32}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a02_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||receipt,330202));
 RETURN true;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a02_approve_source(t text,s text,receipt text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,
 k text,content_sha text,until_epoch bigint,attested_authorized boolean) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE now_epoch bigint; m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF NOT ((session_user='a02_aggregate_approver' AND k='adult_audience_aggregate') OR (session_user='a02_market_approver' AND k='approved_market_priorities'))
 OR k IS NULL OR attested_authorized IS DISTINCT FROM true OR NOT snapshot_v1.a02_bind(t,s,receipt)
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR content_sha IS NULL OR content_sha !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 IF until_epoch IS NULL OR until_epoch<=now_epoch OR until_epoch>now_epoch+86400 THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a02_source_approval(tenant_id,subject,receipt_id,job_id,worker_actor,generation,scope_grant_id,scope_generation,job_sha256,kind,normalized_sha256,provider,consent_until)
 VALUES(t,s,receipt,j,w,g,scope_id,scope_gen,job_sha,k,content_sha,'openai',until_epoch) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a02_import_aggregate(t text,s text,receipt text,start_epoch bigint,sample_count integer,need text,need_count integer,suppressed boolean,attested_adult_lawful_no_pii boolean)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; raw bytea; now_epoch bigint;
 BEGIN
 IF session_user<>'a02_aggregate_importer' OR attested_adult_lawful_no_pii IS DISTINCT FROM true
 OR current_setting('log_parameter_max_length',true) IS DISTINCT FROM '0' OR current_setting('log_parameter_max_length_on_error',true) IS DISTINCT FROM '0'
 OR NOT snapshot_v1.a02_bind(t,s,receipt) THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.a02_source_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt;
 IF NOT FOUND OR a.kind<>'adult_audience_aggregate' OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation WHERE tenant_id=t AND subject=s AND receipt_id=receipt) THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));raw:=snapshot_v1.a02_normalize_aggregate(start_epoch,sample_count,need,need_count,suppressed);
 IF raw IS NULL OR start_epoch::numeric+604800>now_epoch OR start_epoch::numeric+604800<now_epoch-2419200 OR a.consent_until<=now_epoch
 OR encode(sha256(raw),'hex') IS DISTINCT FROM a.normalized_sha256 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a02_source_snapshot(tenant_id,subject,receipt_id,kind,period_start,content,normalized_sha256)
 VALUES(t,s,receipt,a.kind,start_epoch,raw,a.normalized_sha256) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a02_import_market(t text,s text,receipt text,effective bigint,primary_market text,secondary_market text,objective text,channel text,priority text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; raw bytea; now_epoch bigint;
 BEGIN
 IF session_user<>'a02_market_importer'
 OR current_setting('log_parameter_max_length',true) IS DISTINCT FROM '0' OR current_setting('log_parameter_max_length_on_error',true) IS DISTINCT FROM '0'
 OR NOT snapshot_v1.a02_bind(t,s,receipt) THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.a02_source_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt;
 IF NOT FOUND OR a.kind<>'approved_market_priorities' OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation WHERE tenant_id=t AND subject=s AND receipt_id=receipt) THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));raw:=snapshot_v1.a02_normalize_market(effective,primary_market,secondary_market,objective,channel,priority);
 IF raw IS NULL OR effective>now_epoch OR effective<now_epoch-2592000 OR a.consent_until<=now_epoch
 OR encode(sha256(raw),'hex') IS DISTINCT FROM a.normalized_sha256 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a02_source_snapshot(tenant_id,subject,receipt_id,kind,period_start,content,normalized_sha256)
 VALUES(t,s,receipt,a.kind,NULL,raw,a.normalized_sha256) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a02_revoke_source(t text,s text,receipt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a02_aggregate_approver','a02_market_approver') OR NOT snapshot_v1.a02_bind(t,s,receipt) THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.a02_source_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a02_source_revocation(tenant_id,subject,receipt_id,kind) VALUES(t,s,receipt,a.kind) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a02_read_source(t text,s text,receipt text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,k text,digest text)
 RETURNS TABLE(kind text,normalized_sha256 text,content bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE; grant_row snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE; queue_allow snapshot_v1.queue_grant%ROWTYPE;
 instant timestamptz; now_epoch bigint; content_time bigint;
 BEGIN
 IF session_user<>'a02_source_reader' OR NOT snapshot_v1.a02_bind(t,s,receipt) THEN RETURN; END IF;
 SELECT a0.* INTO a FROM snapshot_v1.a02_source_approval a0 WHERE a0.tenant_id=t AND a0.subject=s AND a0.receipt_id=receipt;
 IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.kind,a.normalized_sha256,a.provider)
 IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,k,digest,'openai')
 OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=receipt) THEN RETURN; END IF;
 SELECT x.* INTO grant_row FROM snapshot_v1.role_attempt_grant x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT grant_row.active OR NOT grant_row.kill_switch_clear OR NOT grant_row.inputs_reviewed OR grant_row.fixture_only
 OR grant_row.worker_actor<>w OR grant_row.role<>'A02' OR grant_row.skill<>'marketing-customer-research'
 OR grant_row.version<>'w10-v1' OR grant_row.policy_version<>'role-artifact-v2'
 OR grant_row.skill_sha256<>'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0'
 OR grant_row.envelope_sha256<>'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'
 OR grant_row.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR grant_row.route<>'gpt-primary' OR grant_row.scope_grant_id<>scope_id OR grant_row.scope_generation<>scope_gen OR grant_row.role_job_sha256<>job_sha THEN RETURN; END IF;
 SELECT x.* INTO p FROM snapshot_v1.production_provider_approval x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.authority_sha256<>grant_row.authority_sha256 OR p.model<>grant_row.model OR p.approved_input_tokens>grant_row.max_input_tokens
 OR ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million + grant_row.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)>least(grant_row.reserved_microusd,p.owner_cap_microusd) THEN RETURN; END IF;
 SELECT m0.* INTO m FROM snapshot_v1.membership m0 WHERE m0.tenant_id=t AND m0.subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' THEN RETURN; END IF;
 SELECT x.* INTO queue_allow FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT queue_allow.active THEN RETURN; END IF;
 SELECT q0.* INTO q FROM snapshot_v1.queue_job q0 WHERE q0.tenant_id=t AND q0.subject=s AND q0.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner IS DISTINCT FROM w
 OR floor(extract(epoch FROM q.deadline))<>grant_row.deadline OR floor(extract(epoch FROM q.lease_until))<>grant_row.lease_until THEN RETURN; END IF;
 SELECT x.* INTO v FROM snapshot_v1.a02_source_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=receipt;
 IF NOT FOUND OR v.kind<>k OR v.normalized_sha256<>digest OR encode(sha256(v.content),'hex')<>digest THEN RETURN; END IF;
 instant:=clock_timestamp();now_epoch:=floor(extract(epoch FROM instant));
 IF k='adult_audience_aggregate' THEN
   content_time:=(convert_from(v.content,'UTF8')::jsonb->>'periodEndUtcEpoch')::bigint;
   IF content_time>now_epoch OR content_time<now_epoch-2419200 OR v.period_start+604800<>content_time THEN RETURN; END IF;
 ELSE
   content_time:=(convert_from(v.content,'UTF8')::jsonb->>'effectiveAtUtcEpoch')::bigint;
   IF content_time>now_epoch OR content_time<now_epoch-2592000 THEN RETURN; END IF;
 END IF;
 IF a.consent_until<=now_epoch OR q.lease_until<=instant OR q.deadline<=instant OR queue_allow.expires_at<=instant OR p.expires_at<=instant
 OR least(grant_row.deadline,grant_row.lease_until,grant_row.grant_expires_at,grant_row.reservation_expires_at)<=now_epoch THEN RETURN; END IF;
 RETURN QUERY SELECT v.kind,v.normalized_sha256,v.content;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a02_normalize_aggregate(bigint,integer,text,integer,boolean),snapshot_v1.a02_normalize_market(bigint,text,text,text,text,text),snapshot_v1.a02_bind(text,text,text),
 snapshot_v1.a02_approve_source(text,text,text,text,text,bigint,text,bigint,text,text,text,bigint,boolean),
 snapshot_v1.a02_import_aggregate(text,text,text,bigint,integer,text,integer,boolean,boolean),
 snapshot_v1.a02_import_market(text,text,text,bigint,text,text,text,text,text),
 snapshot_v1.a02_revoke_source(text,text,text),
 snapshot_v1.a02_read_source(text,text,text,text,text,bigint,text,bigint,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a02_aggregate_approver,a02_aggregate_importer,a02_market_approver,a02_market_importer,a02_source_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a02_approve_source(text,text,text,text,text,bigint,text,bigint,text,text,text,bigint,boolean),snapshot_v1.a02_revoke_source(text,text,text) TO a02_aggregate_approver,a02_market_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a02_import_aggregate(text,text,text,bigint,integer,text,integer,boolean,boolean) TO a02_aggregate_importer;
GRANT EXECUTE ON FUNCTION snapshot_v1.a02_import_market(text,text,text,bigint,text,text,text,text,text) TO a02_market_importer;
GRANT EXECUTE ON FUNCTION snapshot_v1.a02_read_source(text,text,text,text,text,bigint,text,bigint,text,text,text) TO a02_source_reader;
RESET ROLE;
COMMIT;
