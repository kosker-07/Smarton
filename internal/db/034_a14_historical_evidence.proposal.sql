-- Review-only 034, independently approved VERIFIED_JOB_INPUT adult aggregate history. No network/provider/ledger adoption.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;

CREATE TABLE snapshot_v1.a14_history_approval(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, receipt_id text NOT NULL CHECK(receipt_id ~ '^a14-[a-f0-9]{32}$'),
 job_id text NOT NULL, worker_actor text NOT NULL, generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope_grant_id text NOT NULL, scope_generation bigint NOT NULL CHECK(scope_generation>=1), job_sha256 text NOT NULL CHECK(job_sha256 ~ '^[a-f0-9]{64}$'),
 kind text NOT NULL CHECK(kind IN ('campaign_receipts','experiment_definitions')),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256 ~ '^[a-f0-9]{64}$'),
 provider text NOT NULL CHECK(provider='openai'), consent_until bigint NOT NULL, approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 UNIQUE(tenant_id,subject,job_id,generation,kind),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.a14_history_snapshot(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('campaign_receipts','experiment_definitions')),
 content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 16384),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256 ~ '^[a-f0-9]{64}$' AND normalized_sha256=encode(sha256(content),'hex')),
 imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,receipt_id) REFERENCES snapshot_v1.a14_history_approval(tenant_id,subject,receipt_id)
);
CREATE TABLE snapshot_v1.a14_history_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,receipt_id) REFERENCES snapshot_v1.a14_history_approval(tenant_id,subject,receipt_id)
);
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['a14_history_approval','a14_history_snapshot','a14_history_revocation'] LOOP
   EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',t);
   EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',t);
   EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',t);
   EXECUTE format($q$CREATE POLICY a14h_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
    USING(session_user IN ('a14_history_approver','a14_history_importer','a14_history_reader')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''))$q$,t);
 END LOOP;
 EXECUTE $q$CREATE POLICY a14h_approve_insert ON snapshot_v1.a14_history_approval FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_history_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY a14h_snapshot_insert ON snapshot_v1.a14_history_snapshot FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_history_importer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY a14h_revoke_insert ON snapshot_v1.a14_history_revocation FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a14_history_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''))$q$;
END $pol$;
-- Current viewer/worker, queue and model grant are checked by the definer only.
CREATE POLICY a14h_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('a14_history_approver','a14_history_importer','a14_history_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a14h_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('a14_history_approver','a14_history_importer','a14_history_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY a14h_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user='a14_history_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''));
CREATE POLICY a14h_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a14_history_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),'')) WITH CHECK(false);
CREATE POLICY a14h_queue_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(session_user='a14_history_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),''));
CREATE POLICY a14h_queue_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(session_user='a14_history_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a14_history_subject',true),'')) WITH CHECK(false);

-- Exact byte representation: bounded rows, strict field sets and integer
-- JSON types. Rebuild canonical ASCII bytes so duplicate keys, ordering,
-- whitespace, alternate number encodings and extra fields never pass.
-- Opaque source identifiers/hashes are independently attested; syntax/digest
-- alone does not establish authenticity or consent.
CREATE FUNCTION snapshot_v1.a14_history_normalized(k text,raw bytea) RETURNS bytea
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE d jsonb; r jsonb; x text; ids text[]:=ARRAY[]::text[]; hashes text[]:=ARRAY[]::text[];
 parts text[]:=ARRAY[]::text[]; a date; b date; i bigint; cohort bigint; c bigint; n bigint; stamp bigint; rendered text;
 BEGIN
 IF k IS NULL OR k NOT IN ('campaign_receipts','experiment_definitions') OR raw IS NULL OR octet_length(raw) NOT BETWEEN 1 AND 16384 THEN RETURN NULL; END IF;
 d:=convert_from(raw,'UTF8')::jsonb;
 IF jsonb_typeof(d) IS DISTINCT FROM 'object'
 OR (SELECT count(*) FROM jsonb_object_keys(d))<>4 OR NOT (d ?& ARRAY['schema','kind','audience','rows'])
 OR d->'schema'<>'1'::jsonb OR d->>'kind' IS DISTINCT FROM k OR d->>'audience' IS DISTINCT FROM 'adult_aggregate_only'
 OR jsonb_typeof(d->'rows') IS DISTINCT FROM 'array' OR jsonb_array_length(d->'rows') NOT BETWEEN 1 AND 12 THEN RETURN NULL; END IF;
 FOR r IN SELECT value FROM jsonb_array_elements(d->'rows') ORDER BY (value->>'recordId') COLLATE "C" LOOP
   IF jsonb_typeof(r) IS DISTINCT FROM 'object' THEN RETURN NULL; END IF;
   IF k='campaign_receipts' THEN
     IF (SELECT count(*) FROM jsonb_object_keys(r))<>13 OR NOT(r ?& ARRAY['recordId','version','sourceSHA256','periodStart','periodEndExclusive','observedAtEpoch','channel','currency','spendMinorUnits','adultCohortSize','impressions','clicks','conversions']) THEN RETURN NULL; END IF;
     IF r->>'recordId' !~ '^cmp-[a-f0-9]{32}$' OR jsonb_typeof(r->'recordId')<>'string' THEN RETURN NULL; END IF;
     FOREACH x IN ARRAY ARRAY['periodStart','periodEndExclusive','channel','currency'] LOOP
       IF jsonb_typeof(r->x) IS DISTINCT FROM 'string' THEN RETURN NULL; END IF;
     END LOOP;
     IF r->>'periodStart' !~ '^(20[0-9]{2}|2100)-[0-9]{2}-[0-9]{2}$' OR r->>'periodEndExclusive' !~ '^(20[0-9]{2}|2100)-[0-9]{2}-[0-9]{2}$' THEN RETURN NULL; END IF;
     a:=(r->>'periodStart')::date;b:=(r->>'periodEndExclusive')::date;
     IF to_char(a,'YYYY-MM-DD')<>r->>'periodStart' OR to_char(b,'YYYY-MM-DD')<>r->>'periodEndExclusive'
     OR a<date '2010-01-01' OR b>date '2100-12-31' OR b-a NOT BETWEEN 1 AND 366
     OR r->>'channel' NOT IN ('google_ads','meta_ads','tiktok_ads','youtube_ads','organic','email')
     OR r->>'currency' NOT IN ('USD','EUR','GBP','TRY','AED') THEN RETURN NULL; END IF;
     FOREACH x IN ARRAY ARRAY['observedAtEpoch','spendMinorUnits','adultCohortSize','impressions'] LOOP
       IF jsonb_typeof(r->x) IS DISTINCT FROM 'number' OR r->>x !~ '^(0|[1-9][0-9]{0,15})$' THEN RETURN NULL; END IF;
     END LOOP;
     stamp:=(r->>'observedAtEpoch')::bigint;i:=(r->>'impressions')::bigint;cohort:=(r->>'adultCohortSize')::bigint;
     IF stamp NOT BETWEEN (b-date '1970-01-01')::bigint*86400 AND 253402300799
     OR (r->>'spendMinorUnits')::bigint NOT BETWEEN 0 AND 1000000000000 OR cohort NOT BETWEEN 20 AND 9007199254740991 OR i NOT BETWEEN cohort AND 9007199254740991 THEN RETURN NULL; END IF;
     FOREACH x IN ARRAY ARRAY['clicks','conversions'] LOOP
       IF jsonb_typeof(r->x)='null' THEN CONTINUE; END IF;
       IF jsonb_typeof(r->x) IS DISTINCT FROM 'number' OR r->>x !~ '^(0|[1-9][0-9]{0,15})$'
       OR (r->>x)::bigint NOT BETWEEN 0 AND 9007199254740991 OR (r->>x)::bigint BETWEEN 1 AND 19 THEN RETURN NULL; END IF;
     END LOOP;
     c:=CASE WHEN jsonb_typeof(r->'clicks')='null' THEN NULL ELSE (r->>'clicks')::bigint END;
     n:=CASE WHEN jsonb_typeof(r->'conversions')='null' THEN NULL ELSE (r->>'conversions')::bigint END;
     IF (c IS NULL AND n IS NOT NULL) OR (c IS NOT NULL AND (c>i OR n>c)) THEN RETURN NULL; END IF;
     rendered:=format('{"recordId":"%s","version":%s,"sourceSHA256":"%s","periodStart":"%s","periodEndExclusive":"%s","observedAtEpoch":%s,"channel":"%s","currency":"%s","spendMinorUnits":%s,"adultCohortSize":%s,"impressions":%s,"clicks":%s,"conversions":%s}',
       r->>'recordId',r->>'version',r->>'sourceSHA256',r->>'periodStart',r->>'periodEndExclusive',stamp,r->>'channel',r->>'currency',r->>'spendMinorUnits',cohort,i,coalesce(c::text,'null'),coalesce(n::text,'null'));
   ELSE
     IF (SELECT count(*) FROM jsonb_object_keys(r))<>13 OR NOT(r ?& ARRAY['recordId','version','sourceSHA256','registeredAtEpoch','testStart','testEndExclusive','method','primaryMetric','denominator','minimumAdultSample','baselineReceiptId','baselineReceiptVersion','baselineSourceSHA256']) THEN RETURN NULL; END IF;
     FOREACH x IN ARRAY ARRAY['recordId','testStart','testEndExclusive','method','primaryMetric','denominator','baselineReceiptId','baselineSourceSHA256'] LOOP
       IF jsonb_typeof(r->x) IS DISTINCT FROM 'string' THEN RETURN NULL; END IF;
     END LOOP;
     IF r->>'recordId' !~ '^exp-[a-f0-9]{32}$' OR r->>'baselineReceiptId' !~ '^cmp-[a-f0-9]{32}$'
     OR r->>'baselineSourceSHA256' !~ '^[a-f0-9]{64}$' OR r->>'baselineSourceSHA256'=repeat('0',64) OR r->>'baselineSourceSHA256'=r->>'sourceSHA256'
     OR r->>'testStart' !~ '^(20[0-9]{2}|2100)-[0-9]{2}-[0-9]{2}$' OR r->>'testEndExclusive' !~ '^(20[0-9]{2}|2100)-[0-9]{2}-[0-9]{2}$' THEN RETURN NULL; END IF;
     a:=(r->>'testStart')::date;b:=(r->>'testEndExclusive')::date;
     IF to_char(a,'YYYY-MM-DD')<>r->>'testStart' OR to_char(b,'YYYY-MM-DD')<>r->>'testEndExclusive'
     OR a<date '2010-01-01' OR b>date '2100-12-31' OR b-a NOT BETWEEN 1 AND 366
     OR r->>'method' NOT IN ('matched_period_adult_aggregate','randomized_adult_aggregate')
     OR r->>'primaryMetric' NOT IN ('ctr','conversion_rate','cost_per_conversion')
     OR r->>'denominator' IS DISTINCT FROM (CASE r->>'primaryMetric' WHEN 'ctr' THEN 'impressions' WHEN 'conversion_rate' THEN 'clicks' WHEN 'cost_per_conversion' THEN 'conversions' END) THEN RETURN NULL; END IF;
     FOREACH x IN ARRAY ARRAY['registeredAtEpoch','minimumAdultSample','baselineReceiptVersion'] LOOP
       IF jsonb_typeof(r->x) IS DISTINCT FROM 'number' OR r->>x !~ '^(0|[1-9][0-9]{0,15})$' THEN RETURN NULL; END IF;
     END LOOP;
     stamp:=(r->>'registeredAtEpoch')::bigint;
     IF stamp NOT BETWEEN 1262304000 AND (a-date '1970-01-01')::bigint*86400
     OR (r->>'minimumAdultSample')::bigint NOT BETWEEN 20 AND 9007199254740991 OR (r->>'baselineReceiptVersion')::bigint NOT BETWEEN 1 AND 1000 THEN RETURN NULL; END IF;
     rendered:=format('{"recordId":"%s","version":%s,"sourceSHA256":"%s","registeredAtEpoch":%s,"testStart":"%s","testEndExclusive":"%s","method":"%s","primaryMetric":"%s","denominator":"%s","minimumAdultSample":%s,"baselineReceiptId":"%s","baselineReceiptVersion":%s,"baselineSourceSHA256":"%s"}',
       r->>'recordId',r->>'version',r->>'sourceSHA256',stamp,r->>'testStart',r->>'testEndExclusive',r->>'method',r->>'primaryMetric',r->>'denominator',r->>'minimumAdultSample',r->>'baselineReceiptId',r->>'baselineReceiptVersion',r->>'baselineSourceSHA256');
   END IF;
   IF jsonb_typeof(r->'version') IS DISTINCT FROM 'number' OR r->>'version' !~ '^[1-9][0-9]{0,3}$' OR (r->>'version')::bigint NOT BETWEEN 1 AND 1000
   OR jsonb_typeof(r->'sourceSHA256') IS DISTINCT FROM 'string' OR r->>'sourceSHA256' !~ '^[a-f0-9]{64}$' OR r->>'sourceSHA256'=repeat('0',64)
   OR r->>'recordId'=ANY(ids) OR r->>'sourceSHA256'=ANY(hashes) THEN RETURN NULL; END IF;
   ids:=array_append(ids,r->>'recordId');hashes:=array_append(hashes,r->>'sourceSHA256');parts:=array_append(parts,rendered);
 END LOOP;
 IF raw<>convert_to(format('{"schema":1,"kind":"%s","audience":"adult_aggregate_only","rows":[%s]}',k,array_to_string(parts,',')),'UTF8') THEN RETURN NULL; END IF;
 RETURN raw;
 EXCEPTION WHEN data_exception THEN RETURN NULL;
 END;$fn$;
-- No model reads either member until its exact independent counterpart exists
-- and every registered experiment has a valid historical baseline.
CREATE FUNCTION snapshot_v1.a14_history_linked(campaign bytea,experiment bytea,now_epoch bigint) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE c jsonb; e jsonb; hist jsonb; ex jsonb; denom bigint; a date;b date;x date;y date;
 BEGIN
 IF snapshot_v1.a14_history_normalized('campaign_receipts',campaign) IS NULL
 OR snapshot_v1.a14_history_normalized('experiment_definitions',experiment) IS NULL OR now_epoch IS NULL THEN RETURN false; END IF;
 hist:=convert_from(campaign,'UTF8')::jsonb;ex:=convert_from(experiment,'UTF8')::jsonb;
 FOR c IN SELECT value FROM jsonb_array_elements(hist->'rows') LOOP
   IF (c->>'observedAtEpoch')::bigint>now_epoch THEN RETURN false; END IF;
 END LOOP;
 FOR e IN SELECT value FROM jsonb_array_elements(ex->'rows') LOOP
   SELECT value INTO c FROM jsonb_array_elements(hist->'rows') WHERE value->>'recordId'=e->>'baselineReceiptId';
   IF NOT FOUND OR c->>'version' IS DISTINCT FROM e->>'baselineReceiptVersion'
   OR c->>'sourceSHA256' IS DISTINCT FROM e->>'baselineSourceSHA256' THEN RETURN false; END IF;
   a:=(c->>'periodStart')::date;b:=(c->>'periodEndExclusive')::date;
   x:=(e->>'testStart')::date;y:=(e->>'testEndExclusive')::date;
   denom:=(c->>(e->>'denominator'))::bigint;
   IF b>x OR (c->>'observedAtEpoch')::bigint>(e->>'registeredAtEpoch')::bigint
   OR (e->>'registeredAtEpoch')::bigint>now_epoch
   OR (e->>'method'='matched_period_adult_aggregate' AND b-a<>y-x)
   OR denom IS NULL OR least(denom,(c->>'adultCohortSize')::bigint)<(e->>'minimumAdultSample')::bigint THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a14_history_bind(t text,s text,receipt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a14_history_approver','a14_history_importer','a14_history_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR t !~ '[^[:space:]]'
 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR receipt IS NULL OR receipt !~ '^a14-[a-f0-9]{32}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a14_history_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 -- Acquire one scoped subject lock before inspecting either receipt so
 -- revoking EITHER source serializes with the paired read/import.
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s,340101));
 RETURN true;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a14_approve_history(t text,s text,receipt text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,
 k text,content_sha text,until_epoch bigint,attested_adult_aggregate_source_verified_no_pii boolean) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE now_epoch bigint; m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user<>'a14_history_approver' OR attested_adult_aggregate_source_verified_no_pii IS DISTINCT FROM true
 OR NOT snapshot_v1.a14_history_bind(t,s,receipt)
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR k IS NULL OR k NOT IN ('campaign_receipts','experiment_definitions')
 OR content_sha IS NULL OR content_sha !~ '^[a-f0-9]{64}$' OR content_sha=repeat('0',64) THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 IF until_epoch IS NULL OR until_epoch<=now_epoch OR until_epoch>now_epoch+86400 THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A14' THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a14_history_approval(tenant_id,subject,receipt_id,job_id,worker_actor,generation,scope_grant_id,scope_generation,job_sha256,kind,normalized_sha256,provider,consent_until)
 VALUES(t,s,receipt,j,w,g,scope_id,scope_gen,job_sha,k,content_sha,'openai',until_epoch) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a14_import_history(t text,s text,receipt text,k text,raw bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE; now_epoch bigint;r jsonb; other_raw bytea;
 BEGIN
 IF session_user<>'a14_history_importer'
 OR current_setting('log_parameter_max_length',true) IS DISTINCT FROM '0'
 OR current_setting('log_parameter_max_length_on_error',true) IS DISTINCT FROM '0'
 OR NOT snapshot_v1.a14_history_bind(t,s,receipt) THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.a14_history_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt;
 IF NOT FOUND OR a.kind IS DISTINCT FROM k OR EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation WHERE tenant_id=t AND subject=s AND receipt_id=receipt) THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 IF a.consent_until<=now_epoch OR snapshot_v1.a14_history_normalized(k,raw) IS NULL
 OR encode(sha256(raw),'hex') IS DISTINCT FROM a.normalized_sha256 THEN RETURN false; END IF;
 IF k='campaign_receipts' THEN
   FOR r IN SELECT value FROM jsonb_array_elements(convert_from(raw,'UTF8')::jsonb->'rows') LOOP
     IF (r->>'observedAtEpoch')::bigint>now_epoch THEN RETURN false; END IF;
   END LOOP;
 ELSE
   SELECT v.content INTO other_raw FROM snapshot_v1.a14_history_approval x JOIN snapshot_v1.a14_history_snapshot v
   USING(tenant_id,subject,receipt_id)
   WHERE x.tenant_id=t AND x.subject=s AND x.kind='campaign_receipts'
   AND (x.job_id,x.worker_actor,x.generation,x.scope_grant_id,x.scope_generation,x.job_sha256)=(a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256)
   AND x.consent_until>now_epoch AND v.kind=x.kind AND v.normalized_sha256=x.normalized_sha256
   AND NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation z WHERE (z.tenant_id,z.subject,z.receipt_id)=(x.tenant_id,x.subject,x.receipt_id));
   IF NOT FOUND OR NOT snapshot_v1.a14_history_linked(other_raw,raw,now_epoch) THEN RETURN false; END IF;
 END IF;
 INSERT INTO snapshot_v1.a14_history_snapshot(tenant_id,subject,receipt_id,kind,content,normalized_sha256)
 VALUES(t,s,receipt,k,raw,a.normalized_sha256) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a14_revoke_history(t text,s text,receipt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a14_history_approver' OR NOT snapshot_v1.a14_history_bind(t,s,receipt) THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_history_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a14_history_revocation(tenant_id,subject,receipt_id) VALUES(t,s,receipt) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a14_history_read(t text,s text,receipt text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,k text,digest text)
 RETURNS TABLE(kind text,normalized_sha256 text,content bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE; v snapshot_v1.a14_history_snapshot%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE; grant_row snapshot_v1.role_attempt_grant%ROWTYPE;
 queue_allow snapshot_v1.queue_grant%ROWTYPE; instant timestamptz; now_epoch bigint; other_raw bytea; other_until bigint;
 BEGIN
 IF session_user<>'a14_history_reader' OR NOT snapshot_v1.a14_history_bind(t,s,receipt) THEN RETURN; END IF;
 SELECT a0.* INTO a FROM snapshot_v1.a14_history_approval a0 WHERE a0.tenant_id=t AND a0.subject=s AND a0.receipt_id=receipt;
 IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.kind,a.normalized_sha256)
 IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,k,digest)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=receipt) THEN RETURN; END IF;
 SELECT m0.* INTO m FROM snapshot_v1.membership m0 WHERE m0.tenant_id=t AND m0.subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A14' THEN RETURN; END IF;
 SELECT q0.* INTO q FROM snapshot_v1.queue_job q0 WHERE q0.tenant_id=t AND q0.subject=s AND q0.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner IS DISTINCT FROM w THEN RETURN; END IF;
 SELECT x.* INTO queue_allow FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT queue_allow.active THEN RETURN; END IF;
 SELECT x.* INTO grant_row FROM snapshot_v1.role_attempt_grant x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT grant_row.active OR NOT grant_row.kill_switch_clear OR NOT grant_row.inputs_reviewed OR grant_row.fixture_only
 OR grant_row.worker_actor<>w OR grant_row.role<>'A14' OR grant_row.skill<>'marketing-analytics'
 OR grant_row.version<>'w10-v1' OR grant_row.policy_version<>'role-artifact-v2' OR grant_row.route<>'gpt-primary' OR grant_row.model !~ '^gpt-'
 OR grant_row.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR grant_row.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7'
 OR grant_row.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169'
 OR grant_row.scope_grant_id<>scope_id OR grant_row.scope_generation<>scope_gen OR grant_row.role_job_sha256<>job_sha THEN RETURN; END IF;
 SELECT x.* INTO v FROM snapshot_v1.a14_history_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=receipt;
 IF NOT FOUND OR v.kind<>k OR v.normalized_sha256<>digest OR encode(sha256(v.content),'hex')<>digest THEN RETURN; END IF;
 SELECT vv.content,xx.consent_until INTO other_raw,other_until
 FROM snapshot_v1.a14_history_approval xx JOIN snapshot_v1.a14_history_snapshot vv USING(tenant_id,subject,receipt_id)
 WHERE xx.tenant_id=t AND xx.subject=s AND xx.kind<>k
 AND (xx.job_id,xx.worker_actor,xx.generation,xx.scope_grant_id,xx.scope_generation,xx.job_sha256)=(j,w,g,scope_id,scope_gen,job_sha)
 AND vv.kind=xx.kind AND vv.normalized_sha256=xx.normalized_sha256 AND encode(sha256(vv.content),'hex')=xx.normalized_sha256
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation z WHERE (z.tenant_id,z.subject,z.receipt_id)=(xx.tenant_id,xx.subject,xx.receipt_id));
 IF NOT FOUND THEN RETURN; END IF;
 instant:=clock_timestamp();now_epoch:=floor(extract(epoch FROM instant));
 IF least(a.consent_until,other_until)<=now_epoch OR q.lease_until<=instant OR q.deadline<=instant OR queue_allow.expires_at<=instant
 OR least(grant_row.deadline,grant_row.lease_until,grant_row.grant_expires_at,grant_row.reservation_expires_at)<=now_epoch THEN RETURN; END IF;
 IF NOT snapshot_v1.a14_history_linked(CASE WHEN k='campaign_receipts' THEN v.content ELSE other_raw END,
 CASE WHEN k='experiment_definitions' THEN v.content ELSE other_raw END,now_epoch) THEN RETURN; END IF;
 RETURN QUERY SELECT v.kind,v.normalized_sha256,v.content;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a14_history_normalized(text,bytea),snapshot_v1.a14_history_linked(bytea,bytea,bigint),
 snapshot_v1.a14_history_bind(text,text,text),
 snapshot_v1.a14_approve_history(text,text,text,text,text,bigint,text,bigint,text,text,text,bigint,boolean),
 snapshot_v1.a14_import_history(text,text,text,text,bytea),snapshot_v1.a14_revoke_history(text,text,text),
 snapshot_v1.a14_history_read(text,text,text,text,text,bigint,text,bigint,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a14_history_approver,a14_history_importer,a14_history_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_approve_history(text,text,text,text,text,bigint,text,bigint,text,text,text,bigint,boolean),snapshot_v1.a14_revoke_history(text,text,text) TO a14_history_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_import_history(text,text,text,text,bytea) TO a14_history_importer;
GRANT EXECUTE ON FUNCTION snapshot_v1.a14_history_read(text,text,text,text,text,bigint,text,bigint,text,text,text) TO a14_history_reader;
RESET ROLE;
COMMIT;
