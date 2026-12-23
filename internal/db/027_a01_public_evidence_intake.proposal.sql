-- Review-only 027, tenant-approved typed PUBLIC_EVIDENCE. No fetch/provider or ledger adoption.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;

CREATE TABLE snapshot_v1.a01_public_approval(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, receipt_id text NOT NULL CHECK(receipt_id ~ '^a01-[a-f0-9]{32}$'),
 job_id text NOT NULL, worker_actor text NOT NULL, generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope_grant_id text NOT NULL, scope_generation bigint NOT NULL CHECK(scope_generation>=1), job_sha256 text NOT NULL CHECK(job_sha256 ~ '^[a-f0-9]{64}$'),
 kind text NOT NULL CHECK(kind IN ('dated_public_source_snapshot','lawful_ad_library_observations')),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256 ~ '^[a-f0-9]{64}$'),
 provider text NOT NULL CHECK(provider='openai'), consent_until bigint NOT NULL, approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 UNIQUE(tenant_id,subject,job_id,generation,kind),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.a01_public_snapshot(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('dated_public_source_snapshot','lawful_ad_library_observations')),
 content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 1024),
 normalized_sha256 text NOT NULL CHECK(normalized_sha256 ~ '^[a-f0-9]{64}$' AND normalized_sha256=encode(sha256(content),'hex')),
 imported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,receipt_id) REFERENCES snapshot_v1.a01_public_approval(tenant_id,subject,receipt_id)
);
CREATE TABLE snapshot_v1.a01_public_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,receipt_id text NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,receipt_id),
 FOREIGN KEY(tenant_id,subject,receipt_id) REFERENCES snapshot_v1.a01_public_approval(tenant_id,subject,receipt_id)
);
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['a01_public_approval','a01_public_snapshot','a01_public_revocation'] LOOP
   EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',t);
   EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',t);
   EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',t);
   EXECUTE format($q$CREATE POLICY a01_scope_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
    USING(session_user IN ('a01_source_approver','a01_source_importer','a01_source_reader')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''))$q$,t);
 END LOOP;
 EXECUTE $q$CREATE POLICY a01_approve_insert ON snapshot_v1.a01_public_approval FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_source_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY a01_snapshot_insert ON snapshot_v1.a01_public_snapshot FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_source_importer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY a01_revoke_insert ON snapshot_v1.a01_public_revocation FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='a01_source_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''))$q$;
END $pol$;
-- Current viewer/worker, queue and model grant are checked by the definer only.
CREATE POLICY a01_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('a01_source_approver','a01_source_importer','a01_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY a01_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('a01_source_approver','a01_source_importer','a01_source_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(false);
CREATE POLICY a01_queue_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user='a01_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_queue_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='a01_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),'')) WITH CHECK(false);
CREATE POLICY a01_queue_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(session_user='a01_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),''));
CREATE POLICY a01_queue_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(session_user='a01_source_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.a01_subject',true),'')) WITH CHECK(false);

-- Strict ASCII URL (public business page only; no query, fragment, auth, email,
-- raw captures, text or user-provided instructions). Public/lawful classification
-- is explicit trusted approver attestation; syntax alone never proves that.
CREATE FUNCTION snapshot_v1.a01_normalized(k text,u text,captured bigint,observation text,channel text) RETURNS bytea
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF k IS NULL OR u IS NULL OR captured IS NULL OR observation IS NULL OR channel IS NULL
 OR captured NOT BETWEEN 1 AND 253402300799
 OR octet_length(u)>240 OR u !~ '^https://([a-z][a-z0-9-]{0,62}\.)+[a-z]{2,12}(/[a-z0-9][a-z0-9_-]{0,47}){0,6}/?$'
 OR u ~ '(^https://|\.)(localhost|local|internal|example|invalid|test)(/|\.|$)'
 OR (channel='meta_ad_library' AND u !~ '^https://www\.facebook\.com/ads/library(/|$)')
 OR (channel='google_ads_transparency' AND u !~ '^https://adstransparency\.google\.com(/|$)')
 OR (channel='tiktok_commercial_library' AND u !~ '^https://library\.tiktok\.com(/|$)')
 OR (k='dated_public_source_snapshot' AND (channel<>'public_web' OR observation NOT IN ('public_offer_visible','public_pricing_visible','public_business_positioning','public_educational_content')))
 OR (k='lawful_ad_library_observations' AND (channel NOT IN ('meta_ad_library','google_ads_transparency','tiktok_commercial_library') OR observation NOT IN ('public_ad_observed','public_ad_video_observed','public_ad_image_observed')))
 OR k NOT IN ('dated_public_source_snapshot','lawful_ad_library_observations') THEN RETURN NULL; END IF;
 RETURN convert_to(format('{"schema":1,"kind":"%s","sourceUrl":"%s","capturedAtUtcEpoch":%s,"observation":"%s","channel":"%s","audience":"adult_general_only"}',k,u,captured,observation,channel),'UTF8');
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_bind(t text,s text,receipt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a01_source_approver','a01_source_importer','a01_source_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR t !~ '[^[:space:]]'
 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR receipt IS NULL OR receipt !~ '^a01-[a-f0-9]{32}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||receipt,270101));
 RETURN true;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_approve_public(t text,s text,receipt text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,
 k text,content_sha text,until_epoch bigint,attested_public_adult_lawful_no_pii boolean) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE now_epoch bigint; m snapshot_v1.membership%ROWTYPE;
 BEGIN
 IF session_user<>'a01_source_approver' OR attested_public_adult_lawful_no_pii IS DISTINCT FROM true OR NOT snapshot_v1.a01_bind(t,s,receipt)
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR k IS NULL OR k NOT IN ('dated_public_source_snapshot','lawful_ad_library_observations')
 OR content_sha IS NULL OR content_sha !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 IF until_epoch IS NULL OR until_epoch<=now_epoch OR until_epoch>now_epoch+86400 THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a01_public_approval(tenant_id,subject,receipt_id,job_id,worker_actor,generation,scope_grant_id,scope_generation,job_sha256,kind,normalized_sha256,provider,consent_until)
 VALUES(t,s,receipt,j,w,g,scope_id,scope_gen,job_sha,k,content_sha,'openai',until_epoch) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_import_public(t text,s text,receipt text,k text,u text,captured bigint,observation text,channel text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a01_public_approval%ROWTYPE; raw bytea; now_epoch bigint;
 BEGIN
 IF session_user<>'a01_source_importer'
 OR current_setting('log_parameter_max_length',true) IS DISTINCT FROM '0'
 OR current_setting('log_parameter_max_length_on_error',true) IS DISTINCT FROM '0'
 OR NOT snapshot_v1.a01_bind(t,s,receipt) THEN RETURN false; END IF;
 SELECT * INTO a FROM snapshot_v1.a01_public_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt;
 IF NOT FOUND OR a.kind IS DISTINCT FROM k OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation WHERE tenant_id=t AND subject=s AND receipt_id=receipt) THEN RETURN false; END IF;
 now_epoch:=floor(extract(epoch FROM clock_timestamp()));
 raw:=snapshot_v1.a01_normalized(k,u,captured,observation,channel);
 IF raw IS NULL OR captured>now_epoch OR captured<now_epoch-604800 OR a.consent_until<=now_epoch
 OR encode(sha256(raw),'hex') IS DISTINCT FROM a.normalized_sha256 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a01_public_snapshot(tenant_id,subject,receipt_id,kind,content,normalized_sha256)
 VALUES(t,s,receipt,k,raw,a.normalized_sha256) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_revoke_public(t text,s text,receipt text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'a01_source_approver' OR NOT snapshot_v1.a01_bind(t,s,receipt) THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.a01_public_approval WHERE tenant_id=t AND subject=s AND receipt_id=receipt) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.a01_public_revocation(tenant_id,subject,receipt_id) VALUES(t,s,receipt) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$fn$;
CREATE FUNCTION snapshot_v1.a01_read_public(t text,s text,receipt text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text,k text,digest text)
 RETURNS TABLE(kind text,normalized_sha256 text,content bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE; grant_row snapshot_v1.role_attempt_grant%ROWTYPE;
 queue_allow snapshot_v1.queue_grant%ROWTYPE; instant timestamptz; now_epoch bigint; captured bigint;
 BEGIN
 IF session_user<>'a01_source_reader' OR NOT snapshot_v1.a01_bind(t,s,receipt) THEN RETURN; END IF;
 SELECT a0.* INTO a FROM snapshot_v1.a01_public_approval a0 WHERE a0.tenant_id=t AND a0.subject=s AND a0.receipt_id=receipt;
 IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.kind,a.normalized_sha256)
 IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,k,digest)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=receipt) THEN RETURN; END IF;
 SELECT m0.* INTO m FROM snapshot_v1.membership m0 WHERE m0.tenant_id=t AND m0.subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN; END IF;
 SELECT q0.* INTO q FROM snapshot_v1.queue_job q0 WHERE q0.tenant_id=t AND q0.subject=s AND q0.request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'RUNNING' OR q.generation<>g OR q.lease_owner IS DISTINCT FROM w THEN RETURN; END IF;
 SELECT x.* INTO queue_allow FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s FOR SHARE;
 IF NOT FOUND OR NOT queue_allow.active THEN RETURN; END IF;
 SELECT x.* INTO grant_row FROM snapshot_v1.role_attempt_grant x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT grant_row.active OR NOT grant_row.kill_switch_clear OR NOT grant_row.inputs_reviewed OR grant_row.fixture_only
 OR grant_row.worker_actor<>w OR grant_row.role<>'A01' OR grant_row.skill<>'marketing-competitor-profiling'
 OR grant_row.version<>'w10-v1' OR grant_row.policy_version<>'role-artifact-v2'
 OR grant_row.skill_sha256<>'29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2'
 OR grant_row.envelope_sha256<>'e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853'
 OR grant_row.scope_grant_id<>scope_id OR grant_row.scope_generation<>scope_gen OR grant_row.role_job_sha256<>job_sha THEN RETURN; END IF;
 SELECT x.* INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=receipt;
 IF NOT FOUND OR v.kind<>k OR v.normalized_sha256<>digest OR encode(sha256(v.content),'hex')<>digest THEN RETURN; END IF;
 instant:=clock_timestamp();now_epoch:=floor(extract(epoch FROM instant));
 captured:=(convert_from(v.content,'UTF8')::jsonb->>'capturedAtUtcEpoch')::bigint;
 IF captured>now_epoch OR captured<now_epoch-604800 OR a.consent_until<=now_epoch
 OR q.lease_until<=instant OR q.deadline<=instant OR queue_allow.expires_at<=instant
 OR least(grant_row.deadline,grant_row.lease_until,grant_row.grant_expires_at,grant_row.reservation_expires_at)<=now_epoch THEN RETURN; END IF;
 RETURN QUERY SELECT v.kind,v.normalized_sha256,v.content;
 END;$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.a01_normalized(text,text,bigint,text,text),snapshot_v1.a01_bind(text,text,text),
 snapshot_v1.a01_approve_public(text,text,text,text,text,bigint,text,bigint,text,text,text,bigint,boolean),
 snapshot_v1.a01_import_public(text,text,text,text,text,bigint,text,text),
 snapshot_v1.a01_revoke_public(text,text,text),
 snapshot_v1.a01_read_public(text,text,text,text,text,bigint,text,bigint,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO a01_source_approver,a01_source_importer,a01_source_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_approve_public(text,text,text,text,text,bigint,text,bigint,text,text,text,bigint,boolean),snapshot_v1.a01_revoke_public(text,text,text) TO a01_source_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_import_public(text,text,text,text,text,bigint,text,text) TO a01_source_importer;
GRANT EXECUTE ON FUNCTION snapshot_v1.a01_read_public(text,text,text,text,text,bigint,text,bigint,text,text,text) TO a01_source_reader;
RESET ROLE;
COMMIT;
