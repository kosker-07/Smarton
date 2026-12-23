-- Review-only separate CR18 namespace. Not canonical adoption, no seed, no spend.
-- Provision media_runtime, media_reconciler, media_authority, media_receipt_issuer
-- as independent NOINHERIT/NOBYPASSRLS logins, with no memberships, before applying.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.media_cap (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 period_start date NOT NULL CHECK(extract(day FROM period_start)=1 AND isfinite(period_start)),
 owner_cap_sha256 text NOT NULL CHECK(owner_cap_sha256 ~ '^[0-9a-f]{64}$'),
 cap bigint NOT NULL CHECK(cap BETWEEN 0 AND 1000000000000),
 held bigint NOT NULL DEFAULT 0 CHECK(held>=0), settled bigint NOT NULL DEFAULT 0 CHECK(settled>=0),
 stopped boolean NOT NULL DEFAULT true, PRIMARY KEY(tenant_id,period_start), CHECK(held<=cap-settled)
);
-- Conservative lifetime available ceiling for one independently verified
-- prepaid account snapshot; no top-up/reset or automatic month rollover.
CREATE TABLE snapshot_v1.media_prepaid (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 account_ref text NOT NULL CHECK(account_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 account_sha256 text NOT NULL UNIQUE CHECK(account_sha256 ~ '^[0-9a-f]{64}$'),
 balance_evidence_sha256 text NOT NULL CHECK(balance_evidence_sha256 ~ '^[0-9a-f]{64}$'),
 owner_ceiling_sha256 text NOT NULL CHECK(owner_ceiling_sha256 ~ '^[0-9a-f]{64}$'),
 available_ceiling bigint NOT NULL CHECK(available_ceiling BETWEEN 0 AND 1000000000000),
 held bigint NOT NULL DEFAULT 0 CHECK(held>=0), settled bigint NOT NULL DEFAULT 0 CHECK(settled>=0),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until)),
 stopped boolean NOT NULL DEFAULT true, PRIMARY KEY(tenant_id,account_ref), CHECK(held<=available_ceiling-settled)
);
-- One exact independently approved quote/rights/model/retention fingerprint per intent.
CREATE TABLE snapshot_v1.media_grant (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,
 intent text NOT NULL CHECK(intent ~ '^[A-Za-z0-9_-]{1,96}$'),
 account_ref text NOT NULL CHECK(account_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 role text NOT NULL CHECK(role IN ('A04','A05')),
 worker_actor snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation BETWEEN 1 AND 2),
 fingerprint text NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 quote_microusd bigint NOT NULL CHECK(quote_microusd BETWEEN 1 AND 1000000000000),
 period_start date NOT NULL,
 model text NOT NULL CHECK(model IN ('higgsfield-ai/soul/v2/standard','kling-video/v3.0/std/text-to-video')),
 retention_seconds integer NOT NULL CHECK(retention_seconds BETWEEN 3600 AND 604800),
 replay_seconds integer NOT NULL CHECK(replay_seconds BETWEEN 1 AND 3600),
 CHECK((role='A04')=(model='higgsfield-ai/soul/v2/standard')),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)), active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,subject,job_id,intent),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,period_start) REFERENCES snapshot_v1.media_cap(tenant_id,period_start),
 FOREIGN KEY(tenant_id,account_ref) REFERENCES snapshot_v1.media_prepaid(tenant_id,account_ref)
);
CREATE TABLE snapshot_v1.media_approval (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL, intent text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('owner','quote','rights','a15_preflight')),
 grant_sha256 text NOT NULL CHECK(grant_sha256 ~ '^[0-9a-f]{64}$'),
 evidence_sha256 text NOT NULL CHECK(evidence_sha256 ~ '^[0-9a-f]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,subject,job_id,intent,kind),
 FOREIGN KEY(tenant_id,subject,job_id,intent) REFERENCES snapshot_v1.media_grant(tenant_id,subject,job_id,intent)
);
CREATE TABLE snapshot_v1.media_intent (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL, intent text NOT NULL,
 account_ref text NOT NULL, role text NOT NULL CHECK(role IN ('A04','A05')),
 fingerprint text NOT NULL CHECK(fingerprint ~ '^[a-f0-9]{64}$'),
 idempotency_key uuid NOT NULL UNIQUE,
 replay_until timestamptz NOT NULL CHECK(isfinite(replay_until)),
 request_id uuid UNIQUE, state text NOT NULL DEFAULT 'prepared' CHECK(state IN ('prepared','unknown','queued','in_progress','completed','failed','nsfw','canceled')),
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 reserved bigint NOT NULL CHECK(reserved BETWEEN 1 AND 1000000000000),
 settled boolean NOT NULL DEFAULT false,
 blocked boolean NOT NULL DEFAULT false,
 submit_attempts integer NOT NULL DEFAULT 0 CHECK(submit_attempts BETWEEN 0 AND 3),
 poll_attempts integer NOT NULL DEFAULT 0 CHECK(poll_attempts BETWEEN 0 AND 360),
 cancel_attempts integer NOT NULL DEFAULT 0 CHECK(cancel_attempts BETWEEN 0 AND 3),
 claim_token uuid, claim_op text CHECK(claim_op IN ('submit','poll','cancel')),
 claim_until timestamptz, presend_at timestamptz, next_poll_after timestamptz,
 response_sha256 text CHECK(response_sha256 ~ '^[a-f0-9]{64}$'),
 output_error boolean NOT NULL DEFAULT false,
 sealed_locator bytea CHECK(octet_length(sealed_locator) BETWEEN 32 AND 16384),
 locator_expires_at timestamptz CHECK(isfinite(locator_expires_at)),
 PRIMARY KEY(tenant_id,subject,job_id,intent),
 FOREIGN KEY(tenant_id,subject,job_id,intent) REFERENCES snapshot_v1.media_grant(tenant_id,subject,job_id,intent),
 CHECK((claim_token IS NULL)=(claim_op IS NULL) AND (claim_token IS NULL)=(claim_until IS NULL)),
 CHECK(presend_at IS NULL OR (claim_token IS NOT NULL AND presend_at<claim_until)),
 CHECK((request_id IS NULL)=(state IN ('prepared','unknown'))),
 CHECK(NOT settled OR state IN ('completed','failed','nsfw','canceled')),
 CHECK(NOT output_error OR state='completed'),
 CHECK((state='completed' AND NOT output_error)=(sealed_locator IS NOT NULL)),
 CHECK((locator_expires_at IS NULL)=(sealed_locator IS NULL))
);
CREATE TABLE snapshot_v1.media_verified_receipt (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL, intent text NOT NULL,
 request_id uuid NOT NULL UNIQUE, fingerprint text NOT NULL CHECK(fingerprint ~ '^[a-f0-9]{64}$'),
 receipt_sha256 text NOT NULL UNIQUE CHECK(receipt_sha256 ~ '^[a-f0-9]{64}$'),
 actual bigint NOT NULL CHECK(actual BETWEEN 0 AND 1000000000000),
 PRIMARY KEY(tenant_id,subject,job_id,intent),
 FOREIGN KEY(tenant_id,subject,job_id,intent) REFERENCES snapshot_v1.media_intent(tenant_id,subject,job_id,intent)
);
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['media_cap','media_prepaid','media_grant','media_approval','media_intent','media_verified_receipt'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  EXECUTE format('CREATE POLICY media_owner_scope ON snapshot_v1.%I TO snapshot_owner USING (session_user IN (''media_runtime'',''media_reconciler'',''media_authority'',''media_receipt_issuer'',''media_owner_approver'',''media_quote_reviewer'',''media_rights_reviewer'',''media_a15_reviewer'') AND tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') %s) WITH CHECK (session_user IN (''media_runtime'',''media_reconciler'',''media_authority'',''media_receipt_issuer'',''media_owner_approver'',''media_quote_reviewer'',''media_rights_reviewer'',''media_a15_reviewer'') AND tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') %s)',tab,
    CASE WHEN tab IN ('media_cap','media_prepaid') THEN '' ELSE 'AND subject=nullif(current_setting(''smarton.media_subject'',true),'''')' END,
    CASE WHEN tab IN ('media_cap','media_prepaid') THEN '' ELSE 'AND subject=nullif(current_setting(''smarton.media_subject'',true),'''')' END);
 END LOOP;
END $p$;
CREATE POLICY media_authority_cap ON snapshot_v1.media_cap TO media_authority,media_owner_approver
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY media_prepaid_owner ON snapshot_v1.media_prepaid TO media_authority,media_owner_approver
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY media_cap_stop_only ON snapshot_v1.media_cap AS RESTRICTIVE FOR UPDATE TO media_authority USING(true) WITH CHECK(stopped);
CREATE POLICY media_prepaid_stop_only ON snapshot_v1.media_prepaid AS RESTRICTIVE FOR UPDATE TO media_authority USING(true) WITH CHECK(stopped);
CREATE POLICY media_authority_grant ON snapshot_v1.media_grant TO media_authority
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''));
-- Existing queue and member reads require additional explicit definer policies.
CREATE POLICY media_read_parent ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(session_user='media_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''));
CREATE POLICY media_lock_parent ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='media_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''))
 WITH CHECK(false);
CREATE POLICY media_read_queue_grant ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(session_user='media_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''));
CREATE POLICY media_lock_queue_grant ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(session_user='media_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''))
 WITH CHECK(false);
CREATE POLICY media_read_member ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='media_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject IN (nullif(current_setting('smarton.media_subject',true),''),nullif(current_setting('smarton.media_worker',true),'')));
CREATE POLICY media_lock_member ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='media_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject IN (nullif(current_setting('smarton.media_subject',true),''),nullif(current_setting('smarton.media_worker',true),'')))
 WITH CHECK(false);
GRANT USAGE ON SCHEMA snapshot_v1 TO media_runtime,media_reconciler,media_authority,media_receipt_issuer,media_owner_approver,media_quote_reviewer,media_rights_reviewer,media_a15_reviewer;
GRANT SELECT,UPDATE(stopped) ON snapshot_v1.media_cap,snapshot_v1.media_prepaid TO media_authority;
GRANT SELECT,INSERT(tenant_id,period_start,owner_cap_sha256,cap,stopped),UPDATE(stopped) ON snapshot_v1.media_cap TO media_owner_approver;
GRANT SELECT,INSERT(tenant_id,account_ref,account_sha256,balance_evidence_sha256,owner_ceiling_sha256,available_ceiling,valid_until,stopped),UPDATE(stopped) ON snapshot_v1.media_prepaid TO media_owner_approver;
GRANT SELECT,INSERT,UPDATE(active) ON snapshot_v1.media_grant TO media_authority;
CREATE POLICY media_revoke_only ON snapshot_v1.media_grant AS RESTRICTIVE FOR UPDATE TO media_authority USING(active) WITH CHECK(NOT active);
-- An immutable exact digest includes the model, retention, quote amount,
-- UTC-month cap approval, account identity and prepaid evidence. The four
-- independent trusted approval roles must each verify their evidence externally.
CREATE FUNCTION snapshot_v1.media_binding_digest(t text,s text,j text,i text)
 RETURNS text LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $digest$
 SELECT encode(sha256(convert_to(jsonb_build_array(g.tenant_id,g.subject,g.job_id,g.intent,
    g.account_ref,g.role,g.worker_actor,g.lease_generation,g.fingerprint,g.quote_microusd,g.period_start,
    g.model,g.retention_seconds,g.replay_seconds,extract(epoch FROM g.expires_at),b.owner_cap_sha256,b.cap,
    p.account_sha256,p.balance_evidence_sha256,p.owner_ceiling_sha256,p.available_ceiling,extract(epoch FROM p.valid_until))::text,'UTF8')),'hex')
 FROM snapshot_v1.media_grant g JOIN snapshot_v1.media_cap b ON (b.tenant_id,b.period_start)=(g.tenant_id,g.period_start)
 JOIN snapshot_v1.media_prepaid p ON (p.tenant_id,p.account_ref)=(g.tenant_id,g.account_ref)
 WHERE (g.tenant_id,g.subject,g.job_id,g.intent)=(t,s,j,i)
 AND t=nullif(current_setting('smarton.tenant',true),'') AND s=nullif(current_setting('smarton.media_subject',true),'')
 $digest$;
REVOKE ALL ON FUNCTION snapshot_v1.media_binding_digest(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_binding_digest(text,text,text,text) TO media_owner_approver,media_quote_reviewer,media_rights_reviewer,media_a15_reviewer;
CREATE FUNCTION snapshot_v1.media_approve(t text,s text,j text,i text,kind_value text,binding_value text,evidence_value text,expiry timestamptz)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $approval$
 DECLARE g snapshot_v1.media_grant%ROWTYPE; old snapshot_v1.media_approval%ROWTYPE; actual text;
 BEGIN
 IF kind_value IS DISTINCT FROM (CASE session_user WHEN 'media_owner_approver' THEN 'owner' WHEN 'media_quote_reviewer' THEN 'quote'
 WHEN 'media_rights_reviewer' THEN 'rights' WHEN 'media_a15_reviewer' THEN 'a15_preflight' ELSE NULL END)
 OR kind_value IS NULL OR t IS NULL OR s IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS DISTINCT FROM nullif(current_setting('smarton.media_subject',true),'')
 OR evidence_value IS NULL OR evidence_value !~ '^[a-f0-9]{64}$' OR expiry IS NULL OR NOT isfinite(expiry) OR NOT snapshot_v1.recovery_is_open()
 THEN RETURN false;END IF;
 SELECT x.* INTO g FROM snapshot_v1.media_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i) FOR SHARE;
 IF NOT FOUND OR NOT g.active OR expiry>g.expires_at OR expiry<=clock_timestamp() THEN RETURN false;END IF;
 actual:=snapshot_v1.media_binding_digest(t,s,j,i);
 IF actual IS NULL OR binding_value IS DISTINCT FROM actual THEN RETURN false;END IF;
 SELECT x.* INTO old FROM snapshot_v1.media_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.intent,x.kind)=(t,s,j,i,kind_value);
 IF FOUND THEN RETURN (old.grant_sha256,old.evidence_sha256,old.expires_at)=(actual,evidence_value,expiry);END IF;
 INSERT INTO snapshot_v1.media_approval VALUES(t,s,j,i,kind_value,actual,evidence_value,expiry);
 RETURN true;
 EXCEPTION WHEN unique_violation THEN RETURN false;
 END $approval$;
REVOKE ALL ON FUNCTION snapshot_v1.media_approve(text,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_approve(text,text,text,text,text,text,text,timestamptz) TO media_owner_approver,media_quote_reviewer,media_rights_reviewer,media_a15_reviewer;
-- Independently verified issuer may write only the exact durable terminal
-- request, fingerprint and bounded actual cost. Replaying identical evidence
-- is idempotent; changing any field is denied, never overwritten.
CREATE FUNCTION snapshot_v1.media_record_receipt(t text,s text,j text,i text,rid uuid,fp text,digest text,actual_value bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $receipt$
 DECLARE r snapshot_v1.media_intent%ROWTYPE; old snapshot_v1.media_verified_receipt%ROWTYPE;
 BEGIN
 IF session_user<>'media_receipt_issuer' OR t IS NULL OR s IS NULL OR
   t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR
   s IS DISTINCT FROM nullif(current_setting('smarton.media_subject',true),'') OR
   rid IS NULL OR fp IS NULL OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR
   actual_value IS NULL OR actual_value<0 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false;END IF;
 SELECT x.* INTO r FROM snapshot_v1.media_intent x WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i) FOR UPDATE;
 IF NOT FOUND OR r.state NOT IN ('completed','failed','nsfw','canceled') OR r.request_id IS DISTINCT FROM rid OR
    r.fingerprint IS DISTINCT FROM fp OR actual_value>r.reserved THEN RETURN false;END IF;
 SELECT x.* INTO old FROM snapshot_v1.media_verified_receipt x WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i);
 IF FOUND THEN RETURN (old.request_id,old.fingerprint,old.receipt_sha256,old.actual)=(rid,fp,digest,actual_value);END IF;
 INSERT INTO snapshot_v1.media_verified_receipt VALUES(t,s,j,i,rid,fp,digest,actual_value);
 RETURN true;
 EXCEPTION WHEN unique_violation THEN RETURN false;
 END $receipt$;
REVOKE ALL ON FUNCTION snapshot_v1.media_record_receipt(text,text,text,text,uuid,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_record_receipt(text,text,text,text,uuid,text,text,bigint) TO media_receipt_issuer;
-- No direct runtime/reconciler ACLs. Raw prompt/URL never passed as plaintext.
CREATE FUNCTION snapshot_v1.media_apply(t text,s text,j text,i text,a text,role_value text,w text,gen bigint,
 op text,fp text,rev bigint,k uuid,token uuid,rid uuid,newstate text,digest text,cipher bytea,out_error boolean,model_value text,retention_value integer,locator_expiry timestamptz)
 RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.media_grant%ROWTYPE; b snapshot_v1.media_cap%ROWTYPE; p snapshot_v1.media_prepaid%ROWTYPE; r snapshot_v1.media_intent%ROWTYPE;
 receipt snapshot_v1.media_verified_receipt%ROWTYPE; parent snapshot_v1.queue_job%ROWTYPE; qg snapshot_v1.queue_grant%ROWTYPE;
 mcount integer; instant timestamptz; approval_until timestamptz; approved_count integer; approval_digest text; io_op text; ok boolean:=false;
 BEGIN
 IF session_user NOT IN ('media_runtime','media_reconciler') OR
    (session_user='media_reconciler') IS DISTINCT FROM (op='settle') OR
    t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR
    s IS DISTINCT FROM nullif(current_setting('smarton.media_subject',true),'') OR
    w IS DISTINCT FROM nullif(current_setting('smarton.media_worker',true),'') OR
    t IS NULL OR s IS NULL OR j IS NULL OR i IS NULL OR a IS NULL OR w IS NULL OR
    role_value IS NULL OR role_value NOT IN ('A04','A05') OR
    gen IS NULL OR gen NOT BETWEEN 1 AND 2 OR
    NOT snapshot_v1.recovery_is_open() THEN RETURN NULL; END IF;
 -- Deterministic lock order: member, immutable grant, month cap, prepaid account, intent; serialize both ledgers.
 IF op NOT IN ('settle','record','reason','cancel_release') THEN
   PERFORM 1 FROM snapshot_v1.membership x WHERE x.tenant_id=t AND x.subject IN (s,w) AND x.active ORDER BY x.subject FOR SHARE;
   GET DIAGNOSTICS mcount=ROW_COUNT;
   IF mcount<>(CASE WHEN s=w THEN 1 ELSE 2 END) THEN RETURN NULL; END IF;
 END IF;
 SELECT x.* INTO g FROM snapshot_v1.media_grant x WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i) FOR SHARE;
 IF NOT FOUND OR g.worker_actor<>w OR g.lease_generation<>gen THEN RETURN NULL; END IF;
 SELECT x.* INTO b FROM snapshot_v1.media_cap x WHERE (x.tenant_id,x.period_start)=(t,g.period_start) FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT x.* INTO p FROM snapshot_v1.media_prepaid x WHERE (x.tenant_id,x.account_ref)=(t,g.account_ref) FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT x.* INTO r FROM snapshot_v1.media_intent x WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i) FOR UPDATE;
 instant:=clock_timestamp();
 IF op='prepare' THEN
   IF NOT FOUND THEN
     IF b.stopped OR p.stopped OR p.valid_until<=instant OR NOT g.active OR g.expires_at<=instant OR g.account_ref<>a OR g.role<>role_value
       OR g.period_start<>date_trunc('month',instant AT TIME ZONE 'UTC')::date
       OR model_value IS DISTINCT FROM g.model OR retention_value IS DISTINCT FROM g.retention_seconds
       OR fp IS DISTINCT FROM g.fingerprint OR g.quote_microusd>b.cap-b.held-b.settled
       OR g.quote_microusd>p.available_ceiling-p.held-p.settled THEN RETURN NULL; END IF;
     SELECT x.* INTO qg FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;
     IF NOT FOUND OR NOT qg.active OR qg.expires_at<=instant THEN RETURN NULL;END IF;
     SELECT x.* INTO parent FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR SHARE;
     IF NOT FOUND THEN RETURN NULL;END IF;
     instant:=clock_timestamp();
     IF NOT g.active OR g.expires_at<=instant OR NOT qg.active OR qg.expires_at<=instant OR
        parent.state<>'RUNNING' OR parent.lease_owner IS DISTINCT FROM w OR parent.generation<>gen OR parent.lease_until<=instant OR parent.deadline<=instant THEN RETURN NULL;END IF;
     approval_digest:=snapshot_v1.media_binding_digest(t,s,j,i);
     SELECT count(*),min(x.expires_at) INTO approved_count,approval_until FROM snapshot_v1.media_approval x
       WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i) AND x.grant_sha256=approval_digest;
     instant:=clock_timestamp();
     IF approved_count<>4 OR approval_until<=instant OR g.expires_at<=instant OR p.valid_until<=instant OR
        parent.lease_until<=instant OR parent.deadline<=instant OR qg.expires_at<=instant OR
        g.period_start<>date_trunc('month',instant AT TIME ZONE 'UTC')::date THEN RETURN NULL;END IF;
     INSERT INTO snapshot_v1.media_intent(tenant_id,subject,job_id,intent,account_ref,role,fingerprint,idempotency_key,reserved,replay_until)
       VALUES(t,s,j,i,a,role_value,fp,gen_random_uuid(),g.quote_microusd,least(instant+make_interval(secs=>g.replay_seconds),approval_until,g.expires_at,p.valid_until,(g.period_start+interval '1 month') AT TIME ZONE 'UTC')) RETURNING * INTO r;
     UPDATE snapshot_v1.media_cap SET held=held+r.reserved WHERE (tenant_id,period_start)=(t,g.period_start);
     UPDATE snapshot_v1.media_prepaid SET held=held+r.reserved WHERE (tenant_id,account_ref)=(t,g.account_ref);
   END IF;
   -- Existing exact logical identity is returned to caller for mismatch 422;
   -- no fresh allocation, no new hold.
 ELSIF NOT FOUND OR r.account_ref<>a OR r.role<>role_value THEN RETURN NULL;
 ELSIF op='load' THEN NULL;
 ELSE
   IF r.revision IS DISTINCT FROM rev OR r.idempotency_key IS DISTINCT FROM k OR r.fingerprint IS DISTINCT FROM fp THEN RETURN NULL;END IF;
   IF op='settle' THEN
     IF r.state NOT IN ('completed','failed','nsfw','canceled') OR rid IS DISTINCT FROM r.request_id THEN RETURN NULL; END IF;
     IF r.settled THEN ok:=true;
     ELSE
       SELECT x.* INTO receipt FROM snapshot_v1.media_verified_receipt x WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i);
       IF NOT FOUND OR receipt.request_id<>r.request_id OR receipt.fingerprint<>r.fingerprint OR receipt.actual>r.reserved THEN RETURN NULL;END IF;
       UPDATE snapshot_v1.media_cap SET held=held-r.reserved,settled=settled+receipt.actual WHERE (tenant_id,period_start)=(t,g.period_start);
       UPDATE snapshot_v1.media_prepaid SET held=held-r.reserved,settled=settled+receipt.actual WHERE (tenant_id,account_ref)=(t,g.account_ref);
       UPDATE snapshot_v1.media_intent SET settled=true WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) RETURNING * INTO r;
       ok:=true;
     END IF;
   ELSIF op IN ('submit','poll','cancel','presend') THEN
     IF token IS NULL OR r.state IN ('completed','failed','nsfw','canceled') THEN RETURN NULL;END IF;
     IF op='presend' THEN
       IF token IS DISTINCT FROM r.claim_token OR r.claim_until<=instant OR r.presend_at IS NOT NULL OR newstate IS DISTINCT FROM r.claim_op THEN RETURN NULL;END IF;
     ELSIF r.claim_until IS NOT NULL AND r.claim_until>instant THEN RETURN NULL;END IF;

     io_op:=CASE WHEN op='presend' THEN r.claim_op ELSE op END;
     IF NOT g.active OR g.expires_at<=instant THEN RETURN NULL;END IF;
     SELECT x.* INTO qg FROM snapshot_v1.queue_grant x WHERE (x.tenant_id,x.subject)=(t,s) FOR SHARE;
     IF NOT FOUND OR NOT qg.active OR qg.expires_at<=instant THEN RETURN NULL;END IF;
     SELECT x.* INTO parent FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR SHARE;
     IF NOT FOUND THEN RETURN NULL;END IF;
     instant:=clock_timestamp();
     IF NOT g.active OR g.expires_at<=instant OR NOT qg.active OR qg.expires_at<=instant OR
        parent.state<>'RUNNING' OR parent.lease_owner IS DISTINCT FROM w OR parent.generation<>gen OR parent.lease_until<=instant OR parent.deadline<=instant THEN RETURN NULL;END IF;
     IF io_op='submit' THEN
       approval_digest:=snapshot_v1.media_binding_digest(t,s,j,i);
       SELECT count(*),min(x.expires_at) INTO approved_count,approval_until FROM snapshot_v1.media_approval x
          WHERE (x.tenant_id,x.subject,x.job_id,x.intent)=(t,s,j,i) AND x.grant_sha256=approval_digest;
       instant:=clock_timestamp();
       IF b.stopped OR p.stopped OR p.valid_until<=instant OR approved_count<>4 OR approval_until<=instant OR
          g.period_start<>date_trunc('month',instant AT TIME ZONE 'UTC')::date OR g.expires_at<=instant OR qg.expires_at<=instant OR
          parent.lease_until<=instant OR parent.deadline<=instant OR r.replay_until<=instant OR r.blocked OR r.request_id IS NOT NULL OR (op<>'presend' AND r.submit_attempts>=3) THEN RETURN NULL;END IF;
     ELSIF r.request_id IS NULL OR NOT g.active OR g.expires_at<=instant THEN RETURN NULL;
     ELSIF io_op='poll' AND op<>'presend' AND (r.poll_attempts>=360 OR (r.next_poll_after IS NOT NULL AND r.next_poll_after>instant)) THEN RETURN NULL;
     ELSIF io_op='cancel' AND (r.state<>'queued' OR (op<>'presend' AND r.cancel_attempts>=3)) THEN RETURN NULL;
     END IF;
     IF op='presend' THEN
       -- One atomic immediate-before-byte consumption, no extension of claim.
       instant:=clock_timestamp();
       IF r.claim_until<=instant OR r.claim_until>least(parent.lease_until,parent.deadline,g.expires_at,qg.expires_at) OR parent.lease_until<=instant OR parent.deadline<=instant OR g.expires_at<=instant OR qg.expires_at<=instant OR
          (io_op='submit' AND (approval_until<=instant OR p.valid_until<=instant OR r.replay_until<=instant OR r.claim_until>least(approval_until,p.valid_until,r.replay_until,(g.period_start+interval '1 month') AT TIME ZONE 'UTC') OR g.period_start<>date_trunc('month',instant AT TIME ZONE 'UTC')::date)) THEN RETURN NULL;END IF;
       UPDATE snapshot_v1.media_intent SET presend_at=instant WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) RETURNING * INTO r;
     ELSE
     UPDATE snapshot_v1.media_intent SET claim_token=token,claim_op=op,presend_at=NULL,claim_until=least(instant+interval '45 seconds',g.expires_at,qg.expires_at,parent.lease_until,parent.deadline,CASE WHEN op='submit' THEN least(approval_until,p.valid_until,r.replay_until,(g.period_start+interval '1 month') AT TIME ZONE 'UTC') ELSE instant+interval '45 seconds' END),
       submit_attempts=submit_attempts+(op='submit')::int,poll_attempts=poll_attempts+(op='poll')::int,
       cancel_attempts=cancel_attempts+(op='cancel')::int,
       next_poll_after=CASE WHEN op='poll' THEN instant+interval '2 seconds' WHEN op='cancel' THEN NULL ELSE next_poll_after END
       WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) RETURNING * INTO r;
     END IF;
     ok:=true;
   ELSIF op IN ('record','reason','cancel_release') THEN
     instant:=clock_timestamp();
     IF token IS NULL OR token IS DISTINCT FROM r.claim_token OR r.claim_until<=instant THEN RETURN NULL;END IF;
     IF op='record' THEN
       IF r.presend_at IS NULL OR rid IS NULL OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR newstate IS NULL OR
         (r.claim_op='submit' AND (r.request_id IS NOT NULL OR newstate<>'queued')) OR
         (r.claim_op='poll' AND (r.request_id IS DISTINCT FROM rid OR newstate NOT IN ('queued','in_progress','completed','failed','nsfw','canceled') OR (r.state='in_progress' AND newstate='queued'))) OR
         r.claim_op='cancel' OR out_error IS NULL OR (out_error AND newstate<>'completed') OR
         ((newstate='completed' AND NOT out_error) IS DISTINCT FROM (cipher IS NOT NULL)) THEN RETURN NULL;END IF;
       -- Even unusable/expired/future output is an identified completion,
       -- retain accounting receipt and quarantine locator instead of hiding cost.
       IF newstate='completed' AND NOT out_error AND (locator_expiry IS NULL OR NOT isfinite(locator_expiry) OR locator_expiry<=instant OR locator_expiry>instant+make_interval(secs=>g.retention_seconds)) THEN
          cipher:=NULL; locator_expiry:=NULL; out_error:=true;
       END IF;
       IF cipher IS NULL THEN locator_expiry:=NULL; END IF;
       UPDATE snapshot_v1.media_intent SET request_id=rid,state=newstate,response_sha256=digest,output_error=out_error,sealed_locator=cipher,locator_expires_at=locator_expiry,revision=revision+1,
         claim_token=NULL,claim_op=NULL,claim_until=NULL,presend_at=NULL WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) RETURNING * INTO r;
     ELSIF op='reason' THEN
       IF newstate IS NULL OR NOT (
          (r.claim_op='submit' AND newstate IN ('invalid_transport','provider_422','submission_unconfirmed')) OR
          (r.claim_op='poll' AND newstate IN ('poll_unconfirmed','status_regression')) OR
          (r.claim_op='cancel' AND newstate='cancel_unconfirmed')) THEN RETURN NULL; END IF;
       UPDATE snapshot_v1.media_intent SET state=CASE WHEN request_id IS NULL THEN 'unknown' ELSE state END,
          blocked=blocked OR (newstate='provider_422'),revision=revision+1,claim_token=NULL,claim_op=NULL,claim_until=NULL,presend_at=NULL
          WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) RETURNING * INTO r;
     ELSIF r.claim_op='cancel' AND r.presend_at IS NOT NULL AND newstate='cancel_acknowledged' THEN
       UPDATE snapshot_v1.media_intent SET claim_token=NULL,claim_op=NULL,claim_until=NULL,presend_at=NULL,next_poll_after=NULL
         WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) RETURNING * INTO r;
     ELSE RETURN NULL;
     END IF;
     ok:=true;
   ELSE RETURN NULL;END IF;
 END IF;
 RETURN jsonb_build_object('tenant',r.tenant_id,'subject',r.subject,'job',r.job_id,'intent',r.intent,'account',r.account_ref,
    'role',r.role,'fingerprint',r.fingerprint,'key',r.idempotency_key,'request',r.request_id,'state',r.state,'revision',r.revision,'ok',ok,'claim_until',CASE WHEN ok AND op IN ('submit','poll','cancel','presend') THEN floor(extract(epoch FROM r.claim_until)*1000)::bigint ELSE NULL END,'retention',g.retention_seconds,'output_error',r.output_error,'replay_until',floor(extract(epoch FROM r.replay_until)*1000)::bigint);
 END $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.media_apply(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_apply(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz) TO media_runtime,media_reconciler;
COMMIT;
