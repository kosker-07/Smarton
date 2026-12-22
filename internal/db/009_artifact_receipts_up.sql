-- Bounded immutable draft/test/review receipts. No content, provider I/O or dispatch.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.artifact_receipt (
 tenant_id snapshot_v1.label NOT NULL,
 receipt_id text NOT NULL CHECK(receipt_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 job_subject snapshot_v1.label NOT NULL CHECK(job_subject ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 job_key snapshot_v1.label NOT NULL,
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 kind text NOT NULL CHECK(kind ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'),
 provenance text NOT NULL CHECK(provenance IN ('AGENT_ARTIFACT','VERIFIED_TEST_EVIDENCE','INDEPENDENT_VERDICT')),
 actor_id snapshot_v1.label NOT NULL CHECK(actor_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 actor_role text NOT NULL CHECK(actor_role IN ('GM','A01','A02','A03','A04','A05','A06','A07','A08','A09','A10','A11','A12','A13','A14','A15','EVIDENCE')),
 target_id text,
 target_sha256 text CHECK(target_sha256 IS NULL OR target_sha256 ~ '^[a-f0-9]{64}$'),
 target_producer snapshot_v1.label,
 evidence_id text,
 verdict text CHECK(verdict IS NULL OR verdict IN ('PASS','FAIL')),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,receipt_id), UNIQUE(tenant_id,digest),
 FOREIGN KEY(tenant_id,job_subject,job_key) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,actor_id) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,target_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,evidence_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,target_producer) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK((provenance='AGENT_ARTIFACT' AND actor_role NOT IN ('A15','EVIDENCE') AND target_id IS NULL
       AND target_sha256 IS NULL AND target_producer IS NULL AND evidence_id IS NULL AND verdict IS NULL)
      OR (provenance='VERIFIED_TEST_EVIDENCE' AND kind='exact_test_evidence' AND actor_role='EVIDENCE'
       AND target_id IS NOT NULL AND target_sha256 IS NOT NULL AND target_producer IS NOT NULL
       AND target_producer<>actor_id AND evidence_id IS NULL AND verdict IS NULL AND target_sha256<>digest)
      OR (provenance='INDEPENDENT_VERDICT' AND kind='A15_exact_artifact_verdict' AND actor_role='A15'
       AND target_id IS NOT NULL AND target_sha256 IS NOT NULL AND target_producer IS NOT NULL
       AND target_producer<>actor_id AND evidence_id IS NOT NULL AND verdict IS NOT NULL AND target_sha256<>digest))
);
CREATE UNIQUE INDEX artifact_one_draft ON snapshot_v1.artifact_receipt(tenant_id,job_subject,job_key,generation)
 WHERE provenance='AGENT_ARTIFACT';
CREATE UNIQUE INDEX artifact_one_test_receipt ON snapshot_v1.artifact_receipt(tenant_id,target_id)
 WHERE provenance='VERIFIED_TEST_EVIDENCE';
CREATE UNIQUE INDEX artifact_one_review_receipt ON snapshot_v1.artifact_receipt(tenant_id,target_id)
 WHERE provenance='INDEPENDENT_VERDICT';
CREATE TABLE snapshot_v1.artifact_audit (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 actor_digest bytea NOT NULL CHECK(octet_length(actor_digest)=32),
 job_digest bytea NOT NULL CHECK(octet_length(job_digest)=32),
 receipt_digest bytea NOT NULL CHECK(octet_length(receipt_digest)=32),
 operation text NOT NULL CHECK(operation IN ('draft','test','review','read')),
 decision text NOT NULL CHECK(decision IN ('registered','replay','conflict','denied','read')),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE snapshot_v1.artifact_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.artifact_receipt FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.artifact_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.artifact_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.artifact_receipt TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader'))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer'));
CREATE POLICY tenant_boundary ON snapshot_v1.artifact_audit TO snapshot_owner,artifact_audit_review
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
-- Allow owner-executed fixed functions to lock current authority rows. WITH
-- CHECK false prevents policy-mediated mutation by these service identities.
CREATE POLICY artifact_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader'));
CREATE POLICY artifact_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')) WITH CHECK(false);
CREATE POLICY artifact_job_read ON snapshot_v1.queue_job FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader'));
CREATE POLICY artifact_job_lock ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')) WITH CHECK(false);
CREATE POLICY artifact_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader'));
CREATE POLICY artifact_grant_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'') AND session_user IN ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')) WITH CHECK(false);
REVOKE ALL ON snapshot_v1.artifact_receipt,snapshot_v1.artifact_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO artifact_writer,artifact_evidence_writer,artifact_reviewer,artifact_reader,artifact_audit_review;
GRANT SELECT ON snapshot_v1.artifact_audit TO artifact_audit_review;

CREATE FUNCTION snapshot_v1.artifact_actor_role(t text,a text,role_value text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE member snapshot_v1.membership%ROWTYPE;
 expected text;
 BEGIN
   expected:=CASE WHEN role_value='EVIDENCE' THEN 'artifact_evidence'
                  WHEN role_value='A15' THEN 'artifact_reviewer_A15'
                  WHEN role_value ~ '^(GM|A0[1-9]|A1[0-4])$' THEN 'artifact_producer_'||role_value ELSE NULL END;
   IF expected IS NULL THEN RETURN false; END IF;
   SELECT * INTO member FROM snapshot_v1.membership WHERE tenant_id=t AND subject=a FOR SHARE;
   RETURN FOUND AND member.active AND member.member_role=expected;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.artifact_admitted(t text,sub text,jk text,gen bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE;
 g snapshot_v1.queue_grant%ROWTYPE;
 j snapshot_v1.queue_job%ROWTYPE;
 instant timestamptz;
 BEGIN
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT m.active THEN RETURN false; END IF;
   SELECT * INTO g FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT g.active THEN RETURN false; END IF;
   SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR SHARE;
   IF NOT FOUND THEN RETURN false; END IF;
   instant:=clock_timestamp();
   RETURN g.expires_at>instant AND j.deadline>instant AND j.generation=gen
     AND j.state IN ('RUNNING','REVIEW_PENDING','ACCEPTED')
     AND (j.state<>'RUNNING' OR j.lease_until>instant);
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.artifact_log(t text,a text,jk text,id_value text,op text,d text)
 RETURNS void LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
    INSERT INTO snapshot_v1.artifact_audit(tenant_id,actor_digest,job_digest,receipt_digest,operation,decision)
      VALUES(t,sha256(convert_to(a,'UTF8')),sha256(convert_to(jk,'UTF8')),sha256(convert_to(id_value,'UTF8')),op,d);
 $fn$;
CREATE FUNCTION snapshot_v1.record_artifact_receipt(t text,sub text,jk text,gen bigint,a text,role_value text,
 id_value text,k text,digest_value text,op text,target_value text,target_hash text,producer_value text,
 evidence_value text,evidence_hash text,verdict_value text)
 RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE;
 existing snapshot_v1.artifact_receipt%ROWTYPE;
 target snapshot_v1.artifact_receipt%ROWTYPE;
 proof snapshot_v1.artifact_receipt%ROWTYPE;
 p text;
 result text;
 BEGIN
   IF NOT ((session_user='artifact_writer' AND op='draft')
       OR(session_user='artifact_evidence_writer' AND op='test' AND role_value='EVIDENCE')
       OR(session_user='artifact_reviewer' AND op='review' AND role_value='A15'))
      OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
      OR a IS NULL OR a IS DISTINCT FROM nullif(current_setting('smarton.artifact_actor',true),'')
      OR a !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$'
      OR gen IS NULL OR gen NOT BETWEEN 1 AND 2 OR id_value IS NULL OR id_value !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
      OR digest_value IS NULL OR digest_value !~ '^[a-f0-9]{64}$' OR role_value IS NULL OR k IS NULL OR op IS NULL
   THEN RETURN 'denied'; END IF;
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||id_value,980174));
   IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) OR NOT snapshot_v1.artifact_actor_role(t,a,role_value) THEN RETURN 'denied'; END IF;
   SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
   IF op='draft' THEN
      p:='AGENT_ARTIFACT';
      -- Only bounded role draft types; no pretend media/provider artifacts.
      IF NOT ((role_value='GM' AND k IN ('GM_strategy','GM_strategy_brief'))
         OR (role_value='A01' AND k IN ('A01_competitor_profile','prior_competitor_profile','A01_public_competitor_profile'))
         OR (role_value='A02' AND k='A02_market_matrix')
         OR (role_value='A06' AND k IN ('A06_fact_checked_copy','A06_fact_checked_script'))
         OR (role_value='A13' AND k IN ('A13_attribution_evidence','A13_budget_evidence','A13_validated_aggregates'))
         OR (role_value='A14' AND k='A14_performance_report'))
         OR j.producer IS DISTINCT FROM a OR j.draft_sha256 IS DISTINCT FROM digest_value
         OR target_value IS NOT NULL OR target_hash IS NOT NULL OR producer_value IS NOT NULL
         OR evidence_value IS NOT NULL OR evidence_hash IS NOT NULL OR verdict_value IS NOT NULL THEN result:='denied'; END IF;
   ELSE
      p:=CASE WHEN op='test' THEN 'VERIFIED_TEST_EVIDENCE' ELSE 'INDEPENDENT_VERDICT' END;
      IF target_value IS NULL OR target_hash IS NULL OR producer_value IS NULL OR target_hash=digest_value
         OR producer_value=a THEN result:='denied';
      ELSE
        SELECT * INTO target FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=target_value
          AND provenance='AGENT_ARTIFACT' AND job_subject=sub AND job_key=jk AND generation=gen;
        IF NOT FOUND OR target.digest IS DISTINCT FROM target_hash OR target.actor_id IS DISTINCT FROM producer_value
          OR j.draft_sha256 IS DISTINCT FROM target_hash OR j.producer IS DISTINCT FROM producer_value
          OR NOT snapshot_v1.artifact_actor_role(t,target.actor_id,target.actor_role) THEN result:='denied';
        ELSIF op='test' THEN
          IF k<>'exact_test_evidence' OR evidence_value IS NOT NULL OR evidence_hash IS NOT NULL OR verdict_value IS NOT NULL
            THEN result:='denied'; END IF;
        ELSE
          SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=evidence_value
            AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=target_value AND target_sha256=target_hash
            AND target_producer=producer_value AND job_subject=sub AND job_key=jk AND generation=gen;
          IF NOT FOUND OR proof.digest IS DISTINCT FROM evidence_hash OR proof.actor_id=a
            OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') OR k<>'A15_exact_artifact_verdict'
            OR verdict_value IS NULL OR verdict_value NOT IN ('PASS','FAIL') THEN result:='denied'; END IF;
        END IF;
      END IF;
   END IF;
   IF result IS NULL THEN
     SELECT * INTO existing FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=id_value;
     IF FOUND THEN
       IF (existing.job_subject,existing.job_key,existing.generation,existing.kind,existing.digest,existing.provenance,
           existing.actor_id,existing.actor_role,existing.target_id,existing.target_sha256,existing.target_producer,
           existing.evidence_id,existing.verdict) IS NOT DISTINCT FROM
          (sub,jk,gen,k,digest_value,p,a,role_value,target_value,target_hash,producer_value,evidence_value,verdict_value)
          AND (j.state='REVIEW_PENDING' OR (j.state='ACCEPTED' AND (op<>'review' OR (j.reviewer=a AND verdict_value='PASS'))))
       THEN result:='replay'; ELSE result:='conflict'; END IF;
     ELSIF j.state<>'REVIEW_PENDING' THEN result:='denied';
     ELSE
       INSERT INTO snapshot_v1.artifact_receipt(tenant_id,receipt_id,job_subject,job_key,generation,kind,digest,provenance,
          actor_id,actor_role,target_id,target_sha256,target_producer,evidence_id,verdict)
       VALUES(t,id_value,sub,jk,gen,k,digest_value,p,a,role_value,target_value,target_hash,producer_value,evidence_value,verdict_value)
       ON CONFLICT DO NOTHING;
       IF FOUND THEN result:='registered'; ELSE result:='conflict'; END IF;
     END IF;
   END IF;
   -- Fresh DB clock and grant after all waits; row locks prevent concurrent
   -- membership/grant/job revocation until this transaction commits.
   IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) THEN RAISE EXCEPTION 'artifact authority expired'; END IF;
   PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,op,result);
   IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) THEN RAISE EXCEPTION 'artifact authority expired'; END IF;
   RETURN result;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.read_artifact_receipt(t text,sub text,jk text,gen bigint,a text,role_value text,id_value text,projection text)
 RETURNS TABLE(id text,tenant text,kind text,digest text,provenance text,producer_role text,
               verified boolean,target_sha256 text,reviewer_id text,producer_id text,verdict text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE r snapshot_v1.artifact_receipt%ROWTYPE;
 j snapshot_v1.queue_job%ROWTYPE;
 source_job snapshot_v1.queue_job%ROWTYPE;
 target snapshot_v1.artifact_receipt%ROWTYPE;
 proof snapshot_v1.artifact_receipt%ROWTYPE;
 accepted_review snapshot_v1.artifact_receipt%ROWTYPE;
 BEGIN
   IF session_user<>'artifact_reader' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
      OR a IS NULL OR a IS DISTINCT FROM nullif(current_setting('smarton.artifact_actor',true),'')
      OR role_value IS NULL OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR jk IS NULL OR gen IS NULL OR id_value IS NULL OR projection IS NULL
      OR a !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR jk !~ '^[A-Za-z0-9_-]{1,64}$'
      OR id_value !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR projection NOT IN ('input','review_target')
     THEN RETURN; END IF;
   IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) OR NOT snapshot_v1.artifact_actor_role(t,a,role_value) THEN RETURN; END IF;
   SELECT * INTO j FROM snapshot_v1.queue_job q WHERE q.tenant_id=t AND q.subject=sub AND q.request_key=jk;
   IF (role_value IN ('A15','EVIDENCE') AND j.state<>'REVIEW_PENDING')
      OR (role_value NOT IN ('A15','EVIDENCE') AND a IS DISTINCT FROM
           (CASE WHEN j.state='RUNNING' THEN j.lease_owner ELSE j.producer END)) THEN RETURN; END IF;
   SELECT * INTO r FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.receipt_id=id_value AND x.job_subject=sub;
   IF NOT FOUND OR (r.job_key<>jk AND r.job_key IS DISTINCT FROM j.predecessor)
      OR NOT snapshot_v1.artifact_admitted(t,sub,r.job_key,r.generation)
      OR NOT snapshot_v1.artifact_actor_role(t,r.actor_id,r.actor_role) THEN
       PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','denied'); RETURN;
   END IF;
   SELECT * INTO source_job FROM snapshot_v1.queue_job q WHERE q.tenant_id=t AND q.subject=sub AND q.request_key=r.job_key;
   IF (r.job_key<>jk AND source_job.state<>'ACCEPTED')
      OR source_job.state NOT IN ('REVIEW_PENDING','ACCEPTED')
      OR (r.provenance='AGENT_ARTIFACT' AND (source_job.draft_sha256<>r.digest OR source_job.producer<>r.actor_id))
      OR (projection='review_target' AND (role_value<>'A15' OR r.job_key<>jk OR r.provenance<>'AGENT_ARTIFACT' OR a=r.actor_id))
     THEN PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','denied'); RETURN; END IF;
   IF r.provenance='AGENT_ARTIFACT' THEN
      target:=r;
   ELSE
      SELECT * INTO target FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.receipt_id=r.target_id;
      IF NOT FOUND OR target.digest IS DISTINCT FROM r.target_sha256 OR target.actor_id IS DISTINCT FROM r.target_producer
        OR source_job.draft_sha256 IS DISTINCT FROM target.digest OR source_job.producer IS DISTINCT FROM target.actor_id
        OR NOT snapshot_v1.artifact_actor_role(t,target.actor_id,target.actor_role)
      THEN PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','denied'); RETURN; END IF;
      IF r.provenance='INDEPENDENT_VERDICT' THEN
         SELECT * INTO proof FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.receipt_id=r.evidence_id
           AND x.provenance='VERIFIED_TEST_EVIDENCE' AND x.target_id=r.target_id AND x.target_sha256=r.target_sha256;
         IF NOT FOUND OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE')
            OR (source_job.state='ACCEPTED' AND (source_job.reviewer<>r.actor_id OR r.verdict<>'PASS'))
         THEN PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','denied'); RETURN; END IF;
      END IF;
   END IF;
   -- Legacy queue acceptance alone is not independently verified PASS.
   -- Never deliver an accepted artifact (including a predecessor) without
   -- exact durable review of its original hash/producer by its queue reviewer.
   IF source_job.state='ACCEPTED' THEN
      SELECT * INTO accepted_review FROM snapshot_v1.artifact_receipt x
        WHERE x.tenant_id=t AND x.provenance='INDEPENDENT_VERDICT'
          AND x.job_subject=sub AND x.job_key=r.job_key AND x.generation=r.generation
          AND x.target_id=target.receipt_id AND x.target_sha256=target.digest
          AND x.target_producer=target.actor_id AND x.actor_id=source_job.reviewer AND x.verdict='PASS';
      IF NOT FOUND OR NOT snapshot_v1.artifact_actor_role(t,accepted_review.actor_id,'A15')
        THEN PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','denied'); RETURN; END IF;
      SELECT * INTO proof FROM snapshot_v1.artifact_receipt x
        WHERE x.tenant_id=t AND x.receipt_id=accepted_review.evidence_id
          AND x.provenance='VERIFIED_TEST_EVIDENCE' AND x.job_subject=sub AND x.job_key=r.job_key
          AND x.generation=r.generation AND x.target_id=target.receipt_id AND x.target_sha256=target.digest
          AND x.target_producer=target.actor_id;
      IF NOT FOUND OR proof.actor_id=accepted_review.actor_id OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE')
        THEN PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','denied'); RETURN; END IF;
   END IF;
   IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) OR NOT snapshot_v1.artifact_admitted(t,sub,r.job_key,r.generation)
     THEN RAISE EXCEPTION 'artifact authority expired'; END IF;
   PERFORM snapshot_v1.artifact_log(t,a,jk,id_value,'read','read');
   IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) OR NOT snapshot_v1.artifact_admitted(t,sub,r.job_key,r.generation) THEN RAISE EXCEPTION 'artifact authority expired'; END IF;
   RETURN QUERY SELECT r.receipt_id,r.tenant_id::text,
      CASE WHEN projection='review_target' THEN 'immutable_artifact_version' ELSE r.kind END,
      r.digest,CASE WHEN projection='review_target' THEN 'IMMUTABLE_ARTIFACT' ELSE r.provenance END,
      CASE WHEN r.provenance='VERIFIED_TEST_EVIDENCE' THEN NULL::text ELSE r.actor_role END,
      true,r.target_sha256,
      CASE WHEN r.provenance='INDEPENDENT_VERDICT' THEN r.actor_id::text ELSE NULL::text END,
      CASE WHEN r.provenance='AGENT_ARTIFACT' THEN r.actor_id::text
           WHEN r.provenance='INDEPENDENT_VERDICT' THEN r.target_producer::text ELSE NULL::text END,
      r.verdict;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.artifact_actor_role(text,text,text),
 snapshot_v1.artifact_admitted(text,text,text,bigint),snapshot_v1.artifact_log(text,text,text,text,text,text),
 snapshot_v1.record_artifact_receipt(text,text,text,bigint,text,text,text,text,text,text,text,text,text,text,text,text),
 snapshot_v1.read_artifact_receipt(text,text,text,bigint,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.record_artifact_receipt(text,text,text,bigint,text,text,text,text,text,text,text,text,text,text,text,text)
 TO artifact_writer,artifact_evidence_writer,artifact_reviewer;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_artifact_receipt(text,text,text,bigint,text,text,text,text) TO artifact_reader;
COMMIT;
