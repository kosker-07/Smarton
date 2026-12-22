-- W11 controlled budget foundation. No charge/dispatch capability.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
-- Preserve historical rows while retiring the fixture writer from canonical DB.
REVOKE SELECT,UPDATE(held) ON snapshot_v1.budget FROM budget_fixture;
REVOKE SELECT,INSERT ON snapshot_v1.reservation FROM budget_fixture;
REVOKE SELECT,INSERT(tenant_id,request_key),UPDATE(state) ON snapshot_v1.outbox FROM budget_fixture;
ALTER POLICY tenant_boundary ON snapshot_v1.budget TO snapshot_reader,snapshot_seed,snapshot_owner;
ALTER POLICY tenant_boundary ON snapshot_v1.reservation TO snapshot_reader,snapshot_seed,snapshot_owner;
ALTER POLICY tenant_boundary ON snapshot_v1.outbox TO snapshot_reader,snapshot_seed,snapshot_owner;
ALTER TABLE snapshot_v1.outbox DROP CONSTRAINT outbox_state_check;
ALTER TABLE snapshot_v1.outbox ADD CONSTRAINT outbox_state_check CHECK(state IN ('HELD','UNKNOWN_EXTERNAL','SETTLED'));
CREATE POLICY budget_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('budget_runtime','budget_receipt_issuer','budget_reconciler')
 AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.budget_subject',true),''));
CREATE TABLE snapshot_v1.budget_receipt (
 tenant_id snapshot_v1.label NOT NULL, request_key snapshot_v1.label NOT NULL,
 receipt_digest bytea NOT NULL CHECK(octet_length(receipt_digest)=32),
 actual bigint NOT NULL CHECK(actual>=0), recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(tenant_id,request_key), UNIQUE(tenant_id,receipt_digest),
 FOREIGN KEY(tenant_id,request_key) REFERENCES snapshot_v1.reservation(tenant_id,request_key)
);
CREATE TABLE snapshot_v1.budget_audit (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 actor_digest bytea NOT NULL CHECK(octet_length(actor_digest)=32),
 request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32),
 operation text NOT NULL CHECK(operation IN ('reserve','unknown','receipt','settle')),
 decision text NOT NULL CHECK(decision IN ('reserved','marked','replay','conflict','missing_budget','missing_hold',
 'stopped','approval_required','limit','receipt_recorded','receipt_conflict','receipt_required','unknown_blocked',
 'over_quote','settled','invalid')),
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
ALTER TABLE snapshot_v1.budget_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.budget_receipt FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.budget_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.budget_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.budget_receipt TO snapshot_owner,budget_audit_review
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY tenant_boundary ON snapshot_v1.budget_audit TO snapshot_owner,budget_audit_review
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.budget_receipt,snapshot_v1.budget_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO budget_runtime,budget_receipt_issuer,budget_reconciler,budget_audit_review;
GRANT SELECT ON snapshot_v1.budget_receipt,snapshot_v1.budget_audit TO budget_audit_review;
-- Inputs are trusted server identifiers, not model text. A receipt issuer
-- must independently establish exact final synthetic/verified evidence.
CREATE FUNCTION snapshot_v1.budget_apply(t text,subject_value text,k text,kind_value text,period_value date,currency_value text,
 amount_value bigint,op text,enabled boolean,digest bytea,actual_value bigint)
 RETURNS TABLE(decision text,reservation_state text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE b snapshot_v1.budget%ROWTYPE;
 r snapshot_v1.reservation%ROWTYPE;
 evidence_row snapshot_v1.budget_receipt%ROWTYPE;
 s text;
 d text;
 BEGIN
   IF NOT ((session_user='budget_runtime' AND op IN ('reserve','unknown'))
      OR (session_user='budget_receipt_issuer' AND op='receipt')
      OR (session_user='budget_reconciler' AND op='settle'))
      OR t IS NULL OR length(t)>256 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
      OR subject_value IS NULL OR length(subject_value)>256 OR subject_value IS DISTINCT FROM nullif(current_setting('smarton.budget_subject',true),'')
      OR k IS NULL OR k !~ '^[A-Za-z0-9_-]{1,96}$' OR kind_value IS NULL OR kind_value NOT IN ('operating','ads')
      OR period_value IS NULL OR currency_value IS NULL OR currency_value !~ '^[A-Z]{3}$'
      OR amount_value IS NULL OR amount_value<=0 OR op IS NULL
      OR (op='receipt' AND (digest IS NULL OR octet_length(digest)<>32 OR actual_value IS NULL OR actual_value<0))
      OR (op<>'receipt' AND (digest IS NOT NULL OR actual_value IS NOT NULL))
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN; END IF;
   IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=subject_value AND m.active)
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN; END IF;
   -- Serialize same request across budgets, then serialize the budget row.
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,289547));
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=kind_value
       AND period_start=period_value AND currency=currency_value FOR UPDATE;
   IF NOT FOUND THEN d:='missing_budget';
   -- Membership may change while waiting for a competing budget transaction.
   ELSIF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=subject_value AND m.active)
   THEN RETURN QUERY SELECT 'invalid'::text,NULL::text; RETURN;
   ELSE
     SELECT * INTO r FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=k;
     IF FOUND THEN
       SELECT state INTO s FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=k;
       IF s IS NULL THEN RAISE EXCEPTION 'budget state integrity'; END IF;
       IF (r.kind,r.period_start,r.currency,r.amount) IS DISTINCT FROM (kind_value,period_value,currency_value,amount_value)
       THEN d:='conflict';s:=NULL;
       ELSIF op='reserve' THEN
         IF enabled IS DISTINCT FROM true THEN d:='stopped';s:=NULL;
         ELSIF kind_value='ads' THEN d:='approval_required';s:=NULL;
         ELSE d:='replay'; END IF;
       ELSIF op='unknown' THEN
         IF s='HELD' THEN
           UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' WHERE tenant_id=t AND request_key=k;
           d:='marked';s:='UNKNOWN_EXTERNAL';
         ELSIF s='UNKNOWN_EXTERNAL' THEN d:='replay';
         ELSE d:='conflict';s:=NULL; END IF;
       ELSIF op='receipt' THEN
         IF s='UNKNOWN_EXTERNAL' THEN d:='unknown_blocked';s:=NULL;
         ELSIF kind_value<>'operating' THEN d:='approval_required';s:=NULL;
         ELSIF actual_value>r.amount THEN d:='over_quote';s:=NULL;
         ELSE
           SELECT * INTO evidence_row FROM snapshot_v1.budget_receipt WHERE tenant_id=t AND request_key=k;
           IF FOUND THEN
             IF (evidence_row.receipt_digest,evidence_row.actual)=(digest,actual_value) THEN d:='replay';
             ELSE d:='receipt_conflict';s:=NULL; END IF;
           ELSIF s<>'HELD' THEN d:='conflict';s:=NULL;
           ELSE
             INSERT INTO snapshot_v1.budget_receipt(tenant_id,request_key,receipt_digest,actual)
                 VALUES(t,k,digest,actual_value) ON CONFLICT DO NOTHING;
             IF FOUND THEN d:='receipt_recorded'; ELSE d:='receipt_conflict';s:=NULL; END IF;
           END IF;
         END IF;
       ELSIF op='settle' THEN
         IF s='SETTLED' THEN d:='replay';
         ELSIF s='UNKNOWN_EXTERNAL' THEN d:='unknown_blocked';s:=NULL;
         ELSIF kind_value<>'operating' THEN d:='approval_required';s:=NULL;
         ELSE
           SELECT * INTO evidence_row FROM snapshot_v1.budget_receipt WHERE tenant_id=t AND request_key=k;
           IF NOT FOUND THEN d:='receipt_required';s:=NULL;
           ELSIF evidence_row.actual>r.amount OR b.held<r.amount THEN RAISE EXCEPTION 'budget evidence integrity';
           ELSE
             UPDATE snapshot_v1.budget SET settled=settled+evidence_row.actual,held=held-r.amount
                WHERE tenant_id=t AND kind=kind_value AND period_start=period_value AND currency=currency_value;
             UPDATE snapshot_v1.outbox SET state='SETTLED' WHERE tenant_id=t AND request_key=k;
             d:='settled';s:='SETTLED';
           END IF;
         END IF;
       END IF;
     ELSIF op<>'reserve' THEN d:='missing_hold';
     ELSIF enabled IS DISTINCT FROM true THEN d:='stopped';
     ELSIF amount_value>b.cap-b.settled-b.held THEN d:='limit';
     ELSIF kind_value='ads' THEN d:='approval_required';
     ELSE
       UPDATE snapshot_v1.budget SET held=held+amount_value WHERE tenant_id=t AND kind=kind_value
            AND period_start=period_value AND currency=currency_value;
       INSERT INTO snapshot_v1.reservation(tenant_id,request_key,kind,period_start,currency,amount)
          VALUES(t,k,kind_value,period_value,currency_value,amount_value);
       INSERT INTO snapshot_v1.outbox(tenant_id,request_key) VALUES(t,k);
       d:='reserved';s:='HELD';
     END IF;
   END IF;
   INSERT INTO snapshot_v1.budget_audit(tenant_id,actor_digest,request_digest,operation,decision)
      VALUES(t,sha256(convert_to(subject_value,'UTF8')),sha256(convert_to(k,'UTF8')),op,d);
   RETURN QUERY SELECT d,s;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint)
 TO budget_runtime,budget_receipt_issuer,budget_reconciler;
COMMIT;
