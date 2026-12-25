-- Proposal only. No login, grant enrollment, or production activation is performed.
BEGIN;
DO $pre$ BEGIN
 IF to_regclass('snapshot_v1.customer_budget_read_approval') IS NOT NULL
 OR to_regclass('snapshot_v1.owner_monthly_spend_policy') IS NULL
 OR to_regprocedure('snapshot_v1.recovery_is_open()') IS NULL
 OR (SELECT count(*) FROM pg_roles r WHERE rolname='customer_budget_reader'
 AND NOT has_schema_privilege(r.rolname,'snapshot_v1','USAGE') AND NOT has_schema_privilege(r.rolname,'snapshot_v1','CREATE')
 AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))<>1
 THEN RAISE EXCEPTION 'customer budget reader prerequisites'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.customer_budget_read_approval (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 active boolean NOT NULL DEFAULT true,PRIMARY KEY(tenant_id,subject),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.customer_budget_read_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_budget_read_approval FORCE ROW LEVEL SECURITY;
CREATE POLICY cb_approval_read ON snapshot_v1.customer_budget_read_approval FOR SELECT TO snapshot_owner
 USING(session_user IN ('snapshot_owner','customer_budget_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND (session_user='snapshot_owner' OR subject=nullif(current_setting('smarton.budget_view_subject',true),'')));
CREATE POLICY cb_approval_enroll ON snapshot_v1.customer_budget_read_approval FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='snapshot_owner' AND active AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=customer_budget_read_approval.tenant_id
 AND m.subject=customer_budget_read_approval.subject AND m.active AND m.member_role='viewer'));
CREATE POLICY cb_approval_disable ON snapshot_v1.customer_budget_read_approval FOR UPDATE TO snapshot_owner
 USING(session_user='snapshot_owner' AND active AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(session_user='snapshot_owner' AND NOT active AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY cb_approval_lock ON snapshot_v1.customer_budget_read_approval FOR UPDATE TO snapshot_owner
 USING(session_user='customer_budget_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.budget_view_subject',true),'')) WITH CHECK(false);
CREATE POLICY cb_member_enroll ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='snapshot_owner' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY cb_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='customer_budget_reader' AND encode(token_digest,'hex')=current_setting('smarton.budget_view_digest',true));
CREATE POLICY cb_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='customer_budget_reader' AND encode(token_digest,'hex')=current_setting('smarton.budget_view_digest',true)) WITH CHECK(false);
CREATE POLICY cb_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='customer_budget_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.budget_view_subject',true),''));
CREATE POLICY cb_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='customer_budget_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.budget_view_subject',true),'')) WITH CHECK(false);
-- Only the fixed security-definer can verify the global sum; it never outputs
-- the owner ceiling, server charge, allocations for other tenants, or identifiers.
CREATE POLICY cb_owner_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner
 USING(session_user='customer_budget_reader' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date);
CREATE POLICY cb_owner_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner
 USING(session_user='customer_budget_reader' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date) WITH CHECK(false);
CREATE POLICY cb_allocation_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner
 USING(session_user='customer_budget_reader' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date);
REVOKE ALL ON snapshot_v1.customer_budget_read_approval FROM PUBLIC;
CREATE FUNCTION snapshot_v1.read_customer_budget(bytea) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE d ALIAS FOR $1; ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;
 g snapshot_v1.customer_budget_read_approval%ROWTYPE;p snapshot_v1.owner_monthly_spend_policy%ROWTYPE;b snapshot_v1.budget%ROWTYPE;
 month_value date:=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date; total numeric; allocation bigint;
 held_sum numeric;unknown_sum numeric;unknown_count bigint;settled_sum numeric;settled_count bigint;receipt_count bigint;bad_receipts bigint;instant timestamptz;
 BEGIN
 IF session_user<>'customer_budget_reader' OR octet_length(d) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.budget_view_digest',encode(d,'hex'),true);
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.budget_view_subject','',true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d;
 IF NOT FOUND THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.budget_view_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=d FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO g FROM snapshot_v1.customer_budget_read_approval WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 -- Same lock order as 017 vault cap changes: owner policy then tenant budget.
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=month_value FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL OR p.server_receipt_sha256 IS NULL THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=ss.tenant_id)
 INTO total,allocation FROM snapshot_v1.tenant_model_allocation WHERE period_start=month_value;
 IF allocation IS NULL OR allocation<=0 OR total+p.server_charge_minor>p.cap_minor THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=ss.tenant_id AND kind='operating' AND period_start=month_value AND currency='USD' FOR SHARE;
 -- The ledger cap must fit the approved customer allocation; never promise
 -- spend availability from a stale cap or a cap below outstanding obligations.
 IF NOT FOUND OR b.cap>allocation OR b.cap>9007199254740991 THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT coalesce(sum(r.amount::numeric) FILTER (WHERE o.state IN ('HELD','UNKNOWN_EXTERNAL')),0),
 coalesce(sum(r.amount::numeric) FILTER (WHERE o.state='UNKNOWN_EXTERNAL'),0),count(*) FILTER (WHERE o.state='UNKNOWN_EXTERNAL')
 INTO held_sum,unknown_sum,unknown_count FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
 WHERE r.tenant_id=ss.tenant_id AND r.kind='operating' AND r.period_start=month_value AND r.currency='USD';
 -- Unknown and outstanding holds were reconciled above. Verify settled value
 -- against independently recorded canonical receipts, including zero receipts.
 SELECT coalesce(sum(br.actual::numeric) FILTER (WHERE o.state='SETTLED'),0),
 count(*) FILTER (WHERE o.state='SETTLED'),count(br.receipt_digest) FILTER (WHERE o.state='SETTLED'),
 count(*) FILTER (WHERE o.state='SETTLED' AND (br.actual IS NULL OR br.actual>r.amount OR octet_length(br.receipt_digest)<>32))
 INTO settled_sum,settled_count,receipt_count,bad_receipts
 FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
 LEFT JOIN snapshot_v1.budget_receipt br USING(tenant_id,request_key)
 WHERE r.tenant_id=ss.tenant_id AND r.kind='operating' AND r.period_start=month_value AND r.currency='USD';
 instant:=clock_timestamp();
 IF ss.expires_at<=instant THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 IF settled_sum<>b.settled OR settled_count<>receipt_count OR bad_receipts<>0 OR held_sum<>b.held OR unknown_sum<0 OR unknown_sum>b.held OR unknown_count>9007199254740991 OR g.expires_at<=instant
 OR month_value<>date_trunc('month',instant AT TIME ZONE 'UTC')::date THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('schemaVersion',1,'unit','minor_currency_unit','kind','operating','periodStart',month_value::text,'currency','USD',
 'capMinor',b.cap,'heldMinor',b.held,'settledMinor',b.settled,'unknownHeldMinor',unknown_sum,'unknownHoldCount',unknown_count,'availableMinor',b.cap-b.settled-b.held);
 END;
 $f$;
REVOKE ALL ON FUNCTION snapshot_v1.read_customer_budget(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_budget_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_budget(bytea) TO customer_budget_reader;
COMMIT;
