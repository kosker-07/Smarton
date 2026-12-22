-- Scoped fixture-only monthly budget aggregate. No spend or authorization issuance.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.budget_read_grant (
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 grant_id text NOT NULL CHECK(grant_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 kind snapshot_v1.label NOT NULL CHECK(kind IN ('operating','ads')),
 period_start date NOT NULL CHECK(period_start BETWEEN '2000-01-01' AND '9999-12-01' AND extract(day FROM period_start)=1),
 currency snapshot_v1.label NOT NULL CHECK(currency IN ('USD','EUR','TRY','GBP','AED')),
 expires_at timestamptz NOT NULL, active boolean NOT NULL DEFAULT true,
 fixture_only boolean NOT NULL CHECK(fixture_only),
 PRIMARY KEY(tenant_id,subject,grant_id,generation),
 -- Never reuse grant IDs: a fresh grant must have a fresh ID. No stale generation can be reactivated.
 UNIQUE(tenant_id,subject,grant_id),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,kind,period_start,currency) REFERENCES snapshot_v1.budget(tenant_id,kind,period_start,currency)
);
ALTER TABLE snapshot_v1.budget_read_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.budget_read_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.budget_read_grant TO snapshot_owner,budget_read_fixture_seed,budget_read_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY budget_read_insert ON snapshot_v1.budget_read_grant AS RESTRICTIVE FOR INSERT TO budget_read_fixture_seed
 WITH CHECK(active AND fixture_only);
CREATE POLICY budget_read_revoke ON snapshot_v1.budget_read_grant AS RESTRICTIVE FOR UPDATE TO budget_read_revoker
 USING(active) WITH CHECK(NOT active);
CREATE POLICY budget_read_member ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='budget_report_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND subject=nullif(current_setting('smarton.budget_read_subject',true),''));
CREATE POLICY budget_read_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='budget_report_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND subject=nullif(current_setting('smarton.budget_read_subject',true),'')) WITH CHECK(false);
REVOKE ALL ON snapshot_v1.budget_read_grant FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO budget_report_reader,budget_read_fixture_seed,budget_read_revoker;
GRANT INSERT ON snapshot_v1.budget_read_grant TO budget_read_fixture_seed;
GRANT SELECT,UPDATE(active) ON snapshot_v1.budget_read_grant TO budget_read_revoker;
CREATE FUNCTION snapshot_v1.budget_report(t text,s text,gid text,gen bigint,k text,p date,c text)
 RETURNS TABLE(cap_minor bigint,held_minor bigint,settled_minor bigint,unknown_held_minor bigint,unknown_hold_count bigint,available_minor bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE g snapshot_v1.budget_read_grant%ROWTYPE;
 m snapshot_v1.membership%ROWTYPE;
 b snapshot_v1.budget%ROWTYPE;
 held_sum numeric;
 unknown_sum numeric;
 unknown_count bigint;
 BEGIN
 IF session_user<>'budget_report_reader' OR t IS NULL OR s IS NULL
  OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
  OR s IS DISTINCT FROM nullif(current_setting('smarton.budget_read_subject',true),'')
  OR gid IS NULL OR gid !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
  OR gen IS NULL OR gen NOT BETWEEN 1 AND 9007199254740991 OR k IS NULL OR k NOT IN ('operating','ads')
  OR p IS NULL OR p NOT BETWEEN '2000-01-01' AND '9999-12-01' OR extract(day FROM p)<>1
  OR c IS NULL OR c NOT IN ('USD','EUR','TRY','GBP','AED') OR NOT snapshot_v1.recovery_is_open()
  THEN RETURN; END IF;
 -- Lock the grant and current member through commit, then serialize with all
 -- canonical budget mutations (007 and 012). Use DB time after lock waits.
 SELECT * INTO g FROM snapshot_v1.budget_read_grant
  WHERE tenant_id=t AND subject=s AND grant_id=gid AND generation=gen FOR SHARE;
 IF NOT FOUND OR NOT g.active OR NOT g.fixture_only OR (g.kind,g.period_start,g.currency) IS DISTINCT FROM (k,p,c)
  THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=k AND period_start=p AND currency=c FOR SHARE;
 IF NOT FOUND OR g.expires_at<=clock_timestamp() THEN RETURN; END IF;
 SELECT coalesce(sum(r.amount::numeric) FILTER (WHERE o.state IN ('HELD','UNKNOWN_EXTERNAL')),0),
        coalesce(sum(r.amount::numeric) FILTER (WHERE o.state='UNKNOWN_EXTERNAL'),0),
        count(*) FILTER (WHERE o.state='UNKNOWN_EXTERNAL')
  INTO held_sum,unknown_sum,unknown_count
  FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o
    ON (o.tenant_id,o.request_key)=(r.tenant_id,r.request_key)
  WHERE r.tenant_id=t AND r.kind=k AND r.period_start=p AND r.currency=c;
 -- Do not equate a missing/inconsistent hold ledger to a valid zero balance.
 IF held_sum<>b.held OR unknown_sum<0 OR unknown_sum>b.held OR b.cap>9007199254740991
   OR unknown_count>9007199254740991 OR g.expires_at<=clock_timestamp()
   THEN RETURN; END IF;
 RETURN QUERY SELECT b.cap,b.held,b.settled,unknown_sum::bigint,unknown_count,(b.cap-b.settled-b.held);
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.budget_report(text,text,text,bigint,text,date,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.budget_report(text,text,text,bigint,text,date,text) TO budget_report_reader;
COMMIT;
