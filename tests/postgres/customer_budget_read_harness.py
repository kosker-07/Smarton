"""Actual disposable PG16: tenant/session budget projection, no provider."""
import os,sys,secrets,json,time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql,errors
from internal.db.migration_authority import migrate
from internal.runtime.customer_budget_reader import CustomerBudgetReader
from internal.contracts.service import Context,Response
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request

if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','shared_role_union_disposable_test_only'):
    raise AssertionError('disposable only')
sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
from roles import CANONICAL
pg.ROLES.update({r:'fixture_budget_'+r for r in CANONICAL})
pg.ensure_roles_and_database()
def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
def f(role):return lambda:db(role)
def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
checks=[]
def expect(n,a,b):
    if a!=b:raise AssertionError((n,a,b))
    checks.append(n)
with admin() as c:expect('real_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
proposal=(pg.ROOT/'internal/db/customer_budget_read_v1.proposal.sql').read_text()
down=(pg.ROOT/'internal/db/customer_budget_read_v1_down.proposal.sql').read_text()
with admin() as c:
    try:c.execute(proposal,prepare=False)
    except errors.RaiseException: c.rollback();checks.append('absent_reader_refused')
    else:raise AssertionError('absent reader accepted')
    pg.ROLES['customer_budget_reader']='fixture_'+secrets.token_hex(24)
    c.execute(sql.SQL('CREATE ROLE customer_budget_reader LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS').format(sql.Literal(pg.ROLES['customer_budget_reader'])))
    c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO customer_budget_reader').format(sql.Identifier(pg.DB)))
    c.commit();c.execute(proposal,prepare=False);c.commit()
    c.execute(down,prepare=False);c.commit()
    expect('empty_rollback_removes_projection',c.execute("SELECT to_regprocedure('snapshot_v1.read_customer_budget(bytea)'),to_regclass('snapshot_v1.customer_budget_read_approval')").fetchone(),(None,None))
    expect('empty_rollback_revokes_schema_usage',c.execute("SELECT has_schema_privilege('customer_budget_reader','snapshot_v1','USAGE')").fetchone(),(False,))
    c.commit();c.execute(proposal,prepare=False);c.commit()
month=datetime.now(timezone.utc).date().replace(day=1)
with admin() as c:
    for t in ('alpha','beta','gamma'):
        c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(t,))
        for person,active in [('viewer',True),('unapproved',True),('inactive',False)]:
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'viewer',%s)",(t,person,active))
    c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(%s,1000,%s)",(month,'a'*64))
    for t,allocation,cap in [('alpha',4000,4000),('beta',3000,3000),('gamma',1000,1200)]:
        c.execute('INSERT INTO snapshot_v1.tenant_model_allocation VALUES(%s,%s,%s)',(t,month,allocation))
        c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES(%s,'operating',%s,'USD',%s)",(t,month,cap))
    c.commit()
def enroll(t,p='viewer'):
    with db('snapshot_owner') as c:
        pg.bind(c,t)
        c.execute("INSERT INTO snapshot_v1.customer_budget_read_approval VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(t,p))
    return True
def denied(fn):
    try:fn()
    except errors.InsufficientPrivilege:return True
    return False
expect('inactive_enrollment_denied',denied(lambda:enroll('alpha','inactive')),True)
def issue(t,p='viewer',label=''):
    d=secrets.token_bytes(32)
    with db('session_issuer') as c:
        pg.bind(c,t)
        expect('actual_session_'+t+'_'+p+label,c.execute('SELECT snapshot_v1.issue_customer_session(%s,%s,%s,true,900)',(d,t,p)).fetchone(),(True,))
    return d
a=issue('alpha');b=issue('beta');g=issue('gamma');u=issue('alpha','unapproved')
reader=CustomerBudgetReader(f('customer_budget_reader'),expected_database=pg.DB,enabled=True)
expect('default_off',CustomerBudgetReader(f('customer_budget_reader'),expected_database=pg.DB).latest(a),Response(503))
expect('reader_ready',reader.ready(),True)
expect('not_enrolled',reader.latest(a),Response(404))
# An offline grant transaction queued before rollback must be observed,
# not erased between a populated check and the DDL table lock.
def rollback_after_enroll():
    with admin() as c:
        try:c.execute(down,prepare=False)
        except errors.RaiseException as exc:
            c.rollback();return exc.diag.message_primary
        return 'unexpected rollback'
with db('snapshot_owner') as c:
    pg.bind(c,'alpha')
    c.execute("INSERT INTO snapshot_v1.customer_budget_read_approval VALUES('alpha','viewer',clock_timestamp()+interval '1 hour',true)")
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(rollback_after_enroll)
        seen=False
        for _ in range(100):
            with admin() as probe:
                seen=probe.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=%s AND wait_event_type='Lock' AND query LIKE '%%LOCK TABLE snapshot_v1.customer_budget_read_approval%%')",(pg.ADMIN_USER,)).fetchone()[0]
            if seen:break
            time.sleep(.01)
        expect('rollback_waits_for_enrollment',seen,True)
        c.commit()
        expect('rollback_refuses_concurrently_enrolled_grant',pending.result(timeout=5),'customer budget approvals are enrolled')
expect('enrolled_alpha',reader.latest(a).status,200)
for t in ('beta','gamma'):expect('enrolled_'+t,enroll(t),True)
with admin() as c:
    before_grants=c.execute('SELECT to_jsonb(x) FROM snapshot_v1.customer_budget_read_approval x ORDER BY to_jsonb(x)::text').fetchall()
    try:c.execute(down,prepare=False)
    except errors.RaiseException as exc:expect('populated_rollback_refused',exc.diag.message_primary,'customer budget approvals are enrolled');c.rollback()
    else:raise AssertionError('populated rollback')
    expect('populated_rollback_preserves_grants',c.execute('SELECT to_jsonb(x) FROM snapshot_v1.customer_budget_read_approval x ORDER BY to_jsonb(x)::text').fetchall(),before_grants)
budget=BudgetAuthority(f('budget_runtime'),f('budget_receipt_issuer'),f('budget_reconciler'),expected_database=pg.DB)
ctx=Context('alpha','viewer',True)
r=Request('settled-fixture','operating',month,'USD',250)
expect('reserve_for_settle',budget.reserve(ctx,r,enabled=True).reason,'reserved')
expect('verified_fixture_receipt',budget.record_verified_receipt(ctx,r,b'r'*32,200,verified=True).reason,'receipt_recorded')
expect('settled',budget.settle(ctx,r).reason,'settled')
h=Request('held-fixture','operating',month,'USD',300)
k=Request('unknown-fixture','operating',month,'USD',400)
for req in (h,k):expect('reserve_'+req.key,budget.reserve(ctx,req,enabled=True).reason,'reserved')
expect('actual_unknown',budget.mark_unknown(ctx,k).reason,'marked')
def projection(cap,held,settled,unknown,count):
    return Response(200,dict(schemaVersion=1,unit='minor_currency_unit',kind='operating',periodStart=str(month),currency='USD',capMinor=cap,heldMinor=held,settledMinor=settled,unknownHeldMinor=unknown,unknownHoldCount=count,availableMinor=cap-held-settled))
expect('valid_alpha',reader.latest(a),projection(4000,700,200,400,1))
expect('valid_beta_scope',reader.latest(b),projection(3000,0,0,0,0))
with admin() as c:c.execute("UPDATE snapshot_v1.budget SET settled=199 WHERE tenant_id='alpha' AND period_start=%s",(month,))
expect('settled_ledger_inconsistency_denied',reader.latest(a),Response(404))
with admin() as c:
    c.execute("UPDATE snapshot_v1.budget SET settled=200 WHERE tenant_id='alpha' AND period_start=%s",(month,))
    c.execute("DELETE FROM snapshot_v1.budget_receipt WHERE tenant_id='alpha' AND request_key='settled-fixture'")
expect('settled_missing_receipt_denied',reader.latest(a),Response(404))
with admin() as c:c.execute("INSERT INTO snapshot_v1.budget_receipt(tenant_id,request_key,receipt_digest,actual) VALUES('alpha','settled-fixture',%s,200)",(b'r'*32,))
expect('settled_receipt_restored',reader.latest(a),projection(4000,700,200,400,1))
expect('stale_ledger_cap_denied',reader.latest(g),Response(404))
expect('unapproved_other_viewer_denied',reader.latest(u),Response(404))
expect('bad_digest_denied',reader.latest(b'x'),Response(401))
expect('unknown_digest_denied',reader.latest(secrets.token_bytes(32)),Response(401))
def rows():
    with admin() as c:return [c.execute('SELECT to_jsonb(x) FROM snapshot_v1.'+n+' x ORDER BY to_jsonb(x)::text').fetchall() for n in ('budget','outbox','reservation','owner_monthly_spend_policy','tenant_model_allocation','customer_budget_read_approval')]
before=rows();reader.latest(a);reader.latest(b);expect('no_write_from_read',rows(),before)
def raw_write():
    with db('customer_budget_reader') as c:c.execute("UPDATE snapshot_v1.budget SET cap=0")
expect('direct_write_denied',denied(raw_write),True)
def raw_read():
    with db('customer_budget_reader') as c:c.execute("SELECT * FROM snapshot_v1.owner_monthly_spend_policy")
expect('global_raw_read_denied',denied(raw_read),True)

# Same-row policy update must commit before the reader can observe it.
with admin() as change:
    change.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=8000 WHERE period_start=%s",(month,))
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(reader.latest,a)
        seen=False
        for _ in range(100):
            with admin() as probe:
                seen=probe.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='customer_budget_reader' AND wait_event_type='Lock')").fetchone()[0]
            if seen:break
            time.sleep(.01)
        expect('policy_change_reader_waits',seen,True)
        change.commit()
        expect('policy_change_reader_observes_commit',pending.result(timeout=5),Response(404))
with admin() as c:
    c.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=10000,server_charge_minor=NULL,server_receipt_sha256=NULL WHERE period_start=%s",(month,))
expect('missing_verified_server_cost_denied',reader.latest(a),Response(404))
with admin() as c:
    c.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET server_charge_minor=1000,server_receipt_sha256=%s WHERE period_start=%s",('a'*64,month))
    c.execute("UPDATE snapshot_v1.budget SET held=701 WHERE tenant_id='alpha' AND period_start=%s",(month,))
expect('ledger_inconsistency_denied',reader.latest(a),Response(404))
with admin() as c:c.execute("UPDATE snapshot_v1.budget SET held=700 WHERE tenant_id='alpha' AND period_start=%s",(month,))
expired=issue('alpha',label='_expiry')
with admin() as c:
    c.execute("UPDATE snapshot_v1.customer_session SET issued_at=clock_timestamp()-interval '20 min',expires_at=clock_timestamp()-interval '5 min' WHERE token_digest=%s",(expired,))
expect('expired_session_denied',reader.latest(expired),Response(401))
with admin() as c:c.execute("UPDATE snapshot_v1.customer_budget_read_approval SET expires_at=clock_timestamp()-interval '1 min' WHERE tenant_id='beta' AND subject='viewer'")
expect('expired_grant_denied',reader.latest(b),Response(404))
with admin() as c:c.execute("UPDATE snapshot_v1.customer_budget_read_approval SET expires_at=clock_timestamp()+interval '1 hour' WHERE tenant_id='beta' AND subject='viewer'")

with admin() as c:
    c.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=8000 WHERE period_start=%s",(month,))
expect('global_overallocation_denied',reader.latest(a),Response(404))
with admin() as c:
    c.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=10000 WHERE period_start=%s",(month,))
    c.execute("UPDATE snapshot_v1.tenant_model_allocation SET allocation_minor=800 WHERE tenant_id='alpha' AND period_start=%s",(month,))
expect('allocation_reduction_below_obligations_denied',reader.latest(a),Response(404))
with admin() as c:
    c.execute("UPDATE snapshot_v1.tenant_model_allocation SET allocation_minor=4000 WHERE tenant_id='alpha' AND period_start=%s",(month,))
    c.execute("UPDATE snapshot_v1.budget SET cap=2000 WHERE tenant_id='alpha' AND period_start=%s",(month,))
expect('valid_reduction_reflected',reader.latest(a),projection(2000,700,200,400,1))
with db('session_revoker') as c:
    pg.bind(c,'alpha');expect('session_revoked',c.execute("SELECT snapshot_v1.revoke_customer_session(%s,'alpha','viewer')",(a,)).fetchone(),(True,))
expect('revoked_session_denied',reader.latest(a),Response(401))
with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id='beta' AND subject='viewer'")
expect('revoked_membership_denied',reader.latest(b),Response(401))
with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id='beta' AND subject='viewer'")
with db('snapshot_owner') as c:
    pg.bind(c,'beta');c.execute("UPDATE snapshot_v1.customer_budget_read_approval SET active=false WHERE tenant_id='beta' AND subject='viewer'")
expect('revoked_grant_denied',reader.latest(b),Response(404))

with admin() as c:
    expect('exact_body_pin',c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.read_customer_budget(bytea)')").fetchone(),('98fa7d1c725f9bfc21b18724cdfd33df5a0df40b80f36cf5f02b5b9d74cfa62a',))
    c.execute("CREATE OR REPLACE FUNCTION snapshot_v1.read_customer_budget(bytea) RETURNS TABLE(status integer,body jsonb) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $tamper$ BEGIN RETURN QUERY SELECT 404,'{}'::jsonb;END $tamper$")
expect('body_drift_ready_refused',reader.ready(),False)
expect('body_drift_read_refused',reader.latest(g),Response(503))
with admin() as c:
    restored=proposal[proposal.index('CREATE FUNCTION snapshot_v1.read_customer_budget'):proposal.index('REVOKE ALL ON FUNCTION snapshot_v1.read_customer_budget')].replace('CREATE FUNCTION','CREATE OR REPLACE FUNCTION',1)
    c.execute(restored,prepare=False)
expect('restored_pin_ready',reader.ready(),True)
for label,role in [('public','PUBLIC'),('third_party','snapshot_reader')]:
    with admin() as c:c.execute(sql.SQL('GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_budget(bytea) TO {}').format(sql.SQL(role)))
    expect(label+'_execute_drift_ready_refused',reader.ready(),False)
    expect(label+'_execute_drift_read_refused',reader.latest(g),Response(503))
    with admin() as c:c.execute(sql.SQL('REVOKE EXECUTE ON FUNCTION snapshot_v1.read_customer_budget(bytea) FROM {}').format(sql.SQL(role)))
    expect(label+'_execute_drift_restored',reader.ready(),True)

with admin() as c:c.execute("GRANT SELECT ON snapshot_v1.owner_monthly_spend_policy TO customer_budget_reader")
expect('extra_acl_ready_refused',reader.ready(),False)
expect('extra_acl_read_refused',reader.latest(g),Response(503))
print(json.dumps(dict(actual_pg16=True,passed=len(checks),failed=0,checks=checks,external_provider_calls=0)))
