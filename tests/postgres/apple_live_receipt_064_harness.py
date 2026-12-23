"""Actual PG16 receipt/ACL/concurrency only; no Apple network, no customer data."""
import json,os,secrets,time
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from pathlib import Path
import sys
from threading import Event
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.connectors.apple_ads_live import AppleBinding,AppleObservation,AppleAdsReportClient,_request
from internal.connectors.marketing_reports import MarketingBinding
from internal.connectors.apple_postgres import AppleBindingApprover,AppleObservationStore,CustomerAppleRepository,_args
from internal.connectors.read_broker import Grant
from internal.contracts.service import Context

def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','55432','smarton_ci','apple064_disposable_test_only'):raise AssertionError('disposable fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_apple_'+r for r in CANONICAL});pg.ensure_roles_and_database()
    def db(r):return pg.connect(r,pg.ROLES[r],db=pg.DB)
    def factory(r):return lambda:db(r)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(n,a,b):
        if a!=b:raise AssertionError(n)
        checks.append(n)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical_018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    with admin() as c:
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        # Same disposable hardened DB provisioning as exact057 role preflight.
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
        for r in ('apple_binding_approver','apple_observation_writer','apple_customer_reader'):
            pg.ROLES[r]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(r),sql.Literal(pg.ROLES[r])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(r)))
        c.execute((pg.ROOT/'internal/db/064_apple_live_receipt.proposal.sql').read_text(),prepare=False)
        expect('canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
        expect('forced_rls',c.execute("SELECT count(*) FROM pg_class WHERE relnamespace='snapshot_v1'::regnamespace AND relname IN ('apple_live_binding','apple_live_receipt','apple_live_ok') AND relrowsecurity AND relforcerowsecurity").fetchone(),(3,))
    approver=AppleBindingApprover(factory('apple_binding_approver'),expected_database=pg.DB)
    writer=AppleObservationStore(factory('apple_observation_writer'),expected_database=pg.DB)
    reader=CustomerAppleRepository(factory('apple_customer_reader'),expected_database=pg.DB)
    readiness=[approver.ready(),writer.ready(),reader.ready()]
    if not all(readiness):
        for role in ('apple_binding_approver','apple_observation_writer','apple_customer_reader'):
            with db(role) as c:
                print(json.dumps({'fixture_role':role,'db_privileges':c.execute("SELECT has_database_privilege(current_user,current_database(),'CREATE'),has_database_privilege(current_user,current_database(),'TEMPORARY')").fetchone(),'function_acl':c.execute("SELECT n.nspname||'.'||p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1").fetchall()}),flush=True)
    expect('exact_acl_all',readiness,[True,True,True])
    for role in ('apple_binding_approver','apple_observation_writer','apple_customer_reader','connector_reader','connector_seed'):
        with db(role) as c:
            expect(role+'_no_raw_read',c.execute("SELECT has_table_privilege(current_user,'snapshot_v1.apple_live_receipt','SELECT')").fetchone(),(False,))
            expect(role+'_no_raw_insert',c.execute("SELECT has_table_privilege(current_user,'snapshot_v1.apple_live_receipt','INSERT')").fetchone(),(False,))
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    digest=_digest(authority.issue(VerifiedIdentity('Lale','Okur',True)))
    foreign=_digest(authority.issue(VerifiedIdentity('Çam','Okur',True)))
    ctx=Context('Lale','Okur',True);now=int(time.time());expiry=now+3600
    def grant(g=1,account='acct'):
        with db('connector_seed') as c:
            pg.bind(c,'Lale');c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
            c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES('Lale','Okur','apple_ads',%s,'campaign_group:read:taps',%s,%s)",(account,g,expiry))
        return Grant('Lale','Okur','apple_ads',account,frozenset({'campaign_group:read:taps'}),True,True,expiry,g)
    def binding(g=1,bg=1):
        return AppleBinding(MarketingBinding('Lale','apple_ads','acct','123','456','789',None,None,None,None,'UTC','USD',bg,g),'Okur','fixture-ref','100')
    expect('missing_not_zero',reader.latest(digest).status,404)
    expect('wrong_digest',reader.latest(b'x'*32).status,401)
    g=grant();b=binding()
    expect('before_approval_denied',writer.authorize(ctx,b,g),False)
    expect('approve_exact_binding',approver.approve(ctx,b,g,expiry),True)
    expect('approve_replay_denied',approver.approve(ctx,b,g,expiry),False)
    expect('source_allowed',writer.authorize(ctx,b,g),True)
    expect('wrong_org_denied',writer.authorize(ctx,replace(b,org_id='101'),g),False)
    expect('wrong_ref_denied',writer.authorize(ctx,replace(b,credential_ref='other'),g),False)
    expect('wrong_campaign_denied',writer.authorize(ctx,replace(b,inventory=replace(b.inventory,campaign_id='790')),g),False)
    expect('wrong_grant_denied',writer.authorize(ctx,b,replace(g,generation=2)),False)
    expect('wrong_context_denied',writer.authorize(Context('Çam','Okur',True),b,g),False)
    day=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1))
    req=sha256(_request(b,day.isoformat())).digest();acl=sha256(b'disposable-fixture-acl-not-provider').digest();resp=sha256(b'disposable-fixture-report-not-provider').digest()
    obs=AppleObservation(b.inventory.fingerprint,g.generation,req,acl,resp,day.isoformat(),now,0,False)
    expect('fixture_transport_observation_denied_by_writer',writer(ctx,b,g,obs),None)
    # Exercise actual DB writer SQL under disposable role, not a real provider observation.
    # No external request or claim of upstream provenance is made. These rows are deleted with DB.
    args=_args(ctx,b,g)
    def append(r=req,d=day,ts=now,n=0,rr=resp,base=args):
        return writer._call(1,(*base,r,acl,rr,d,ts,n))[0][0]
    expect('wrong_request_digest_denied',append(r=b'x'*32),None)
    expect('wrong_day_denied',append(d=day-timedelta(days=1)),None)
    expect('future_denied',append(ts=now+600),None)
    expect('negative_denied',append(n=-1),None)
    expect('wrong_org_append_denied',append(base=(*args[:6],'101',*args[7:])),None)
    receipt=append()
    expect('actual_disposable_receipt_committed',type(receipt) is bytes and len(receipt)==32,True)
    expect('exact_replay_idempotent',append(),receipt)
    expect('different_count_same_wire_refused',append(n=1),None)
    expect('read_fixture_explicit_zero',(reader.latest(digest).status,reader.latest(digest).body),(200,{'source':'apple_ads','metric':'taps','quality':'observed_not_final','day':day.isoformat(),'asOf':now,'taps':0}))
    expect('foreign_session_no_read',reader.latest(foreign).status,404)
    expect('positive_fixture_receipt',type(append(n=8,rr=sha256(b'different-disposable-response').digest(),ts=now-1)) is bytes,True)
    # Same timestamp contradictory wire observations make projection unavailable.
    expect('contradictory_same_time_committed_fixture',type(append(n=3,rr=sha256(b'conflicting-disposable-response').digest())) is bytes,True)
    expect('contradiction_fail_closed',reader.latest(digest).status,404)
    # Fresh binding generation invalidates old receipts; lock must fence revoke.
    b2=binding(bg=2);expect('new_binding_approved',approver.approve(ctx,b2,g,expiry),True)
    expect('old_binding_no_source',writer.authorize(ctx,b,g),False)
    expect('new_binding_no_receipt',reader.latest(digest).status,404)
    args2=_args(ctx,b2,g)
    started=Event()
    def revoke():
        with db('apple_binding_approver') as c:
            c.execute("SET LOCAL application_name='apple064-revocation-contender'")
            started.set()
            return c.execute('SELECT snapshot_v1.apple_revoke_binding(%s,%s,%s,%s,%s,%s)',args2[:6]).fetchone()
    with ThreadPoolExecutor(max_workers=1) as ex:
        with db('apple_observation_writer') as c:
            expect('lock_current',c.execute('SELECT snapshot_v1.apple_source_allowed('+','.join(['%s']*12)+')',args2).fetchone(),(True,))
            future=ex.submit(revoke);expect('revoker_started',started.wait(3),True)
            end=time.monotonic()+4;blocked=False
            while time.monotonic()<end:
                with admin() as monitor:blocked=monitor.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name='apple064-revocation-contender' AND wait_event_type='Lock')").fetchone()[0]
                if blocked:break
                time.sleep(.05)
            expect('revocation_serialized',blocked,True);expect('revoker_not_done',future.done(),False)
        expect('revoker_completed_after_commit',future.result(timeout=5),(True,))
    expect('revoked_binding_no_source',writer.authorize(ctx,b2,g),False)
    expect('revoked_binding_no_append',append(base=args2),None)
    g2=grant(2);b3=binding(2,1);expect('new_grant_binding',approver.approve(ctx,b3,g2,expiry),True)
    expect('new_grant_source_allowed',writer.authorize(ctx,b3,g2),True)
    grant(1,'second-account')
    expect('ambiguous_new_account_no_source',writer.authorize(ctx,b3,g2),False)
    expect('ambiguous_new_account_no_customer',reader.latest(digest).status,404)
    expect('session_revoked',authority.revoke_digest(digest),True)
    expect('revoked_session_denied',reader.latest(digest).status,401)
    with admin() as c:
        expect('ledger_still_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),prior)
        expect('all_disposable_receipts_have_ok',c.execute("SELECT count(*) FROM snapshot_v1.apple_live_receipt r LEFT JOIN snapshot_v1.apple_live_ok o USING(tenant_id,subject,receipt_sha256) WHERE o.decision IS NULL").fetchone(),(0,))
    print(json.dumps({'actual_pg16':True,'passed':len(checks),'failed':0,'checks':checks,'db_fixture_only':True,'actual_provider_calls':0,'canonical_adopted':False}))
if __name__=='__main__':main()
