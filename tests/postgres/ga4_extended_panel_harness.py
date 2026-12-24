"""046 disposable PG16 and production-shaped synthetic GA4 parser; no live call."""
import os,sys,time,secrets,json
from pathlib import Path
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from dataclasses import replace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.contracts.service import Context
from internal.connectors.ga4_extended import *
from internal.connectors.marketing_reports import MarketingBinding
from internal.recovery.quarantine import RecoveryQuarantine
from internal.runtime.ga4_extended_customer_repository import CustomerGA4ExtendedRepository
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.auth.browser_generation import BrowserGenerations
from internal.connectors.ga4_live import Observation,PostgresObservationWriter,_request
from internal.connectors.postgres import PostgresReadBroker
from ga4_extended_panel_browser import verify_browser
def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','ga4_extended_panel_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_046_'+r for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(r):return pg.connect(r,pg.ROLES[r],db=pg.DB)
    def factory(r):return lambda:db(r)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,x,y):
        if x!=y:raise AssertionError(name)
        checks.append(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    pw={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=pw)['current'],'019_profile')
    pg.ROLES.update(pw)
    pw='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=pw)['current'],'020_ga4_customer')
    pg.ROLES['ga4_customer_reader']=pw
    roles=('ga4_report_approver','ga4_report_writer','ga4_report_reader')
    with admin() as c:
        for role in roles:
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        before=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    with admin() as c:c.execute((pg.ROOT/'internal/db/046_ga4_extended_reports.proposal.sql').read_text(),prepare=False)
    with admin() as c:expect('proposal_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),before)
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    a,b=map(_digest,(authority.issue(VerifiedIdentity('Lale','Okur',True)),authority.issue(VerifiedIdentity('Çam','Okur',True))))
    def read(k,d=a):
        with db('ga4_report_reader') as c:return c.execute('SELECT * FROM snapshot_v1.read_customer_ga4_report(%s,%s)',(d,k)).fetchone()
    empty=read('overview')
    if empty!=(404,{}):raise AssertionError('empty_unavailable_status_'+str(empty[0] if empty else 'no_row'))
    expect('empty_unavailable',empty,(404,{}))
    tenant='Lale';subject='Okur';now=int(time.time());ctx=Context(tenant,subject,True)
    def binding(g=1,bg=1):
        bnd=Binding(MarketingBinding(tenant,GOOGLE,'acct','111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','UTC','EUR',bg,g),subject,'fixture')
        with db('connector_seed') as c:
            pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
            c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'ga4_firebase','acct','property:read:sessions',%s,%s)",(tenant,subject,g,now+3600))
        with db('ga4_binding_approver') as c:
            pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
            c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES(%s,%s,'acct',%s,%s,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(tenant,subject,g,bg,bnd.inventory.fingerprint))
        return bnd
    bnd=binding();base=Grant(tenant,subject,GOOGLE,'acct',frozenset({'property:read:sessions'}),True,True,now+3600,1)
    def approved(kind,adult=True,generation=1,bh=None):
        with db('ga4_report_approver') as c:return c.execute('SELECT snapshot_v1.ga4_ext_approve(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(tenant,subject,'acct',kind,generation,1,1,bh or bnd.inventory.fingerprint,b'a'*32,now+600,adult)).fetchone()[0]
    def current(kind):
        with db('ga4_report_writer') as c:r=c.execute('SELECT * FROM snapshot_v1.ga4_ext_authority(%s,%s,%s,%s)',(tenant,subject,'acct',kind)).fetchone()
        return AdultReportGrant(tenant,subject,'acct',r[0],r[1],r[2],kind,r[3],r[4],r[5]) if r else None
    expect('baseline_sessions_not_extra_scope',current('overview'),None)
    expect('adult_attestation_required',approved('overview',False),False)
    expect('wrong_binding_denied',approved('overview',bh=b'x'*32),False)
    calls=[]
    def wire(path,raw,token):
        q=json.loads(raw);calls.append(q)
        dims=q.get('dimensions',[]);d=datetime.fromisoformat(q['dateRanges'][0]['startDate']).date()
        labels=[None] if len(dims)==1 else ['Direct','Organic Search'] if dims[1]['name']=='sessionDefaultChannelGroup' else [(d+timedelta(days=i)).strftime('%Y%m%d') for i in range(7)]
        row={'metricValues':[{'value':x} for x in ('25','22','21','4.125')]}
        stream=q['dimensionFilter']['andGroup']['expressions'][0]['filter']['stringFilter']['value'];rows=[dict(row,dimensionValues=[{'value':x} for x in (stream,label) if x]) for label in labels]
        return json.dumps({'kind':'analyticsData#runReport','dimensionHeaders':dims,'metricHeaders':[{'name':m,'type':'TYPE_FLOAT' if m=='keyEvents' else 'TYPE_INTEGER'} for m in METRICS],'rows':rows,'rowCount':len(rows),'metadata':{'timeZone':'UTC','currencyCode':'EUR'}}).encode()
    client=ReportClient(lambda _:ScopedToken('x'*24,SCOPE,now+600,'fixture'),enabled=True,transport=wire,clock=lambda:now)
    for kind in CATALOG:
        expect('approve_'+kind,approved(kind),True)
        expect('duplicate_'+kind,approved(kind),False)
        ext=current(kind);expect('read_authorized_'+kind,ext.report,kind)
        expect('approval_not_observation_'+kind,read(kind),(404,{}))
        report=client.read(ctx,bnd,base,ext,kind,lambda:current(kind))
        def append(req=None,p=None):
            with db('ga4_report_writer') as c:return c.execute('SELECT snapshot_v1.ga4_ext_append(%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s)',(tenant,subject,'acct',kind,1,report.observed,report.end,list(req or report.request_sha),list(report.response_sha),p or report.payload,digest(p or report.payload))).fetchone()[0]
        # Explicit fixture-only direct SQL append; production adapter rejects injected transport.
        expect('wrong_request_sha_'+kind,append(req=(b'x'*32,report.request_sha[1])),None)
        receipt=append();expect('exact_append_'+kind,type(receipt),bytes)
        expect('duplicate_observation_'+kind,append(),None)
        status,body=read(kind);expect('actual_cookie_read_'+kind,status,200)
        expect('exact_receipt_'+kind,body['receiptSha'],receipt.hex());expect('period_current_'+kind,body['currentEnd'],report.end)
        expect('foreign_tenant_'+kind,read(kind,b),(404,{}))
    expect('actual_six_fixed_wire_calls',len(calls),6)
    # Actual preexisting GA4 sessions projection, unchanged customer endpoint.
    broker=PostgresReadBroker(factory('connector_reader'),factory('connector_audit'),expected_database=pg.DB)
    writer=PostgresObservationWriter(factory('ga4_observation_writer'),expected_database=pg.DB)
    oldday=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1)).isoformat()
    old=Observation(bnd.inventory.fingerprint,1,sha256(_request(bnd,oldday)).digest(),sha256(b'fixture old sessions').digest(),oldday,now,77)
    expect('actual_existing_sessions',type(writer(ctx,bnd,broker._grant(ctx,tenant,subject,GOOGLE,'acct'),old)),bytes)
    ext_repo=CustomerGA4ExtendedRepository(factory('ga4_report_reader'),expected_database=pg.DB)
    expect('exact_extended_reader_ready',ext_repo.ready(),True)
    old_repo=CustomerGA4Repository(factory('ga4_customer_reader'),expected_database=pg.DB)
    expect('exact_existing_reader_ready',old_repo.ready(),True)
    with db('snapshot_seed') as c:
        pg.bind(c,'Lale');c.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale','Other','viewer',true)")
    gen=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    verify_browser(factory=factory,database=pg.DB,authority=authority,generations=gen,reader=ext_repo,old_reader=old_repo,expect=expect)

    with db('ga4_report_approver') as c:expect('explicit_revoke',c.execute('SELECT snapshot_v1.ga4_ext_revoke(%s,%s,%s,%s,1)',(tenant,subject,'acct','overview')).fetchone(),(True,))
    expect('revoked_report_denied',read('overview'),(404,{}))
    expect('other_report_unaffected',read('daily')[0],200)
    for r,q in [('ga4_report_reader','SELECT * FROM snapshot_v1.ga4_report_receipt'),('ga4_report_writer','DELETE FROM snapshot_v1.ga4_report_receipt'),('ga4_report_approver','SELECT * FROM snapshot_v1.ga4_report_receipt')]:
        with db(r) as c:
            try:c.execute(q)
            except Exception as e:expect('acl_'+r,e.sqlstate,'42501');c.rollback()
            else:raise AssertionError('unexpected ACL')
    binding(2);expect('new_baseline_grant_denies_old_extended',read('daily'),(404,{}))
    expect('revoke_session',authority.revoke_digest(a),True);expect('logout_fenced',read('daily'),(401,{}))
    expect('quarantine',RecoveryQuarantine(factory('recovery_operator'),expected_database=pg.DB).quarantine(),True);expect('quarantine_fenced',read('channels',b),(401,{}))
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_https':True,'actual_chromium':True,'external_calls':0,'fixture_wire_calls':6,'canonical046_adopted':False}))
if __name__=='__main__':main()
