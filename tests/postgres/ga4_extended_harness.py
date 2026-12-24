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
def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','ga4_extended_disposable_test_only'):raise AssertionError('fixture only')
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
    roles=('ga4_report_approver','ga4_report_writer','ga4_report_reader')
    with admin() as c:
        for role in roles:
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        before=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    def package(name):
        with admin() as c:c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
    def whole():
        with admin() as c:return c.execute("""SELECT p.proname||pg_get_function_identity_arguments(p.oid),md5(p.prosrc),p.proacl::text FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace
          UNION ALL SELECT relname,relkind::text,relacl::text||relforcerowsecurity::text FROM pg_class WHERE relnamespace='snapshot_v1'::regnamespace
          UNION ALL SELECT tablename||policyname,cmd,coalesce(qual,'')||coalesce(with_check,'') FROM pg_policies WHERE schemaname='snapshot_v1'
          UNION ALL SELECT nspname,NULL,(SELECT string_agg(x::text,',' ORDER BY x::text) FROM unnest(nspacl) x) FROM pg_namespace WHERE nspname='snapshot_v1' ORDER BY 1,2,3""").fetchall()
    clean=whole();package('046_ga4_extended_reports');there=whole();package('046_ga4_extended_reports_down');expect('way_back_restores_everything',whole(),clean)
    package('046_ga4_extended_reports');expect('there_again_is_the_same',whole(),there)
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
        labels=[] if not dims else ['Direct','Organic Search'] if dims[0]['name']=='sessionDefaultChannelGroup' else [(d+timedelta(days=i)).strftime('%Y%m%d') for i in range(7)]
        row={'metricValues':[{'value':x} for x in ('25','22','21','4.125')]}
        rows=[dict(row,dimensionValues=[{'value':x}]) for x in labels] if labels else [row]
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
    # Setup proof: the real collector end to end; only the two fixed HTTPS calls are replaced.
    import internal.connectors.ga4_admin_stream as admin_api,internal.connectors.ga4_extended as ext_api
    from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier
    from internal.connectors.ga4_live import PostgresObservationWriter
    from internal.runtime.ga4_extended_repository import ExtendedReports
    def run(name):
        with db('snapshot_owner') as c:c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
    def look(q):
        with admin() as c:return c.execute(q).fetchall()
    receipts=lambda:look('SELECT to_jsonb(r)::text FROM snapshot_v1.ga4_report_receipt r ORDER BY as_of,report')
    catalog=lambda:look("SELECT p.proname||pg_get_function_identity_arguments(p.oid),md5(p.prosrc),p.proacl::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' UNION ALL SELECT c.relname,c.relkind::text,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' UNION ALL SELECT tablename||policyname,cmd,qual FROM pg_policies WHERE schemaname='snapshot_v1' ORDER BY 1,2")
    answer={'name':'properties/222/dataStreams/333','type':'ANDROID_APP_DATA_STREAM','androidAppStreamData':{'firebaseAppId':'1:111:android:af1200','packageName':'com.fixture.app'}}
    gets=[];after=[None]
    def get(path,token,*,before_send):
        if before_send() is not True:raise ValueError()
        gets.append(path)
        if after[0]:after[0]()
        return json.dumps(answer).encode()
    admin_api._fixed_get=get;ext_api._https=wire
    owner=PostgresObservationWriter(factory('ga4_observation_writer'),expected_database=pg.DB);token=lambda ref:ScopedToken('x'*24,SCOPE,int(time.time())+600,ref)
    exact=[replace(bnd,credential_generation=1)]
    def credential(cg,active=True):
        with db('ga4_binding_approver') as c:
            pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
            c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,'acct',1,1,'222','333',%s,%s,%s,clock_timestamp()+interval '1 hour')",(tenant,subject,cg,bnd.credential_sha256,active))
    collect=lambda kind:ExtendedReports(factory('ga4_report_writer'),expected_database=pg.DB,current_scope=lambda _:(exact[0],base),client=ReportClient(token,enabled=True),setup_verifier=GA4AdminStreamVerifier(token,owner.authorize,enabled=True)).collect(ctx,kind)
    kept=receipts();n=len(calls)
    run('ga4_answer_stream_v1');credential(1)
    expect('collector_closed_without_proof_upgrade',(collect('daily'),len(calls),receipts()),(None,n,kept))
    before=catalog();run('ga4_report_proof_v1');run('ga4_report_proof_v1_down');expect('proof_way_back_restores_everything',catalog(),before);run('ga4_report_proof_v1')
    expect('old_reports_unchanged_and_readable',(receipts(),read('daily')[0]),(kept,200))
    try:
        with db('ga4_report_writer') as c:c.execute('SELECT snapshot_v1.ga4_ext_append(%s,%s,%s,%s,1,1,current_date,NULL,NULL,NULL,NULL)',(tenant,subject,'acct','daily'))
    except Exception as e:expect('append_without_proof_closed',e.sqlstate,'42501')
    else:raise AssertionError('append without proof')
    for i,kind in enumerate(CATALOG):
        got=collect(kind);expect('collected_with_proof_'+kind,(type(got),len(gets),len(calls)),(str,i+1,n+2*(i+1)));expect('customer_sees_proven_'+kind,(read(kind)[0],read(kind)[1]['receiptSha']),(200,got))
        row=look("SELECT credential_sha256,credential_generation,request_sha256,response_sha256,observed_at,proof_sha256 FROM snapshot_v1.ga4_report_setup_proof WHERE receipt_sha256=decode('"+got+"','hex')")[0]
        expect('proof_binds_receipt_'+kind,row[5],digest(json.dumps(['ga4-report-proven-1',got,row[0].hex(),row[1],row[2].hex(),row[3].hex(),row[4]]).encode()));expect('proof_is_of_the_answer_'+kind,row[3],digest(json.dumps(answer).encode()))
    done=receipts();n=len(calls)
    good=answer['name'];answer['name']='properties/222/dataStreams/444';expect('other_stream_no_report',(collect('daily'),len(calls)),(None,n));answer['name']=good
    exact[0]=replace(bnd,credential_generation=2);expect('other_credential_generation_no_report',(collect('daily'),len(calls)),(None,n));exact[0]=replace(bnd,credential_generation=1)
    # The database itself, past every check of the collector.
    time.sleep(1.1);ext=current('daily');live=ReportClient(token,enabled=True).read(ctx,exact[0],base,ext,'daily',lambda:current('daily'))
    where=digest(b'GET https://analyticsadmin.googleapis.com/v1beta/properties/222/dataStreams/333');cred=bnd.credential_sha256;t0=live.observed
    def raw(*proof):
        with db('ga4_report_writer') as c:return c.execute('SELECT snapshot_v1.ga4_ext_append_proven(%s,%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(tenant,subject,'acct','daily',1,live.observed,live.end,list(live.request_sha),list(live.response_sha),live.payload,live.payload_sha,*proof)).fetchone()[0]
    for name,proof in (('no_address',(cred,1,None,b'r'*32,t0)),('other_address',(cred,1,b'x'*32,b'r'*32,t0)),('no_answer',(cred,1,where,None,t0)),('no_time',(cred,1,where,b'r'*32,None)),('old',(cred,1,where,b'r'*32,t0-121)),('later',(cred,1,where,b'r'*32,t0+1)),('other_credential',(b'x'*32,1,where,b'r'*32,t0)),('no_credential',(None,1,where,b'r'*32,t0)),('future_generation',(cred,2,where,b'r'*32,t0))):
        expect('direct_proof_refused_'+name,raw(*proof),None)
    n=len(calls);after[0]=lambda:credential(2,False);expect('withdrawn_while_google_answers',(collect('daily'),len(calls)),(None,n));after[0]=None
    expect('withdrawn_credential_direct',raw(cred,1,where,b'r'*32,t0),None);expect('refusals_stored_nothing',receipts(),done)
    try:run('ga4_report_proof_v1_down')
    except Exception as e:expect('proof_way_back_refused_with_report',e.sqlstate,'P0001')
    else:raise AssertionError('way back')
    state=whole()
    try:package('046_ga4_extended_reports_down')
    except Exception as e:expect('way_back_refused_with_report',(e.sqlstate,e.diag.message_primary),('P0001','GA4 report evidence exists'))
    else:raise AssertionError('way back')
    expect('refused_way_back_changed_nothing',whole(),state)
    for word,q in (('read','SELECT * FROM snapshot_v1.ga4_report_setup_proof'),('delete','DELETE FROM snapshot_v1.ga4_report_setup_proof')):
        try:
            with db('ga4_report_writer') as c:c.execute(q)
        except Exception as e:expect('proof_cannot_'+word,e.sqlstate,'42501')
        else:raise AssertionError(word)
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
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'external_calls':0,'fixture_wire_calls':len(calls),'canonical046_adopted':False}))
if __name__=='__main__':main()
