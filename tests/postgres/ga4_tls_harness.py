"""The real program start, the real Google clients and real TLS, against three local servers that play Google.

Every host name of Google resolves to this runner; fictional answers only. PostgreSQL is disposable and also spoken to over verified TLS.
"""
import json,os,secrets,ssl,sys,threading,time
from contextlib import contextmanager
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
import jwt
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import sql
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier
from internal.connectors.ga4_extended import CATALOG,METRICS,ReportClient
from internal.connectors.ga4_live import Binding,GA4LiveBroker,GA4StrategyReader,GoogleServiceAccountTokens,Observation,PostgresObservationWriter,_request
from internal.connectors.marketing_reports import GOOGLE,MarketingBinding
from internal.connectors.postgres import PostgresReadBroker
from internal.connectors.read_broker import Decision
from internal.contracts.service import Context,Submission
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.queue.postgres import PostgresQueue
from internal.runtime import launch,ga4_extended_launch
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.ga4_extended_repository import ExtendedReports
SECRETS=Path('/run/secrets');CA='/etc/ssl/certs/ca-certificates.crt'
OAUTH,ADMIN,DATA='oauth2.googleapis.com','analyticsadmin.googleapis.com','analyticsdata.googleapis.com'
MARK='MARK-never-stored'

class Google:
    """Checks what a real server would check, notes every call, and can do something in the middle of an answer."""
    def __init__(self):self.keys={};self.tokens={};self.calls=[];self.closed=set();self.during={};self.sessions=21;self.stream='properties/222/dataStreams/333';self.moved=False
    def answer(self,host,method,path,headers,body):
        self.calls.append((host,method,path))
        if host==OAUTH:
            if (method,path)!=('POST','/token'):return 404,{}
            form=parse_qs(body.decode());claim=jwt.decode(form['assertion'][0],options={'verify_signature':False});key=self.keys.get(claim['iss'])
            try:jwt.decode(form['assertion'][0],key,algorithms=['RS256'],audience='https://oauth2.googleapis.com/token')
            except Exception:return 401,{'error':'invalid_grant '+MARK}
            assert claim['scope']=='https://www.googleapis.com/auth/analytics.readonly'
            token='token-'+MARK+'-'+secrets.token_hex(12);self.tokens[token]=claim['iss']
            return 200,{'access_token':token,'token_type':'Bearer','expires_in':900}
        if headers.get('Authorization','').removeprefix('Bearer ') not in self.tokens or host in self.closed:return 401,{'error':MARK}
        if host==ADMIN:
            assert (method,body)==('GET',b'')
            if self.moved:return 302,{}
            return 200,{'name':self.stream,'type':'ANDROID_APP_DATA_STREAM','displayName':MARK,'androidAppStreamData':{'firebaseAppId':'1:111:android:af1200','packageName':'com.fixture.app'}}
        assert (host,method,path)==(DATA,'POST','/v1beta/properties/222:runReport')
        q=json.loads(body);dims=q.get('dimensions',[]);names=[m['name'] for m in q['metrics']];meta={'timeZone':'UTC','currencyCode':'EUR'}
        # Nothing about a single person is ever asked for.
        assert {d['name'] for d in dims}<={'streamId','date','sessionDefaultChannelGroup'} and set(names)<=set(METRICS)|{'sessions'}
        if names==['sessions']:
            return 200,{'kind':'analyticsData#runReport','dimensionHeaders':dims,'metricHeaders':[{'name':'sessions','type':'TYPE_INTEGER'}],'rows':[{'dimensionValues':[{'value':'333'}],'metricValues':[{'value':str(self.sessions)}]}],'rowCount':1,'metadata':meta}
        d=datetime.fromisoformat(q['dateRanges'][0]['startDate']).date()
        labels=[] if not dims else ['Direct','Organic Search'] if dims[0]['name']=='sessionDefaultChannelGroup' else [(d+timedelta(days=i)).strftime('%Y%m%d') for i in range(7)]
        row={'metricValues':[{'value':x} for x in ('25','22','21','4.125')]};rows=[dict(row,dimensionValues=[{'value':x}]) for x in labels] if labels else [row]
        return 200,{'kind':'analyticsData#runReport','dimensionHeaders':dims,'metricHeaders':[{'name':m,'type':'TYPE_FLOAT' if m=='keyEvents' else 'TYPE_INTEGER'} for m in METRICS],'rows':rows,'rowCount':len(rows),'metadata':meta}

@contextmanager
def served(google):
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*_):pass
        def do(self):
            host=self.headers.get('Host','').split(':')[0];body=self.rfile.read(int(self.headers.get('Content-Length','0')))
            status,value=google.answer(host,self.command,self.path,self.headers,body);raw=json.dumps(value).encode()
            # The answer exists at Google; what happens now happens before the program has it.
            if status==200 and host in google.during:google.during.pop(host)()
            self.send_response(status)
            if status==302:self.send_header('Location','https://'+DATA+'/elsewhere')
            self.send_header('Content-Type','application/json; charset=UTF-8');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        do_GET=do_POST=do
    server=ThreadingHTTPServer(('127.0.0.1',443),Handler);context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(os.environ['GOOGLE_CERT'],os.environ['GOOGLE_KEY'])
    server.socket=context.wrap_socket(server.socket,server_side=True);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    try:yield
    finally:server.shutdown();server.server_close()

def main():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','ga4_tls_disposable_test_only'):raise AssertionError('fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in CANONICAL});pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    def rows(q,v=()):
        with pg.admin_connect(pg.DB) as c:return c.execute(q,v).fetchall()
    def package(name):
        with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD) as c:c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name+': '+repr(a)[:300])
        checks.append(name)
    with db('snapshot_owner') as c:migrate(c,expected_database=pg.DB)
    pg.seed()
    pw={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD) as c:migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=pw)
    pg.ROLES.update(pw,ga4_customer_reader='fixture_'+secrets.token_hex(24))
    with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD) as c:migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=pg.ROLES['ga4_customer_reader'])
    with pg.admin_connect(pg.DB) as c:
        for role in ('ga4_report_approver','ga4_report_writer','ga4_report_reader'):
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
    tenant,subject,ref='Lale','Okur','ga4-mvp-viewer';ctx=Context(tenant,subject,True,True);until=int(time.time())+3600
    inventory=MarketingBinding(tenant,GOOGLE,'acct','111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','UTC','EUR',1,1)
    def bind(c):pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
    with db('connector_seed') as c:bind(c);c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'ga4_firebase','acct','property:read:sessions',1,%s)",(tenant,subject,until))
    with db('ga4_binding_approver') as c:bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES(%s,%s,'acct',1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(tenant,subject,inventory.fingerprint))
    writer=PostgresObservationWriter(factory('ga4_observation_writer'),expected_database=pg.DB)
    broker=PostgresReadBroker(factory('connector_reader'),factory('connector_audit'),expected_database=pg.DB);grant=broker._grant(ctx,tenant,subject,GOOGLE,'acct')
    # A receipt from before both upgrades.
    now=int(time.time());day=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1)).isoformat();plain=Binding(inventory,subject,ref)
    legacy=writer(ctx,plain,grant,Observation(inventory.fingerprint,1,sha256(_request(plain,day)).digest(),sha256(b'before').digest(),day,now,7));expect('receipt_from_before',type(legacy),bytes)
    kept='SELECT to_jsonb(o)::text FROM snapshot_v1.ga4_live_observation o ORDER BY recorded_at';before=rows(kept)
    for name in ('046_ga4_extended_reports','ga4_answer_stream_v1','ga4_setup_proof_v1','ga4_report_proof_v1'):package(name)
    expect('installed_by_an_administrator_owned_by_the_schema_owner',rows("SELECT (SELECT count(*) FROM pg_class WHERE relnamespace='snapshot_v1'::regnamespace AND relkind='r' AND pg_get_userbyid(relowner)<>'snapshot_owner'),(SELECT count(*) FROM pg_proc WHERE pronamespace='snapshot_v1'::regnamespace AND pg_get_userbyid(proowner)<>'snapshot_owner')"),[(0,0)])
    generation=[0]
    def approve(active=True):
        generation[0]+=1
        with db('ga4_binding_approver') as c:bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,'acct',1,1,'222','333',%s,%s,%s,clock_timestamp()+interval '1 hour')",(tenant,subject,generation[0],sha256(ref.encode()).digest(),active))
    google=Google();keys={n:rsa.generate_private_key(public_exponent=65537,key_size=2048) for n in ('right','wrong')};email='reader@fixture-project.iam.gserviceaccount.com';google.keys[email]=keys['right'].public_key()
    def put(name,text):
        p=SECRETS/name;p.write_text(text);p.chmod(0o600)
    def credential(which):put('smarton-ga4-service-account.json',json.dumps({'type':'service_account','token_uri':'https://oauth2.googleapis.com/token','client_email':email,'private_key':keys[which].private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()).decode(),'project_id':MARK}))
    dsn=lambda role:' '.join((f'host=127.0.0.1 port={pg.PORT} dbname={pg.DB} user={role} password={pg.ROLES[role]}','sslmode=verify-full sslrootcert='+CA,'connect_timeout=5'))
    put('smarton-ga4-observation-dsn',dsn('ga4_observation_writer'))
    def program(enabled='1'):
        """The one entry the deployed program has, with nothing but its environment and its secret files."""
        put('smarton-ga4-binding.json',json.dumps({'subject':subject,'inventory':{f:getattr(inventory,f) for f in MarketingBinding.__dataclass_fields__},'credentialRef':ref,'credentialGeneration':generation[0]}))
        old=dict(os.environ)
        try:
            for k in [k for k in os.environ if k.startswith('PG')]:del os.environ[k]
            os.environ.update({'SMARTON_ORIGIN':'https://smarton.fixture.example','SMARTON_DATABASE':pg.DB,'SMARTON_GA4_ENABLE':enabled},**{'SMARTON_DB_'+r.upper():dsn(r) for r in launch._ROLES})
            return launch.create_application()._runtime
        finally:os.environ.clear();os.environ.update(old)
    session=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB).issue(VerifiedIdentity(tenant,subject,True))
    ask={'action':'read_authorized_aggregate','source':GOOGLE,'account':'acct','metric':'sessions'}
    count=lambda:rows('SELECT (SELECT count(*) FROM snapshot_v1.ga4_live_observation),(SELECT count(*) FROM snapshot_v1.ga4_live_setup_proof)')[0]
    def went(use):
        """The decision, which servers were asked, and what was stored."""
        google.calls.clear();had=count();result=use();return result,[h for h,*_ in google.calls],tuple(b-a for a,b in zip(had,count()))
    with served(google):
        credential('right');approve()
        expect('switched_off_no_reader',program('0')._ga4_live,None)
        app=program();expect('program_composes_the_real_reader',type(app._ga4_live),GA4LiveBroker)
        result,asked,stored=went(lambda:app.read_verified_aggregate(session,ask))
        expect('one_read',(result.decision,(result.data or {}).get('sessions'),asked,stored),(Decision.OK,21,[OAUTH,ADMIN,OAUTH,DATA],(1,1)));receipt=result.data['receiptSha']
        expect('exact_addresses',[p for _,_,p in google.calls],['/token','/v1beta/properties/222/dataStreams/333','/token','/v1beta/properties/222:runReport'])
        line=rows("SELECT o.total,o.day::text,o.as_of,p.observed_at<=o.as_of,p.request_sha256 FROM snapshot_v1.ga4_live_observation o JOIN snapshot_v1.ga4_live_setup_proof p USING(tenant_id,subject,receipt_sha256) WHERE receipt_sha256=%s",(bytes.fromhex(receipt),))
        expect('receipt_in_the_database',(line[0][0],line[0][1],line[0][3:]),(21,result.data['day'],(True,sha256(b'GET https://analyticsadmin.googleapis.com/v1beta/properties/222/dataStreams/333').digest())))
        own=CustomerGA4Repository(factory('ga4_customer_reader'),expected_database=pg.DB).latest(_digest(session))
        expect('customer_reads_exactly_this',(own.status,own.body),(200,{'source':'ga4_firebase','metric':'sessions','day':line[0][1],'asOf':line[0][2],'sessions':21}))
        # The analysis worker: the proven receipt, never the one from before.
        with db('snapshot_seed') as c:pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,'A13-worker','artifact_producer_A13',true)",(tenant,));c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,statement_timestamp()+interval '1 hour')",(tenant,subject))
        queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'));expect('analysis_job',queue.submit(ctx,'strategy'),Submission.COMMITTED);lease=queue.claim(tenant,subject,'strategy','A13-worker',seconds=60)
        analyst=GA4StrategyReader(factory('ga4_strategy_reader'),expected_database=pg.DB);reads=lambda r:analyst.read(tenant,subject,'strategy','A13-worker',lease.generation,'acct',r)
        expect('analysis_reads_the_proven_one',(reads(receipt) or {}).get('sessions'),21);expect('analysis_never_takes_the_old_one',reads(legacy.hex()),None);expect('old_receipt_byte_same',rows(kept)[:1],before)
        no=lambda name,use,asked:expect(name,(lambda x:(getattr(x[0],'decision',x[0]),x[1],x[2]))(went(use)),(Decision.UNAVAILABLE,asked,(0,0)))
        read=lambda:app.read_verified_aggregate(session,ask)
        credential('wrong');no('wrong_key_stops_at_the_token',read,[OAUTH]);credential('right')
        google.closed={ADMIN};no('refused_token_stops_at_the_stream',read,[OAUTH,ADMIN]);google.closed={DATA};no('refused_token_at_the_report',read,[OAUTH,ADMIN,OAUTH,DATA]);google.closed=set()
        google.stream='properties/222/dataStreams/444';no('other_stream_no_report',read,[OAUTH,ADMIN]);google.stream='properties/222/dataStreams/333'
        google.moved=True;no('redirect_is_not_followed',read,[OAUTH,ADMIN]);google.moved=False
        google.sessions=22;expect('works_again',went(read)[0].decision,Decision.OK)
        approve();no('older_credential_generation_asks_nobody',read,[]);app=program();google.sessions=23;expect('new_generation_works',went(read)[0].decision,Decision.OK)
        google.during[ADMIN]=lambda:approve(False);no('withdrawn_after_the_stream_before_the_report',read,[OAUTH,ADMIN]);no('stays_closed',read,[]);approve();app=program()
        google.during[DATA]=lambda:approve(False);no('withdrawn_after_the_report_before_the_receipt',read,[OAUTH,ADMIN,OAUTH,DATA]);approve();app=program()
        # Real PostgreSQL revocation after each actual TLS handshake, before
        # the core report/JWT HTTP request leaves the application process.
        import http.client
        original_connect=http.client.HTTPSConnection.connect
        for host,expected_calls in ((OAUTH,[]),(DATA,[OAUTH,ADMIN,OAUTH])):
            handshakes=[]
            def revoke_after_tls(connection):
                original_connect(connection)
                if connection.host==host and not handshakes:
                    handshakes.append(host);approve(False)
            try:
                http.client.HTTPSConnection.connect=revoke_after_tls
                no('core_current_authority_after_tls_'+host,read,expected_calls)
                expect('core_actual_tls_handshake_'+host,handshakes,[host])
            finally:http.client.HTTPSConnection.connect=original_connect
            approve();app=program()
        # The three fixed reports via a separate operator startup, never a customer route.
        def permit(kind):
            with db('ga4_report_approver') as c:return c.execute('SELECT snapshot_v1.ga4_ext_approve(%s,%s,%s,%s,1,1,1,%s,%s,%s,true)',(tenant,subject,'acct',kind,inventory.fingerprint,b'a'*32,int(time.time())+600)).fetchone()[0]
        def extended_program(enabled='1',authorized='1',run=False,alter=None):
            put('smarton-ga4-binding.json',json.dumps({'subject':subject,'inventory':{f:getattr(inventory,f) for f in MarketingBinding.__dataclass_fields__},'credentialRef':ref,'credentialGeneration':generation[0]}))
            put('smarton-ga4-extended-reader-dsn',dsn('connector_reader'))
            put('smarton-ga4-extended-writer-dsn',dsn('ga4_report_writer'))
            if alter is not None:alter(SECRETS/'smarton-ga4-extended-reader-dsn')
            old=dict(os.environ)
            try:
                for k in [k for k in os.environ if k.startswith('PG') or k.startswith('SMARTON_DB_')]:del os.environ[k]
                os.environ.update({'SMARTON_DATABASE':pg.DB,'SMARTON_GA4_EXTENDED_COLLECT_ENABLE':enabled,'SMARTON_GA4_EXTENDED_COLLECT_AUTHORIZED':authorized})
                return ga4_extended_launch.main() if run else ga4_extended_launch.create_collector()
            finally:os.environ.clear();os.environ.update(old)
        google.calls.clear()
        expect('extended_start_disabled',extended_program('0','0'),None)
        expect('extended_disabled_no_google',google.calls,[])
        expect('extended_start_requires_authorization',extended_program('1','0',run=True),1)
        expect('extended_unauthorized_no_google',google.calls,[])
        mountpath=SECRETS/'smarton-ga4-extended-reader-dsn'
        google.calls.clear()
        try:expect('extended_start_rejects_public_mount_file',extended_program(run=True,alter=lambda p:p.chmod(0o644)),1)
        finally:mountpath.chmod(0o600)
        alias=SECRETS/'extended-reader-original-for-fixture'
        def symlink(p):
            p.rename(alias);p.symlink_to(alias)
        try:expect('extended_start_rejects_symlink',extended_program(run=True,alter=symlink),1)
        finally:mountpath.unlink();alias.rename(mountpath)
        def hardlink(p):os.link(p,alias)
        try:expect('extended_start_rejects_hardlink',extended_program(run=True,alter=hardlink),1)
        finally:alias.unlink()
        expect('extended_unsafe_mounts_ask_nobody',google.calls,[])
        collector=extended_program()
        expect('extended_start_composes_program',type(collector),ga4_extended_launch.Collector)
        collect=lambda kind:collector.collect(kind)
        def reports():return rows('SELECT (SELECT count(*) FROM snapshot_v1.ga4_report_receipt),(SELECT count(*) FROM snapshot_v1.ga4_report_setup_proof)')[0]
        def shown(kind):
            with db('ga4_report_reader') as c:return c.execute('SELECT * FROM snapshot_v1.read_customer_ga4_report(%s,%s)',(_digest(session),kind)).fetchone()[0]
        for kind in CATALOG:
            expect('report_needs_its_own_permission_'+kind,(went(lambda:collect(kind))[:2],permit(kind)),((None,[]),True))
        had=reports();value,asked,_=went(lambda:extended_program(run=True))
        expect('extended_main_collects_all_three',(value,asked,tuple(b-a for a,b in zip(had,reports()))),(0,[OAUTH,ADMIN,OAUTH,DATA,DATA]*len(CATALOG),(3,3)))
        for kind in CATALOG:
            expect('report_'+kind,shown(kind),200)
        last=list(CATALOG)[-1];had=reports()
        # Same-transaction exact writer body and no PUBLIC/extra ACL,
        # plus connector_reader-only scope attestation without audit identity.
        def admin_sql(sqltext):
            with pg.admin_connect(pg.DB) as c:c.execute(sqltext)
        authority_sig='snapshot_v1.ga4_ext_authority(text,text,text,text)'
        append_sig='snapshot_v1.ga4_ext_append_proven(text,text,text,text,bigint,bigint,date,bytea[],bytea[],bytea,bytea,bytea,bigint,bytea,bytea,bigint)'
        for sig,label in ((authority_sig,'authority'),(append_sig,'append')):
            original=rows('SELECT pg_get_functiondef(%s::regprocedure)',(sig,))[0][0]
            changed=original.replace('$function$','$function$\n -- fixture-only body drift',1)
            assert changed!=original
            try:
                admin_sql(changed)
                expect('report_rejects_'+label+'_body_drift',went(lambda:collect(last))[:2],(None,[]))
            finally:admin_sql(original)
        try:
            admin_sql('GRANT EXECUTE ON FUNCTION '+authority_sig+' TO PUBLIC')
            expect('report_rejects_public_execute',went(lambda:collect(last))[:2],(None,[]))
        finally:admin_sql('REVOKE EXECUTE ON FUNCTION '+authority_sig+' FROM PUBLIC')
        try:
            admin_sql('GRANT SELECT ON snapshot_v1.ga4_report_receipt TO connector_reader')
            expect('report_rejects_reader_extra_table_acl',went(lambda:collect(last))[:2],(None,[]))
        finally:admin_sql('REVOKE SELECT ON snapshot_v1.ga4_report_receipt FROM connector_reader')
        expect('report_acl_negatives_stored_nothing',reports(),had)
        secretfile=SECRETS/'smarton-ga4-service-account.json'
        try:
            secretfile.chmod(0o644)
            expect('report_insecure_lazy_key_asks_nobody',went(lambda:collect(last))[:2],(None,[]))
        finally:secretfile.chmod(0o600)
        credential('wrong');expect('report_wrong_key',went(lambda:collect(last))[:2],(None,[OAUTH]));credential('right')
        approve();expect('report_old_generation_asks_nobody',went(lambda:collect(last))[:2],(None,[]));collector=extended_program()
        google.during[ADMIN]=lambda:approve(False);expect('report_withdrawn_after_the_stream',went(lambda:collect(last))[:2],(None,[OAUTH,ADMIN]));approve();collector=extended_program()
        google.during[DATA]=lambda:approve(False);value,asked,_=went(lambda:collect(last));expect('report_withdrawn_before_the_receipt',(value,asked),(None,[OAUTH,ADMIN,OAUTH,DATA]));approve()
        # Exact real TLS pre-send fence: only this fixture wraps connect, revoking
        # after the real Data TLS handshake and before the production POST.
        import http.client
        collector=extended_program()
        connect=http.client.HTTPSConnection.connect
        handshake=[]
        def revoked_after_handshake(connection):
            connect(connection)
            if connection.host==DATA and not handshake:
                handshake.append(True);approve(False)
        try:
            http.client.HTTPSConnection.connect=revoked_after_handshake
            value,asked,_=went(lambda:collect(last))
            expect('report_revoked_at_real_data_tls_handshake',(value,asked,handshake),(None,[OAUTH,ADMIN,OAUTH],[True]))
        finally:http.client.HTTPSConnection.connect=connect
        approve()
        expect('report_refusals_stored_nothing',reports(),had)
        # Last: the customer's own permission for the source ends while the report is on its way.
        def end():
            with db('connector_revoker') as c:bind(c);c.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account='acct' AND generation=1")
        app=program();google.during[DATA]=end;result,asked,stored=went(read);expect('permission_ended_before_the_receipt',(result.decision is Decision.OK,result.data,asked,stored),(False,None,[OAUTH,ADMIN,OAUTH,DATA],(0,0)))
        result,asked,stored=went(read);expect('permission_ended_asks_nobody',(result.decision is Decision.OK,asked,stored),(False,[],(0,0)))
    # Neither a raw answer nor a token, an address or a key is anywhere in the database, plain or as bytes.
    tables=[t for t,in rows("SELECT quote_ident(schemaname)||'.'||quote_ident(tablename) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')")]
    needles=[x.lower() for word in (MARK,email,'com.fixture.app','PRIVATE KEY') for x in (word,word.encode().hex())]
    found=[(t,n) for t in tables for n in needles if rows('SELECT EXISTS(SELECT 1 FROM '+t+' x WHERE position(%s in lower(x::text))>0)',(n,))[0][0]]
    expect('no_raw_answer_token_or_key_stored',(len(tables)>20,found),(True,[]));expect('old_receipt_still_byte_same',rows(kept)[:1],before)
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'tls':'verified, local','external_calls':0,'live_google_connection':False}))
if __name__=='__main__':main()
