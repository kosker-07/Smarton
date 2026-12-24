"""Strict real disposable PostgreSQL 16 + HTTPS profile acceptance (synthetic only)."""
from pathlib import Path
import sys,json,time,secrets,ssl,http.client
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from threading import Thread
from wsgiref.simple_server import make_server,WSGIServer
from socketserver import ThreadingMixIn
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import Error
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from session_http_harness import TLSQuiet,pem_files
from internal.db.migration_authority import migrate,_PLAN,MigrationBlocked
from internal.db.profile_migration import migrate_profile,verify_profile
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
from internal.runtime.profile_repository import ProfileRepository

class ConcurrentFixtureServer(ThreadingMixIn,WSGIServer):
    daemon_threads=True
    def get_request(self):
        conn,address=super().get_request()
        conn.settimeout(15)
        return conn,address

def main(*,browser_checks=False):
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_profile_'+r for r in CANONICAL})
    profile_passwords={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    pg.ensure_roles_and_database()
    with pg.admin_connect(pg.DB) as admin:
        assert admin.execute("SELECT current_setting('server_version_num')::int").fetchone()[0]//10000==16
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def factory(role):return lambda:db(role)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    with db('snapshot_owner') as c:
        expect('canonical_018_applied',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    with db('snapshot_seed') as c:
        pg.bind(c,'Lale');c.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale','Other','viewer',true)")
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    ltok=authority.issue(VerifiedIdentity('Lale','Okur',True));ctok=authority.issue(VerifiedIdentity('Çam','Okur',True));otok=authority.issue(VerifiedIdentity('Lale','Other',True))
    l,cam,other=map(_digest,(ltok,ctok,otok));assert all(type(x) is bytes and len(x)==32 for x in (l,cam,other))
    with admin() as c:
        before=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    def blocked(name,call,reason):
        try:call()
        except MigrationBlocked as e:expect(name,str(e),reason)
        else:raise AssertionError(name)
    with db('snapshot_owner') as c:
        blocked('restricted_verify_before_019',lambda:verify_profile(c,expected_database=pg.DB),'profile_verify_history')
    with admin() as c:
        blocked('missing_provision_passwords_denied',lambda:migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER),'profile_provision_secrets')
    with admin() as c:
        blocked('duplicate_provision_passwords_denied',lambda:migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords={r:'x'*32 for r in profile_passwords}),'profile_provision_secrets')
    with admin() as c:
        expect('rejected_no_roles',c.execute("SELECT count(*) FROM pg_roles WHERE rolname IN ('profile_owner','profile_reader','profile_writer','profile_approver')").fetchone(),(0,))
        c.execute('CREATE ROLE profile_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS')
    with admin() as c:
        blocked('existing_role_adoption_denied',lambda:migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=profile_passwords),'profile_existing_roles')
    with admin() as c:
        c.execute('DROP ROLE profile_reader')
        c.execute("CREATE FUNCTION public.profile_fixture_abort() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic rollback injection'; END; $$")
        c.execute("CREATE EVENT TRIGGER profile_fixture_abort ON ddl_command_start WHEN TAG IN ('CREATE SCHEMA') EXECUTE FUNCTION public.profile_fixture_abort()")
    with admin() as c:
        blocked('atomic_provision_forced_failure',lambda:migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=profile_passwords),'profile_migration_transaction')
    with admin() as c:
        expect('atomic_rollback_roles',c.execute("SELECT count(*) FROM pg_roles WHERE rolname IN ('profile_owner','profile_reader','profile_writer','profile_approver')").fetchone(),(0,))
        expect('atomic_rollback_schema',c.execute("SELECT to_regnamespace('profile_v1') IS NULL").fetchone(),(True,))
        expect('atomic_rollback_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),before)
        c.execute('DROP EVENT TRIGGER profile_fixture_abort');c.execute('DROP FUNCTION public.profile_fixture_abort()')
    with admin() as c:
        expect('upgrade_019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=profile_passwords)['applied'],['019_profile'])
    pg.ROLES.update(profile_passwords)
    with admin() as c:
        expect('history_preserved',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()[:-1],before)
    with db('snapshot_owner') as c:expect('restricted_019_verify',verify_profile(c,expected_database=pg.DB)['current'],'019_profile')
    with admin() as c:blocked('admin_cannot_use_restricted_verify',lambda:verify_profile(c,expected_database=pg.DB),'profile_verify_role')
    with db('profile_reader') as c:blocked('profile_reader_cannot_verify_migrations',lambda:verify_profile(c,expected_database=pg.DB),'profile_verify_role')
    with db('snapshot_owner') as c:blocked('old_canonical_cannot_adopt_019',lambda:migrate(c,expected_database=pg.DB),'migration_history')
    expect('prior_session_preserved',authority.verify(ltok) is not None,True)
    repo=ProfileRepository(factory('profile_reader'),writer=factory('profile_writer'),approver=factory('profile_approver'),expected_database=pg.DB)
    reader=ProfileRepository(factory('profile_reader'),expected_database=pg.DB)
    expect('actual_read_role_ready',reader.ready(),True)
    until=int(time.time())+3600
    def approval():return secrets.token_bytes(32)
    def approve(d,k,s,p):
        a=approval();expect('exact_approval_'+s,repo.approve_import(d,a,k,s,p,until,300),True);return a
    la=approve(l,'brand','first',{'name':'Lale Brand'})
    ca=approve(cam,'brand','first',{'name':'Cam Brand'})
    expect('ordinary_viewer_has_no_writer_connection',reader.import_profile(l,la,'brand','first',{'name':'Lale Brand'},until).status,503)
    expect('no_approval_denied',repo.import_profile(l,approval(),'brand','first',{'name':'Lale Brand'},until).status,403)
    expect('foreign_approval_denied',repo.import_profile(l,ca,'brand','first',{'name':'Cam Brand'},until).status,403)
    expect('foreign_subject_approval_denied',repo.import_profile(other,la,'brand','first',{'name':'Lale Brand'},until).status,403)
    expect('approval_payload_change_denied',repo.import_profile(l,la,'brand','first',{'name':'changed'},until).status,403)
    p={'name':'Lale Brand'};res=repo.import_profile(l,la,'brand','first',p,until);expect('real_insert_version1',(res.status,res.body.get('version')),(200,1));p['name']='mutated'
    res=repo.import_profile(cam,ca,'brand','first',{'name':'Cam Brand'},until);expect('second_tenant_version1',(res.status,res.body.get('version')),(200,1))
    expect('idempotent_import',repo.import_profile(l,la,'brand','first',{'name':'Lale Brand'},until).body.get('deduplicated'),True)
    r=reader.read(l,'brand',1);expect('immutable_input',(r.status,r.body.get('payload')),(200,{'name':'Lale Brand'}));r.body['payload']['name']='changed'
    expect('immutable_read',reader.read(l,'brand',1).body.get('payload'),{'name':'Lale Brand'})
    expect('own_tenant_cam',reader.read(cam,'brand',1).body.get('payload'),{'name':'Cam Brand'})
    with db('profile_reader') as c:
        c.execute("SELECT set_config('smarton.tenant','Çam',true),set_config('smarton.profile_tenant','Çam',true),set_config('smarton.profile_session_digest',%s,true)",(cam.hex(),))
        row=c.execute('SELECT * FROM profile_v1.read_profile(%s,%s,%s)',(l,'brand',1)).fetchone()
        expect('caller_guc_cannot_switch',(row[0],row[1]['payload']),(200,{'name':'Lale Brand'}))
    for role,query,args in (
      ('profile_reader','SELECT * FROM profile_v1.profile',()),
      ('profile_writer','SELECT * FROM profile_v1.profile',()),
      ('profile_approver','SELECT * FROM profile_v1.approval',()),
      ('profile_reader','SELECT * FROM snapshot_v1.resolve_profile_session(%s)',(l,)),
      ('profile_reader','SELECT profile_v1.approve_import(%s,%s,%s,%s,%s::jsonb,%s,%s)',(l,approval(),'brand','x','{"name":"x"}',until,300)),
      ('profile_writer','SELECT profile_v1.approve_revoke(%s,%s,%s,%s,%s)',(l,approval(),'brand',1,300)),
      ('profile_reader','SELECT * FROM profile_v1.read_profile(%s,%s,%s,%s)',(l,'Çam','brand',1))):
        with db(role) as c:
            try:c.execute(query,args)
            except Error as e:expect('acl_denied_'+str(len(checks)),e.sqlstate in ('42501','42883'),True);c.rollback()
            else:raise AssertionError('unexpected_privilege')
    for n,payload in enumerate(({'name':{'password':'x'}},{'Password':'x'},{'name':[{'child_name':'x'}]}, {'name':'child Ada, born 2019'}, {'name':'x@example.invalid'},{'name':123},{'primary_color':'not-a-color'},{'logo_ref':'https://x.invalid'})):
        expect('bad_payload_'+str(n),repo.approve_import(l,approval(),'brand','bad'+str(n),payload,until,300),False)
    expect('invalid_age_bounds',repo.approve_import(l,approval(),'product','bad-age',{'age_min':12,'age_max':3},until,300),False)
    a2=approve(l,'brand','second',{'name':'Second Brand'});a3=approve(l,'brand','third',{'name':'Third Brand'})
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(repo.import_profile,l,a,'brand',s,{'name':n},until) for a,s,n in ((a2,'second','Second Brand'),(a3,'third','Third Brand'))]
        receipts=[f.result() for f in futures]
    expect('concurrent_contiguous',sorted((r.status,r.body.get('version')) for r in receipts),[(200,2),(200,3)])
    expect('foreign_version_same_missing',(reader.read(cam,'brand',2).status,reader.read(cam,'brand',2).body),(404,{}))
    expect('nonexistent_version_same',(reader.read(cam,'brand',99).status,reader.read(cam,'brand',99).body),(404,{}))
    dup=approve(l,'brand','first',{'name':'Different'});expect('source_reuse_reject',repo.import_profile(l,dup,'brand','first',{'name':'Different'},until).status,409)
    with admin() as c: old=c.execute("SELECT payload,payload_sha256,version,valid_until FROM profile_v1.profile WHERE tenant_id='Lale' AND kind='brand' AND version=1").fetchone()
    revoke=approval();expect('revoke_unapproved',repo.revoke_profile(l,revoke,'brand',1).status,403)
    expect('revoke_approval',repo.approve_revoke(l,revoke,'brand',1,300),True)
    expect('revoke_other_tenant_denied',repo.revoke_profile(cam,revoke,'brand',1).status,403)
    expect('revoke_accepted',repo.revoke_profile(l,revoke,'brand',1).status,200)
    expect('revoked_indistinguishable_missing',(reader.read(l,'brand',1).status,reader.read(l,'brand',1).body),(404,{}))
    with admin() as c:
        expect('revocation_does_not_mutate_profile',c.execute("SELECT payload,payload_sha256,version,valid_until FROM profile_v1.profile WHERE tenant_id='Lale' AND kind='brand' AND version=1").fetchone(),old)
        expect('separate_revocation_audit',c.execute('SELECT count(*) FROM profile_v1.revocation').fetchone(),(1,))
    expect('latest_lale_highest_version',reader.latest(l,'brand').body.get('version'),3)
    expect('latest_cam_own_version',reader.latest(cam,'brand').body.get('payload'),{'name':'Cam Brand'})
    expect('latest_missing_empty',(reader.latest(cam,'price').status,reader.latest(cam,'price').body),(404,{}))
    for role in ('profile_writer','profile_approver'):
        with db(role) as c:
            try:c.execute('SELECT * FROM profile_v1.read_latest_profile(%s,%s)',(l,'brand'))
            except Error as e:expect('latest_nonreader_'+role,e.sqlstate,'42501');c.rollback()
            else:raise AssertionError('latest_unexpected_privilege')
    with db('profile_reader') as c:
        c.execute("SELECT set_config('smarton.tenant','Çam',true),set_config('smarton.profile_tenant','Çam',true),set_config('smarton.profile_session_digest',%s,true)",(cam.hex(),))
        r=c.execute('SELECT * FROM profile_v1.read_latest_profile(%s,%s)',(l,'brand')).fetchone()
        expect('latest_caller_guc_cannot_switch',(r[0],r[1]['version']),(200,3))
    # Latest revoked must not reveal the older valid version; explicit old history still works.
    for i,amount in ((1,100),(2,200)):
        payload={'price_cents':amount,'currency':'EUR'}
        a=approve(l,'price','price'+str(i),payload)
        expect('latest_price_insert_'+str(i),repo.import_profile(l,a,'price','price'+str(i),payload,until).body.get('version'),i)
    ar=approval();expect('latest_revoke_approval',repo.approve_revoke(l,ar,'price',2,300),True)
    expect('latest_revoke_commit',repo.revoke_profile(l,ar,'price',2).status,200)
    expect('latest_revoked_no_fallback',(reader.latest(l,'price').status,reader.latest(l,'price').body),(404,{}))
    expect('latest_revoked_old_history_still_valid',reader.read(l,'price',1).body.get('version'),1)
    # Expiry is real DB wall clock, not patched time or manual update.
    q={'region':'TR','language':'TR'};a=approve(l,'market','old-market',q)
    expect('latest_market_old',repo.import_profile(l,a,'market','old-market',q,until).body.get('version'),1)
    q2={'region':'GB','language':'EN'};short=int(time.time())+5;a=approval()
    expect('latest_market_new_approve',repo.approve_import(l,a,'market','new-market',q2,short,300),True)
    expect('latest_market_new',repo.import_profile(l,a,'market','new-market',q2,short).body.get('version'),2)
    time.sleep(max(0,short-time.time()+1.1))
    r=reader.latest(l,'market')
    expect('latest_expired_no_fallback',(r.status,r.body),(409,{'status':'UNKNOWN'}))
    expect('latest_expired_old_history_valid',reader.read(l,'market',1).body.get('version'),1)
    gen=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    browser=gen.bootstrap();pointer=gen.begin(browser,0);assert gen.commit(browser,pointer.generation,l)==BrowserPointer(pointer.generation,l)
    browser2=gen.bootstrap();pointer2=gen.begin(browser2,0);assert gen.commit(browser2,pointer2.generation,cam)==BrowserPointer(pointer2.generation,cam)
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        app=[]
        def serve(env,start):return app[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding('Lale','Okur')};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-profile',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,profile_repository=reader)
            def no_exchange(_):raise AssertionError('unexpected external exchange')
            oidc=GenerationOIDC(runtime,generations=gen,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-profile','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=pg.DB),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True)
            app.append(oidc);thread=Thread(target=server.serve_forever,daemon=True);thread.start();client_tls=ssl.create_default_context(cafile=cert)
            def req(path,binding=None,tag=None,extra=None,method='GET'):
                h=dict(extra or {})
                if binding:h['Cookie']='__Host-smarton-browser-session='+binding
                if tag:h['X-SMARTON-Session-View']=tag
                c=http.client.HTTPSConnection('127.0.0.1',server.server_port,timeout=10,context=client_tls)
                try:
                    c.request(method,path,headers=h);r=c.getresponse();assert r.getheader('Cache-Control')=='no-store';return r.status,json.loads(r.read())
                finally:c.close()
            try:
                tag=req('/v1/session/status',browser)[1]['viewTag'];tag2=req('/v1/session/status',browser2)[1]['viewTag']
                path='/v1/profiles/brand/versions/2'
                expect('https_actual_profile',req(path,browser,tag)[0],200)
                expect('https_foreign_version_same_missing',req(path,browser2,tag2),(404,{}))
                expect('https_tag_mismatch',req(path,browser,tag2)[0],409)
                expect('https_spoof',req(path,browser,tag,{'X-Tenant':'Cam'})[0],400)
                expect('https_query_injection',req(path+'?tenant=Cam',browser,tag)[0],400)
                expect('https_bearer_denied',req(path,extra={'Authorization':'Bearer '+ltok})[0],400)
                expect('https_write_denied',req(path,browser,tag,method='POST')[0],405)
                latest='/v1/profiles/brand/latest'
                expect('latest_https_lale',req(latest,browser,tag)[1]['version'],3)
                expect('latest_https_cam',req(latest,browser2,tag2)[1]['payload'],{'name':'Cam Brand'})
                expect('latest_https_revoke',req('/v1/profiles/price/latest',browser,tag),(404,{}))
                expect('latest_https_expiry',req('/v1/profiles/market/latest',browser,tag),(409,{'status':'UNKNOWN'}))
                expect('latest_https_foreign_missing',req('/v1/profiles/price/latest',browser2,tag2),(404,{}))
                expect('latest_https_view_denied',req(latest,browser,tag2)[0],409)
                expect('latest_https_write_denied',req(latest,browser,tag,method='POST')[0],405)
                if browser_checks:
                    from profile_browser_harness import verify_browser
                    verify_browser(origin=origin,cert=cert,browser=browser,browser2=browser2,generations=gen,authority=authority,expect=expect)
            finally:server.shutdown();thread.join(timeout=5)
    with admin() as c:expect('migration_idempotent',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['applied'],[])
    with db('snapshot_owner') as c:expect('restricted_019_verify_after_real_data',verify_profile(c,expected_database=pg.DB)['current'],'019_profile')
    expect('session_revoke',authority.revoke_digest(l),True);expect('revoked_session_denied',reader.read(l,'brand',2).status,401)
    with db('recovery_operator') as c:expect('actual_recovery_quarantine',c.execute('SELECT snapshot_v1.quarantine_restored_database()').fetchone(),(True,))
    expect('quarantine_denied',reader.read(cam,'brand',1).status,401)
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'postgres':16,'actual_https':True,'synthetic_identity':True,'actual_chromium':browser_checks}))

if __name__=='__main__':main()
