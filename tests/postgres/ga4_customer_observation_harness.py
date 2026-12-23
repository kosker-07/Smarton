"""Actual synthetic PG16 + local HTTPS GA4 receipt readout, zero provider calls."""
import sys,os,json,time,secrets,ssl,http.client
from pathlib import Path
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from tempfile import TemporaryDirectory
from threading import Thread
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from wsgiref.simple_server import make_server
from cryptography.hazmat.primitives.asymmetric import rsa
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from session_http_harness import TLSQuiet,pem_files
from profile_019_harness import ConcurrentFixtureServer
from internal.db.migration_authority import migrate,MigrationBlocked
from internal.db.profile_migration import migrate_profile,verify_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer,verify_ga4_customer
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.profile_repository import ProfileRepository
from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,_request
from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
from internal.connectors.postgres import PostgresReadBroker
from internal.contracts.service import Context
from internal.recovery.quarantine import RecoveryQuarantine

def main(*,browser_checks=False):
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='ga4_customer_disposable_test_only':
        raise AssertionError('synthetic fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_ga4_'+r for r in CANONICAL})
    passwords={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    ga4pass='fixture_'+secrets.token_hex(24)
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def factory(role):return lambda:db(role)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,value,want):
        if value!=want:raise AssertionError(name)
        checks.append(name)
    def blocked(name,call,reason):
        try:call()
        except MigrationBlocked as e:expect(name,str(e),reason)
        else:raise AssertionError(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    with admin() as c:
        expect('profile019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=passwords)['current'],'019_profile')
        prior=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    pg.ROLES.update(passwords)
    with admin() as c:blocked('missing_role_secret',lambda:migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER),'ga4_customer_secret')
    with admin() as c:
        expect('not_created_on_failure',c.execute("SELECT count(*) FROM pg_roles WHERE rolname='ga4_customer_reader'").fetchone(),(0,))
        c.execute('CREATE ROLE ga4_customer_reader LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS')
    with admin() as c:blocked('no_role_adoption',lambda:migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=ga4pass),'ga4_customer_existing_role')
    with admin() as c:c.execute('DROP ROLE ga4_customer_reader')
    with admin() as c:expect('actual020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=ga4pass)['applied'],['020_ga4_customer'])
    pg.ROLES['ga4_customer_reader']=ga4pass
    with admin() as c:
        expect('prior_history_preserved',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()[:-1],prior)
    with db('snapshot_owner') as c:expect('restricted020_verify',verify_ga4_customer(c,expected_database=pg.DB)['current'],'020_ga4_customer')
    with db('snapshot_owner') as c:blocked('old019_refuses_adoption',lambda:verify_profile(c,expected_database=pg.DB),'profile_verify_history')
    with db('ga4_customer_reader') as c:blocked('reader_cannot_verify',lambda:verify_ga4_customer(c,expected_database=pg.DB),'ga4_customer_verify_role')
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    with db('snapshot_seed') as c:
        pg.bind(c,'Lale');c.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale','Other','viewer',true)")
    a=authority.issue(VerifiedIdentity('Lale','Okur',True));b=authority.issue(VerifiedIdentity('Çam','Okur',True));other=authority.issue(VerifiedIdentity('Lale','Other',True))
    da,dbb,dc=map(_digest,(a,b,other))
    reader=CustomerGA4Repository(factory('ga4_customer_reader'),expected_database=pg.DB)
    expect('restricted_reader_ready',reader.ready(),True)
    expect('no_receipt_not_zero',(reader.latest(da).status,reader.latest(da).body),(404,{}))
    expect('invalid_digest',reader.latest(b'x').status,401)
    expect('unknown_digest',reader.latest(b'x'*32).status,401)
    def bind(c,t,s='Okur'):
        pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(s,))
    def grant(t,g=1,account='acct'):
        with db('connector_seed') as c:
            bind(c,t);c.execute("""INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at)
               VALUES(%s,'Okur','ga4_firebase',%s,'property:read:sessions',%s,floor(extract(epoch FROM clock_timestamp()))+3600)""",(t,account,g))
    def binding(t,g,bg=1):
        result=Binding(MarketingBinding(t,GOOGLE,'acct','111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','UTC','EUR',bg,g),'Okur','fixture')
        with db('ga4_binding_approver') as c:
            bind(c,t);c.execute("""INSERT INTO snapshot_v1.ga4_live_binding
             (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
             VALUES(%s,'Okur','acct',%s,%s,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')""",(t,g,bg,result.inventory.fingerprint))
        return result
    broker=PostgresReadBroker(factory('connector_reader'),factory('connector_audit'),expected_database=pg.DB)
    writer=PostgresObservationWriter(factory('ga4_observation_writer'),expected_database=pg.DB)
    def observation(t,binding,value,marker,when=None):
        ctx=Context(t,'Okur',True,True);g=broker._grant(ctx,t,'Okur',GOOGLE,'acct')
        now=int(time.time()) if when is None else when
        d=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1)).isoformat()
        obs=Observation(binding.inventory.fingerprint,binding.inventory.grant_generation,sha256(_request(binding,d)).digest(),sha256(marker.encode()).digest(),d,now,value)
        expect('actual_observation_'+marker,type(writer(ctx,binding,g,obs)) is bytes,True)
        return {'source':'ga4_firebase','metric':'sessions','day':d,'asOf':now,'sessions':value}
    grant('Lale');grant('Çam')
    la=binding('Lale',1);ca=binding('Çam',1)
    expected_a=observation('Lale',la,7,'lale');expected_b=observation('Çam',ca,0,'cam')
    expect('own_committed_receipt',reader.latest(da).body,expected_a)
    expect('actual_zero_distinguished',reader.latest(dbb).body,expected_b)
    expect('other_subject_hidden',(reader.latest(dc).status,reader.latest(dc).body),(404,{}))
    with db('ga4_customer_reader') as c:
        c.execute("SELECT set_config('smarton.tenant','Çam',true),set_config('smarton.ga4_customer_subject','Okur',true),set_config('smarton.ga4_customer_digest',%s,true)",(dbb.hex(),))
        expect('forged_sql_guc_ignored',c.execute('SELECT * FROM snapshot_v1.read_customer_ga4(%s)',(da,)).fetchone(),(200,expected_a))
    for role,statement,args in (
      ('ga4_customer_reader','SELECT * FROM snapshot_v1.ga4_live_observation',()),
      ('ga4_customer_reader','SELECT * FROM snapshot_v1.ga4_live_binding',()),
      ('ga4_customer_reader','SELECT * FROM snapshot_v1.customer_session',()),
      ('ga4_customer_reader','UPDATE snapshot_v1.ga4_live_observation SET total=0',()),
      ('ga4_customer_reader','SELECT * FROM snapshot_v1.ga4_strategy_projection(NULL,NULL,NULL,NULL,NULL,NULL,NULL)',()),
      ('ga4_strategy_reader','SELECT * FROM snapshot_v1.read_customer_ga4(%s)',(da,))):
        with db(role) as c:
            try:c.execute(statement,args)
            except Exception as exc:expect('actual_acl_'+str(len(checks)),exc.sqlstate,'42501');c.rollback()
            else:raise AssertionError('unexpected_privilege')
    # Actual HTTPS, stable browser cookies and server-issued view tags.
    gen=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    def browser(d):
        bind=gen.bootstrap();pointer=gen.begin(bind,0)
        assert gen.commit(bind,pointer.generation,d)==BrowserPointer(pointer.generation,d)
        return bind
    ba,bb,bc=map(browser,(da,dbb,dc))
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        app=[]
        def serve(env,start):return app[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding('Lale','Okur')};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-ga4',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,profile_repository=ProfileRepository(factory('profile_reader'),expected_database=pg.DB),ga4_customer_repository=reader)
            def no_exchange(_):raise AssertionError('unexpected_provider_call')
            app.append(GenerationOIDC(runtime,generations=gen,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-ga4','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=pg.DB),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start();client_tls=ssl.create_default_context(cafile=cert)
            def req(path,binding=None,tag=None,headers=None,method='GET'):
                h=dict(headers or {})
                if binding:h['Cookie']='__Host-smarton-browser-session='+binding
                if tag:h['X-SMARTON-Session-View']=tag
                c=http.client.HTTPSConnection('127.0.0.1',server.server_port,timeout=10,context=client_tls)
                try:
                    c.request(method,path,headers=h);r=c.getresponse()
                    return r.status,json.loads(r.read()),r.getheader('Cache-Control'),r.getheader('X-SMARTON-Session-View')
                finally:c.close()
            try:
                ta=req('/v1/session/status',ba)[1]['viewTag'];tb=req('/v1/session/status',bb)[1]['viewTag'];tc=req('/v1/session/status',bc)[1]['viewTag']
                path='/v1/observations/ga4/latest'
                expect('actual_https_a',req(path,ba,ta),(200,expected_a,'no-store',ta))
                expect('actual_https_zero_b',req(path,bb,tb),(200,expected_b,'no-store',tb))
                expect('actual_https_other_subject',req(path,bc,tc),(404,{},'no-store',tc))
                expect('actual_https_old_view',req(path,bb,ta)[0],409)
                expect('actual_https_unauthenticated',req(path)[0],401)
                expect('actual_https_query_selector_rejected',req(path+'?account=acct',ba,ta)[0],400)
                expect('actual_https_tenant_spoof',req(path,ba,ta,{'X-Tenant':'Cam'})[0],400)
                expect('actual_https_account_header_denied',req(path,ba,ta,{'X-GA4-Account':'acct'})[0],400)
                expect('actual_https_receipt_header_denied',req(path,ba,ta,{'X-Receipt-Id':'synthetic'})[0],400)
                expect('actual_https_write_denied',req(path,ba,ta,method='POST')[0],405)
                expect('actual_https_no_bearer',req(path,headers={'Authorization':'Bearer '+a})[0],400)
                if browser_checks:
                    from ga4_rendered_browser_harness import verify_ga4_browser
                    verify_ga4_browser(origin=origin,cert=cert,authority=authority,generations=gen,
                                       expected_a=expected_a,expected_b=expected_b,other_binding=bc,expect=expect)

                original=reader.latest
                def replace_generation_after_read(d):
                    result=original(d)
                    old=gen.read(ba)
                    assert old.session_digest==da
                    assert gen.clear(ba,old.generation,da) is not None
                    return result
                with patch.object(reader,'latest',side_effect=replace_generation_after_read):
                    expect('actual_https_late_old_generation_denied',req(path,ba,ta)[0],401)

            finally:server.shutdown();thread.join(timeout=5)
    # Controlled synthetic-row mutation only: prove stale or wrong calendar-day
    # receipts are unavailable, then restore the fixture to its exact prior state.
    with admin() as c:
        c.execute("UPDATE snapshot_v1.ga4_live_observation SET day=day-1 WHERE tenant_id='Lale'")
    expect('wrong_source_local_day_denied',reader.latest(da).status,404)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.ga4_live_observation SET day=day+1 WHERE tenant_id='Lale'")
        c.execute("UPDATE snapshot_v1.ga4_live_observation SET as_of=as_of-259200,day=day-3 WHERE tenant_id='Lale'")
    expect('stale_observation_denied',reader.latest(da).status,404)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.ga4_live_observation SET as_of=as_of+259200,day=day+3 WHERE tenant_id='Lale'")
    expect('fixture_restored_exact_projection',reader.latest(da).body,expected_a)
    # Old receipt must be fenced by a new binding generation even before data.
    la2=binding('Lale',1,2)
    expect('new_binding_fences_old',(reader.latest(da).status,reader.latest(da).body),(404,{}))
    newest=observation('Lale',la2,9,'replacement')
    expect('new_binding_current',reader.latest(da).body,newest)
    observation('Lale',la2,10,'conflicting_latest',newest['asOf'])
    expect('conflicting_latest_unavailable',reader.latest(da).status,404)
    grant('Lale',2)
    expect('new_grant_fences_previous',reader.latest(da).status,404)
    # Actual concurrent revoke holds row lock. Customer read must wait, then
    # observe revoke denial instead of returning the old approved receipt.
    with ThreadPoolExecutor(1) as pool:
        with db('connector_revoker') as lock:
            bind(lock,'Çam')
            expect('actual_grant_revoke_lock',lock.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account='acct' AND generation=1").rowcount,1)
            waiting=pool.submit(reader.latest,dbb)
            end=time.monotonic()+2
            while time.monotonic()<end:
                with pg.admin_connect(pg.DB) as c:
                    if c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='ga4_customer_reader' AND wait_event_type='Lock')").fetchone()[0]:break
                if waiting.done():raise AssertionError('read_did_not_wait_for_grant_revoke')
                time.sleep(.025)
            else:raise AssertionError('grant_revoke_lock_not_observed')
            checks.append('read_waits_for_actual_grant_revoke')
        expect('concurrent_revocation_denies',waiting.result(timeout=8).status,404)
    grant('Çam',2);ca2=binding('Çam',2);zero=observation('Çam',ca2,0,'cam-new')
    expect('replacement_grant_current',reader.latest(dbb).body,zero)
    grant('Çam',account='another')
    expect('ambiguous_accounts_unavailable',reader.latest(dbb).status,404)
    expect('session_revoked',authority.revoke_digest(da),True)
    expect('revocation_fence',reader.latest(da).status,401)
    expect('quarantine',RecoveryQuarantine(factory('recovery_operator'),expected_database=pg.DB).quarantine(),True)
    expect('recovery_fence',reader.latest(dbb).status,401)
    with db('snapshot_owner') as c:expect('restricted020_after_quarantine',verify_ga4_customer(c,expected_database=pg.DB)['current'],'020_ga4_customer')
    with admin() as c:
        expect('only_fixture_writer_created_observation_rows',c.execute("SELECT count(*) FROM snapshot_v1.ga4_live_observation").fetchone(),(5,))
        expect('every_observation_has_committed_ok',c.execute("SELECT count(*) FROM snapshot_v1.ga4_live_observation o JOIN snapshot_v1.ga4_live_ok k USING(tenant_id,subject,receipt_sha256)").fetchone(),(5,))
        expect('read_or_denied_mutation_never_changed_totals',c.execute("SELECT sum(total) FROM snapshot_v1.ga4_live_observation").fetchone()[0],26)
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_postgres':16,'actual_https':True,'actual_chromium':browser_checks,'provider_calls':0}))
if __name__=='__main__':main()
