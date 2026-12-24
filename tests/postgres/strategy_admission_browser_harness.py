"""Real PG16, HTTPS and Chromium for explicit strategy admission only."""
import sys,os,json,time,secrets,ssl
from pathlib import Path
from base64 import b64encode
from hashlib import sha256
from urllib.parse import urlsplit
from tempfile import TemporaryDirectory
from threading import Thread
from wsgiref.simple_server import make_server
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from session_http_harness import TLSQuiet,pem_files
from profile_019_harness import ConcurrentFixtureServer
from internal.db.migration_authority import migrate
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy

_COOKIE='__Host-smarton-browser-session'
_PATH='/v1/jobs'

def main():
    if pg.HOST!='127.0.0.1' or pg.ADMIN_USER!='smarton_ci' or pg.ADMIN_PASSWORD!='strategy_admission_disposable_test_only':
        raise AssertionError('synthetic fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_strategy_'+r for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def factory(role):return lambda:db(role)
    checks=[]
    def expect(name,value,want):
        if value!=want:raise AssertionError(name)
        checks.append(name)
    with pg.admin_connect(pg.DB) as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    with db('snapshot_seed') as c:
        pg.bind(c,'Lale')
        for subject in ('Other','Revoked','Late'):
            c.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale',%s,'viewer',true)",(subject,))
        for subject in ('Okur','Other','Revoked','Late'):
            c.execute("INSERT INTO snapshot_v1.queue_grant VALUES ('Lale',%s,true,statement_timestamp()+interval '1 hour')",(subject,))
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    gen=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    def issue(tenant,subject):
        token=authority.issue(VerifiedIdentity(tenant,subject,True));d=_digest(token)
        binding=gen.bootstrap();ptr=gen.begin(binding,0)
        assert gen.commit(binding,ptr.generation,d)==BrowserPointer(ptr.generation,d)
        return token,binding,d
    ta,ba,da=issue('Lale','Okur');tb,bb,dbb=issue('Çam','Okur');tc,bc,dc=issue('Lale','Other');td,bd,dd=issue('Lale','Revoked');tl,bl,dl=issue('Lale','Late')
    def counts():
        with pg.admin_connect(pg.DB) as c:return c.execute("SELECT tenant_id,subject,count(*),min(state),max(state) FROM snapshot_v1.queue_job GROUP BY tenant_id,subject ORDER BY 1,2").fetchall()
    expect('initial_no_jobs',counts(),[])
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        app=[]
        def serve(env,start):return app[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding('Lale','Okur')};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-strategy',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier)
            def no_exchange(_):raise AssertionError('provider call forbidden')
            app.append(GenerationOIDC(runtime,generations=gen,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-strategy','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=pg.DB),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:verify_browser(origin,cert,authority,gen,ta,ba,da,bb,bc,bd,bl,dl,counts,db,expect)
            finally:server.shutdown();thread.join(timeout=5)
    expect('exactly_one_per_explicit_admitted_operation',counts(),[('Lale','Late',1,'PLANNED','PLANNED'),('Lale','Okur',1,'PLANNED','PLANNED'),('Lale','Other',1,'PLANNED','PLANNED')])
    with pg.admin_connect(pg.DB) as c:
        for table in ('reservation','production_dispatch','production_usage_receipt','budget_receipt'):
            expect('no_external_spend_or_dispatch_'+table,c.execute('SELECT count(*) FROM snapshot_v1.'+table).fetchone(),(0,))
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'actual_pg16':True,'actual_https':True,'actual_chromium':True,'provider_calls':0,'spend':0}))

def verify_browser(origin,cert,authority,gen,token,binding,digest,denied_binding,unknown_binding,revoked_binding,late_binding,late_digest,counts,db,expect):
    u=urlsplit(origin);assert u.scheme=='https' and u.hostname=='127.0.0.1' and u.port
    key=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    pin=b64encode(sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
    output=Path(os.environ.get('SMARTON_STRATEGY_SCREENSHOTS','/tmp/smarton-strategy-screens'));output.mkdir(parents=True,exist_ok=True)
    with sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
        def open_page(b,loss=False,hold=False):
            ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce')
            ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
            ctx.add_cookies([{'name':_COOKIE,'value':b,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
            page=ctx.new_page();page.set_default_timeout(15000)
            if loss:
                # Actual HTTPS response arrives from server but is lost to
                # the client; no fake response or synthetic admission.
                page.add_init_script(script='''(() => {
                  const original=globalThis.fetch.bind(globalThis);const fixture={writes:0,status:null};
                  Object.defineProperty(globalThis,'strategyLossFixture',{value:fixture});
                  globalThis.fetch=async (...args)=>{
                    const url=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);
                    const response=await original(...args);
                    if(url.origin===location.origin&&url.pathname==='/v1/jobs'&&args[1]?.method==='POST'){
                      fixture.writes++;fixture.status=response.status;
                      throw new Error('synthetic response loss');
                    }
                    return response;
                  };
                })();''')
            if hold:
                page.add_init_script(script='''(() => {
                  const original=globalThis.fetch.bind(globalThis);const fixture={held:false,status:null,release:null};
                  Object.defineProperty(globalThis,'strategyHoldFixture',{value:fixture});
                  globalThis.fetch=async(...args)=>{
                    const url=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);
                    const response=await original(...args);
                    if(url.origin===location.origin&&url.pathname==='/v1/jobs'&&args[1]?.method==='POST'){
                      fixture.status=response.status;fixture.held=true;await new Promise(resolve=>fixture.release=resolve);
                    }
                    return response;
                  };
                })();''')
            resp=page.goto(origin+'/customer/',wait_until='domcontentloaded',timeout=30000)
            expect('strategy_shell_'+str(open_page.n),resp.status,200)
            expect('strategy_secure_'+str(open_page.n),page.evaluate('window.isSecureContext'),True)
            open_page.n+=1
            page.get_by_role('button',name='Strategy',exact=True).click()
            return ctx,page
        open_page.n=0
        def request_button(page):return page.get_by_role('button',name='Request strategy draft',exact=True)
        def status(page):return page.locator('.strategy-block [role=status]').inner_text()
        def submit(page):
            with page.expect_response(lambda r:urlsplit(r.url).path==_PATH and r.request.method=='POST') as response:
                request_button(page).click()
            return response.value
        def get_tag(page):
            return page.evaluate('''async()=>{const r=await fetch('/v1/session/status',{credentials:'same-origin',cache:'no-store'});return (await r.json()).viewTag;}''')
        def client_submit(page,k,tag):
            return page.evaluate('''async ({k,tag})=>{
              const {createCookieSession,createCustomerClient}=await import('/customer/api.mjs');
              const session=createCookieSession({origin:location.origin});await session.getAccount();
              const client=createCustomerClient({origin:location.origin,cookieSession:session});
              return client.requestStrategyDraft(k,tag);
            }''',{'k':k,'tag':tag})
        a,pa=open_page(binding)
        denied,pb=open_page(denied_binding)
        unknown,pc=open_page(unknown_binding,loss=True)
        revoked,pd=open_page(revoked_binding)
        late,pl=open_page(late_binding,hold=True)
        try:
            expect('no_auto_admission_on_open',counts(),[])
            outcome=submit(pa)
            expect('actual_admission_202',outcome.status,202)
            expect('actual_admission_exact_body',outcome.json(),{'status':'QUEUED'})
            body=outcome.request.post_data_json
            expect('only_fixed_admission_payload',set(body),{'kind','request_key'})
            expect('opaque_random_request_key',body['kind']=='strategy_draft' and isinstance(body['request_key'],str) and len(body['request_key'])==48,True)
            pa.get_by_text('Queued only',exact=True).wait_for()
            expect('queued_button_disabled',request_button(pa).is_disabled(),True)
            expect('request_key_not_rendered',pa.get_by_text(body['request_key'],exact=False).count(),0)
            expect('actual_exactly_one_row',counts(),[('Lale','Okur',1,'PLANNED','PLANNED')])
            tag=get_tag(pa)
            expect('actual_same_key_duplicate',client_submit(pa,body['request_key'],tag),{'state':'EXISTING_REQUEST'})
            expect('duplicate_not_new_row',counts(),[('Lale','Okur',1,'PLANNED','PLANNED')])
            # Refresh same view must retain queued state; no auto retry.
            pa.get_by_role('button',name='Refresh',exact=True).click()
            pa.get_by_text('Queued only',exact=True).wait_for()
            expect('refresh_still_disabled',request_button(pa).is_disabled(),True)
            for width,height in ((1440,900),(390,844)):
                pa.set_viewport_size({'width':width,'height':height})
                if width==390:pa.get_by_role('button',name='Strategy',exact=True).click()
                expect('strategy_no_overflow_'+str(width),pa.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                pa.screenshot(path=str(output/('strategy-en-'+str(width)+'.png')),animations='disabled')
            pa.get_by_role('button',name='Türkçe',exact=True).click()
            pa.get_by_role('button',name='Strateji',exact=True).click()
            expect('strategy_tr_queued',status(pa),'Yalnızca kuyruğa alındı')
            pa.screenshot(path=str(output/'strategy-tr-390.png'),animations='disabled')
            # A separate verified viewer without queue grant gets denial.
            expect('actual_denied_403',submit(pb).status,403)
            pb.get_by_text('Request denied',exact=True).wait_for()
            expect('denied_no_new_row',counts(),[('Lale','Okur',1,'PLANNED','PLANNED')])
            with db('snapshot_revoke') as c:
                pg.bind(c,'Lale');c.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE subject='Revoked'")
            expect('actual_revoked_grant_403',submit(pd).status,403)
            pd.get_by_text('Request denied',exact=True).wait_for()
            # Unknown outcome: actual server committed 202, response lost.
            expect('actual_lost_response_committed',submit(pc).status,202)
            pc.get_by_text('Request outcome unknown; do not resubmit',exact=True).wait_for()
            expect('unknown_single_post',pc.evaluate('strategyLossFixture.writes'),1)
            expect('unknown_real_202',pc.evaluate('strategyLossFixture.status'),202)
            expect('unknown_disabled',request_button(pc).is_disabled(),True)
            pc.reload(wait_until='domcontentloaded')
            pc.get_by_role('button',name='Strategy',exact=True).click()
            pc.get_by_text('Request outcome unknown; do not resubmit',exact=True).wait_for()
            expect('reload_remains_held',request_button(pc).is_disabled(),True)
            expect('reload_no_retry',pc.evaluate('strategyLossFixture.writes'),0)
            expect('only_anonymous_hold_persisted',pc.evaluate("sessionStorage.getItem('smarton-strategy-admission-hold')"),'1')
            # Rotate original stable binding, stale view cannot send another
            # request. A direct forged old-tag HTTP request is rejected.
            old=gen.read(binding);assert gen.clear(binding,old.generation,digest) is not None
            tnew=authority.issue(VerifiedIdentity('Çam','Okur',True));dnew=_digest(tnew)
            cleared=gen.read(binding);ptr=gen.begin(binding,cleared.generation)
            assert gen.commit(binding,ptr.generation,dnew)==BrowserPointer(ptr.generation,dnew)
            expect('stale_client_view_no_admission',client_submit(pa,'fixture-stale',tag),{'state':'AUTH_REQUIRED'})
            status_code=pa.evaluate('''async tag=>{const r=await fetch('/v1/jobs',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-SMARTON-CSRF':'1','X-SMARTON-Session-View':tag},body:JSON.stringify({kind:'strategy_draft',request_key:'fixture-stale'})});return r.status;}''',tag)
            expect('actual_stale_view_409',status_code,409)
            pa.get_by_role('button',name='Yenile',exact=True).click()
            pa.get_by_text('İsteğe hazır',exact=True).wait_for()
            expect('verified_new_generation_clears_prior_ui',pa.get_by_text('Yalnızca kuyruğa alındı',exact=True).count(),0)
            # Successful old-generation HTTP 202 is physically held in the
            # browser until a replacement verified identity is displayed.
            started=time.monotonic()
            expect('actual_held_old_admission_202',submit(pl).status,202)
            pl.wait_for_function('() => strategyHoldFixture.held && typeof strategyHoldFixture.release==="function"')
            expect('held_old_real_server_status',pl.evaluate('strategyHoldFixture.status'),202)
            old_late=gen.read(late_binding)
            assert gen.clear(late_binding,old_late.generation,late_digest) is not None
            replacement=authority.issue(VerifiedIdentity('Çam','Okur',True));new_d=_digest(replacement)
            empty=gen.read(late_binding);next_ptr=gen.begin(late_binding,empty.generation)
            assert gen.commit(late_binding,next_ptr.generation,new_d)==BrowserPointer(next_ptr.generation,new_d)
            pl.get_by_role('button',name='Refresh',exact=True).click()
            pl.get_by_text('Ready to request',exact=True).wait_for()
            expect('old_admission_release_before_timeout',time.monotonic()-started<7.5,True)
            pl.evaluate('() => strategyHoldFixture.release()');pl.wait_for_timeout(200)
            expect('old_queued_not_rendered_after_rotation',pl.get_by_text('Queued only',exact=True).count(),0)
            expect('new_view_state_unchanged_after_old_reply',status(pl),'Ready to request')
            # Actual logout clears unknown operation display; no auto-submit.
            with pc.expect_response(lambda r:urlsplit(r.url).path=='/v1/session/logout') as logout:
                pc.get_by_role('button',name='Sign out',exact=True).click()
            expect('actual_logout_200',logout.value.status,200)
            pc.get_by_text('Request unavailable',exact=True).wait_for()
            expect('logout_no_retry',pc.evaluate('strategyLossFixture.writes'),0)
        finally:
            for ctx in (a,denied,unknown,revoked,late):ctx.close()
            chrome.close()

if __name__=='__main__':main()
