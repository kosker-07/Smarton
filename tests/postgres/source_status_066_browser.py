"""Actual HTTPS + Chromium, scoped source cards, no provider exchange."""
import secrets,ssl
from pathlib import Path
from base64 import b64encode
from hashlib import sha256
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit
from wsgiref.simple_server import make_server
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
from session_http_harness import TLSQuiet,pem_files
from profile_019_harness import ConcurrentFixtureServer
from internal.auth.session import VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserPointer
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
COOKIE='__Host-smarton-browser-session'; PATH='/v1/customer/connections/status'
def browser_test(factory,database,authority,generations,ga4,play,apple,eq,rotate,recollect,revoke):
    def issue(t):
        d=_digest(authority.issue(VerifiedIdentity(t,'Okur',True)));b=generations.bootstrap();p=generations.begin(b,0)
        assert generations.commit(b,p.generation,d)==BrowserPointer(p.generation,d)
        return b,d
    own,d=issue('Lale');foreign,_=issue('Çam')
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        app=[]
        with make_server('127.0.0.1',0,lambda e,s:app[0](e,s),server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding('Lale','Okur')};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            ver=OIDCIdentityVerifier(issuer=issuer,audience='fixture-gm',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=database,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=ver,ga4_customer_repository=ga4,play_country_status_repository=play,apple_customer_repository=apple)
            def blocked(_):raise AssertionError('external provider forbidden')
            app.append(GenerationOIDC(runtime,generations=generations,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-gm','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=database),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=blocked,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                pub=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key();pin=b64encode(sha256(pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
                with sync_playwright() as pw:
                    chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
                    contexts=[]
                    def open_page(b):
                        ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce');contexts.append(ctx)
                        ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
                        ctx.add_cookies([{'name':COOKIE,'value':b,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
                        page=ctx.new_page();page.set_default_timeout(15000)
                        page.add_init_script(script="""(()=>{let base=fetch.bind(globalThis);globalThis.sourceFixture={records:[]};globalThis.fetch=async(...args)=>{let u=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);let r=await base(...args);if(u.pathname==='/v1/customer/connections/status'){sourceFixture.records.push({status:r.status,body:await r.clone().json(),tag:r.headers.get('x-smarton-session-view'),cache:r.headers.get('cache-control')});}return r;};})();""")
                        eq('actual_shell',page.goto(origin+'/customer/',wait_until='domcontentloaded').status,200)
                        page.get_by_role('button',name='Connections',exact=True).click();page.get_by_role('button',name='Check source status',exact=True).wait_for()
                        eq('no_automatic_source_request',page.evaluate('sourceFixture.records.length'),0)
                        return page
                    def read(page,tr=False):
                        n=page.evaluate('sourceFixture.records.length')
                        with page.expect_response(lambda r:urlsplit(r.url).path==PATH):page.get_by_role('button',name='Kaynak durumunu kontrol et' if tr else 'Check source status',exact=True).click()
                        page.wait_for_function('n=>sourceFixture.records.length>n',arg=n)
                        return page.evaluate('n=>sourceFixture.records[n]',n)
                    page=open_page(own);other=open_page(foreign)
                    r=read(page);eq('status_http',r['status'],200);eq('no_store',r['cache'],'no-store')
                    eq('status_only_shape',set(r['body']),{'sources','readOnly','providerRequestMade'})
                    eq('no_provider_request',r['body']['providerRequestMade'],False)
                    page.locator('[data-source-key="google_play"] dd').get_by_text('Current observation',exact=True).wait_for()
                    page.locator('[data-source-key="meta"] dd').get_by_text('Not verified',exact=True).wait_for()
                    page.locator('[data-source-key="app_store"] dd').get_by_text('Not verified',exact=True).wait_for()
                    page.locator('[data-source-key="apple_ads"] dd').get_by_text('Current observation',exact=True).wait_for()
                    page.locator('[data-source-key="ga4"] dd').get_by_text('Current observation',exact=True).wait_for()
                    eq('four_observed_no_projection_collapse',{k for k,v in r['body']['sources'].items() if v['state']=='OBSERVED'},{'ga4','firebase','google_play','apple_ads'})
                    eq('status_rows_only',{tuple(sorted(v)) for v in r['body']['sources'].values()},{('asOf','state')})
                    eq('no_apple_raw_account_or_counts',any(x in str(r['body']) for x in ('appleacct','fixture-ref','campaign','taps','receipt')),False)
                    rb=read(other);eq('foreign_all_unknown',{v['state'] for v in rb['body']['sources'].values()},{'NOT_VERIFIED'})
                    for width in (320,390,1440):
                        page.set_viewport_size({'width':width,'height':844});page.get_by_role('button',name='Türkçe',exact=True).click()
                        page.get_by_role('button',name='Bağlantılar',exact=True).click();read(page,True)
                        page.locator('[data-source-key="ga4"] dd').get_by_text('Güncel gözlem',exact=True).wait_for()
                        page.locator('[data-source-key="apple_ads"] dd').get_by_text('Güncel gözlem',exact=True).wait_for()
                        page.locator('[data-source-key="app_store"] dd').get_by_text('Doğrulanmadı',exact=True).wait_for()
                        eq('tr_apple_current_'+str(width),page.locator('[data-source-key="apple_ads"] dd').inner_text(),'Güncel gözlem')
                        eq('no_overflow_'+str(width),page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                    # Mutate only the disposable Apple binding while the actual
                    # same browser stays authenticated; all other observations persist.
                    rotate();rotated=read(page,True)
                    eq('rotation_apple_unknown',rotated['body']['sources']['apple_ads'],{'state':'NOT_VERIFIED','asOf':None})
                    page.locator('[data-source-key="apple_ads"] dd').get_by_text('Doğrulanmadı',exact=True).wait_for()
                    page.locator('[data-source-key="google_play"] dd').get_by_text('Güncel gözlem',exact=True).wait_for()
                    recollect();fresh=read(page,True)
                    eq('new_binding_apple_current',fresh['body']['sources']['apple_ads']['state'],'OBSERVED')
                    page.locator('[data-source-key="apple_ads"] dd').get_by_text('Güncel gözlem',exact=True).wait_for()
                    revoke();revoked=read(page,True)
                    eq('revocation_apple_unknown',revoked['body']['sources']['apple_ads'],{'state':'NOT_VERIFIED','asOf':None})
                    page.locator('[data-source-key="apple_ads"] dd').get_by_text('Doğrulanmadı',exact=True).wait_for()
                    eq('other_three_remain', {k for k,v in revoked['body']['sources'].items() if v['state']=='OBSERVED'},{'ga4','firebase','google_play'})
                    tag=revoked['tag']
                    for suffix,opts,want in [('?account=foreign',{},400),('',{'headers':{'X-SMARTON-Session-View':tag,'X-Account':'foreign'}},400),('',{'method':'POST','headers':{'X-SMARTON-Session-View':tag}},405)]:
                        result=page.evaluate('async ({path,opts})=>(await fetch(path,opts)).status',{'path':PATH+suffix,'opts':dict(opts,headers=opts.get('headers',{'X-SMARTON-Session-View':tag}))});eq('arbitrary_selector_or_write_denied',result,want)
                    page.get_by_role('button',name='English',exact=True).click();page.get_by_role('button',name='Sign out',exact=True).click()
                    page.wait_for_function('()=>!document.querySelector("[data-source-key=google_play] dd")||document.querySelector("[data-source-key=google_play] dd").textContent!=="Current observation"')
                    eq('logout_no_observed',page.get_by_text('Current observation',exact=True).count(),0)
                    for ctx in contexts:ctx.close()
                    chrome.close()
            finally:server.shutdown();thread.join(timeout=5)
