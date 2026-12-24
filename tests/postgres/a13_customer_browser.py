"""Actual HTTPS/Chromium customer reader proof using already seeded 021 PG fixture."""
import os,secrets,ssl,time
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
_COOKIE='__Host-smarton-browser-session'
_PATH='/v1/observations/a13/latest'

def verify_a13_browser(*,factory,database,authority,generations,reader,expected,expect):
    def issue(tenant,subject):
        d=_digest(authority.issue(VerifiedIdentity(tenant,subject,True)))
        b=generations.bootstrap();p=generations.begin(b,0)
        assert generations.commit(b,p.generation,d)==BrowserPointer(p.generation,d)
        return b,d
    binding,digest=issue('Lale','Okur');foreign,_=issue('Çam','Okur');other,_=issue('Lale','Other')
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        app=[];runtime_ref=[]
        def serve(env,start):return app[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding('Lale','Okur')};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-a13',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=database,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,a13_customer_repository=reader)
            def no_exchange(_):raise AssertionError('external provider forbidden')
            app.append(GenerationOIDC(runtime,generations=generations,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-a13','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=database),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:_browser(origin,cert,authority,generations,binding,digest,foreign,other,expected,expect,runtime)
            finally:server.shutdown();thread.join(timeout=5)

def _browser(origin,cert,authority,gen,binding,digest,foreign,other,expected,expect,runtime):
    u=urlsplit(origin);assert u.scheme=='https' and u.hostname=='127.0.0.1' and u.port
    pub=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    pin=b64encode(sha256(pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
    output=Path(os.environ.get('SMARTON_A13_SCREENSHOTS','/tmp/smarton-a13-screens'));output.mkdir(parents=True,exist_ok=True)
    with sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
        def open_page(b,hold=False):
            ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce')
            ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
            ctx.add_cookies([{'name':_COOKIE,'value':b,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
            page=ctx.new_page();page.set_default_timeout(15000)
            # Capture actual TLS response clone in-page before the app may
            # cancel non-2xx bodies or issue subsequent view-tag requests.
            # The original Response object is unchanged; no mocked content.
            page.add_init_script(script='''(() => {
                 const original=globalThis.fetch.bind(globalThis);
                 const state={arm:false,held:false,status:null,release:null,records:[]};
                 Object.defineProperty(globalThis,'a13DelayFixture',{value:state});
                 globalThis.fetch=async(...args)=>{
                   const url=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);
                   const exact=url.origin===location.origin&&url.pathname==='/v1/observations/a13/latest'&&!url.search;
                   const hold=state.arm&&exact;
                   if(hold)state.arm=false;
                   const response=await original(...args);
                   if(exact){
                     let body;try{body=await response.clone().json();}catch{body=null;}
                     state.records.push({status:response.status,body,cacheControl:response.headers.get('cache-control'),viewTag:response.headers.get('x-smarton-session-view')});
                   }
                   if(hold){state.status=response.status;state.held=true;await new Promise(resolve=>state.release=resolve);}
                   return response;
                 };
                })();''')
            result=page.goto(origin+'/customer/',wait_until='domcontentloaded')
            expect('a13_shell_'+str(open_page.n),result.status,200)
            expect('a13_csp_'+str(open_page.n),"script-src 'self'" in (result.headers.get('content-security-policy') or ''),True)
            expect('a13_secure_'+str(open_page.n),page.evaluate('window.isSecureContext'),True)
            expect('a13_cookie_hidden_'+str(open_page.n),page.evaluate('name=>!document.cookie.includes(name)',_COOKIE),True)
            open_page.n+=1
            page.get_by_role('button',name='Strategy',exact=True).click()
            return ctx,page
        open_page.n=0
        def show(page,label='View analysis draft'):
            before=page.evaluate('()=>a13DelayFixture.records.length')
            with page.expect_response(lambda r:urlsplit(r.url).path==_PATH) as r:
                page.get_by_role('button',name=label,exact=True).click()
            page.wait_for_function('n=>a13DelayFixture.records.length>n',arg=before)
            captured=page.evaluate('n=>a13DelayFixture.records[n]',before)
            if captured['status']!=r.value.status:raise AssertionError('A13 original response status mismatch')
            return captured
        def cell(page,k):return page.locator('[data-a13-key="'+k+'"]')
        contexts=[]
        try:
            context,page=open_page(binding,hold=True);contexts.append(context)
            for b in (foreign,other):
                cx,missing=open_page(b);contexts.append(cx)
                actual=show(missing);expect('a13_other_404_'+str(len(contexts)),actual["status"],404)
                expect('a13_other_empty_'+str(len(contexts)),actual["body"],{})
                missing.get_by_text('No verified analysis draft available',exact=True).wait_for()
                expect('a13_other_missing_not_zero_'+str(len(contexts)),cell(missing,'confidence').inner_text(),'Not available')
            actual=show(page);expect('a13_real_projection_http',actual["status"],200)
            expect('a13_exact_projection_body',actual["body"],expected)
            expect('a13_no_store',actual['cacheControl'],'no-store')
            page.get_by_text('Verified analysis draft',exact=True).wait_for()
            expect('a13_pending',cell(page,'review').inner_text(),'Awaiting independent review')
            expect('a13_confidence',cell(page,'confidence').inner_text(),'75%')
            expect('a13_evidence',cell(page,'evidence').inner_text(),'3')
            expect('a13_action',cell(page,'actions').inner_text(),'Prepare attribution evidence')
            expect('a13_no_identifiers',page.locator('.a13-block input,.a13-block select').count(),0)
            expect('a13_queue_admission_preserved',page.get_by_role('button',name='Request strategy draft',exact=True).count(),1)
            page.set_viewport_size({'width':1440,'height':900})
            page.screenshot(path=str(output/'a13-en-1440.png'),animations='disabled',full_page=True)
            page.set_viewport_size({'width':390,'height':844})
            page.get_by_role('button',name='Türkçe',exact=True).click()
            page.get_by_role('button',name='Strateji',exact=True).click()
            page.get_by_role('button',name='Analiz taslağını görüntüle',exact=True).scroll_into_view_if_needed()
            expect('a13_tr_action',cell(page,'actions').inner_text(),'İlişkilendirme kanıtı hazırla')
            expect('a13_mobile_no_horizontal_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
            page.locator('.a13-block').screenshot(path=str(output/'a13-tr-390-card.png'),animations='disabled')
            page.screenshot(path=str(output/'a13-tr-390-full.png'),full_page=True,animations='disabled')
            page.get_by_role('button',name='English',exact=True).click()
            page.set_viewport_size({'width':1440,'height':900})
            # Fixed endpoint forbids caller-selected job/account and non-GET.
            tag=actual['viewTag']
            for name,suffix,opts,want in (('query','?job=foreign',{},400),('header','',{'headers':{'X-SMARTON-Session-View':tag,'X-Job-ID':'foreign'}},400),('method','',{'method':'POST','headers':{'X-SMARTON-Session-View':tag}},405)):
                result=page.evaluate('async ({path,opts})=>{const r=await fetch(path,opts);return r.status}',{'path':_PATH+suffix,'opts':opts})
                expect('a13_http_denial_'+name,result,want)
            page.evaluate('()=>a13DelayFixture.arm=true')
            page.get_by_role('button',name='View analysis draft',exact=True).click()
            page.wait_for_function('()=>a13DelayFixture.held&&typeof a13DelayFixture.release==="function"')
            expect('a13_held_real_body',page.evaluate('()=>a13DelayFixture.status'),200)
            old=gen.read(binding);assert gen.clear(binding,old.generation,digest) is not None
            replacement=_digest(authority.issue(VerifiedIdentity('Çam','Okur',True)))
            cleared=gen.read(binding);new=gen.begin(binding,cleared.generation)
            assert gen.commit(binding,new.generation,replacement)==BrowserPointer(new.generation,replacement)
            page.get_by_role('button',name='Refresh',exact=True).click()
            page.get_by_role('button',name='View analysis draft',exact=True).wait_for()
            page.wait_for_function('()=>!document.querySelector(".a13-block button").disabled')
            current=show(page);expect('a13_rotated_missing',current['status'],404)
            page.evaluate('()=>a13DelayFixture.release()')
            page.wait_for_timeout(300)
            expect('a13_stale_hidden',cell(page,'confidence').inner_text(),'Not available')
            page.get_by_role('button',name='Sign out',exact=True).click()
            page.wait_for_function('()=>document.querySelector(".a13-block button").disabled')
            expect('a13_logout_cleared',cell(page,'confidence').inner_text(),'Not available')
        finally:
            for cx in contexts:cx.close()
            chrome.close()
