"""Actual GM evidence readiness UI using genuine disposable 025 PG fixture."""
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
_PATH='/v1/observations/gm/readiness'

def verify_gm_browser(*,factory,database,authority,generations,reader,partial,missing,transitions,expect,a13_reader=None):
    def issue(tenant,subject):
        d=_digest(authority.issue(VerifiedIdentity(tenant,subject,True)))
        b=generations.bootstrap();p=generations.begin(b,0)
        assert generations.commit(b,p.generation,d)==BrowserPointer(p.generation,d)
        return b,d
    binding,digest=issue('Lale','Okur');late,late_digest=issue('Lale','Okur');foreign,_=issue('Çam','Okur');other,_=issue('Lale','Other')
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        app=[]
        def serve(env,start):return app[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding('Lale','Okur')};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-gm',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=database,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,gm_readiness_repository=reader,a13_customer_repository=a13_reader)
            def no_exchange(_):raise AssertionError('external provider forbidden')
            app.append(GenerationOIDC(runtime,generations=generations,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-gm','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=database),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:_browser(origin,cert,authority,generations,binding,late,late_digest,foreign,other,partial,missing,transitions,expect,runtime)
            finally:server.shutdown();thread.join(timeout=5)

def _browser(origin,cert,authority,gen,binding,late,late_digest,foreign,other,partial,missing,transitions,expect,runtime):
    u=urlsplit(origin);assert u.scheme=='https' and u.hostname=='127.0.0.1' and u.port
    pub=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    pin=b64encode(sha256(pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
    output=Path(os.environ.get('SMARTON_GM_SCREENSHOTS','/tmp/smarton-gm-screens'));output.mkdir(parents=True,exist_ok=True)
    def body(values):return {'kind':'GM_EVIDENCE_READINESS','inputs':values,'allEvidenceReady':all(v=='READY' for v in values.values()),'generationAuthorized':False}
    with sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
        def open_page(b):
            ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce')
            ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
            ctx.add_cookies([{'name':_COOKIE,'value':b,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
            page=ctx.new_page();page.set_default_timeout(15000)
            # Capture only actual TLS response clones; never synthesize body.
            page.add_init_script(script='''(() => {
             const original=globalThis.fetch.bind(globalThis);
             const state={arm:false,held:false,status:null,release:null,records:[]};
             Object.defineProperty(globalThis,'gmDelayFixture',{value:state});
             globalThis.fetch=async(...args)=>{
               const url=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);
               const exact=url.origin===location.origin&&url.pathname==='/v1/observations/gm/readiness'&&!url.search;
               const hold=state.arm&&exact;if(hold)state.arm=false;
               const response=await original(...args);
               if(exact){let body;try{body=await response.clone().json();}catch{body=null;}
                state.records.push({status:response.status,body,cacheControl:response.headers.get('cache-control'),viewTag:response.headers.get('x-smarton-session-view')});}
               if(hold){state.status=response.status;state.held=true;await new Promise(resolve=>state.release=resolve);}
               return response;
             };
            })();''')
            result=page.goto(origin+'/customer/',wait_until='domcontentloaded')
            expect('gm_shell_'+str(open_page.n),result.status,200)
            expect('gm_csp_'+str(open_page.n),"script-src 'self'" in (result.headers.get('content-security-policy') or ''),True)
            expect('gm_secure_'+str(open_page.n),page.evaluate('window.isSecureContext'),True)
            expect('gm_cookie_hidden_'+str(open_page.n),page.evaluate('name=>!document.cookie.includes(name)',_COOKIE),True)
            open_page.n+=1
            page.get_by_role('button',name='Strategy',exact=True).click()
            return ctx,page
        open_page.n=0
        def show(page):
            before=page.evaluate('()=>gmDelayFixture.records.length')
            with page.expect_response(lambda r:urlsplit(r.url).path==_PATH) as r:
                page.get_by_role('button',name='Check GM evidence',exact=True).click()
            page.wait_for_function('n=>gmDelayFixture.records.length>n',arg=before)
            captured=page.evaluate('n=>gmDelayFixture.records[n]',before)
            if captured['status']!=r.value.status:raise AssertionError('GM actual response mismatch')
            return captured
        def cell(page,k):return page.locator('[data-gm-key="'+k+'"]')
        statuses={'READY':'Ready','MISSING':'Missing','EXPIRED':'Expired or no longer authorized'}
        def verify(page,values,name):
            result=show(page);expect('gm_http_'+name,result['status'],200);expect('gm_body_'+name,result['body'],body(values))
            expect('gm_no_store_'+name,result['cacheControl'],'no-store')
            for k,v in values.items():
                cell(page,k).get_by_text(statuses[v],exact=True).wait_for()
                expect('gm_dom_'+name+'_'+k,cell(page,k).inner_text(),statuses[v])
            return result
        contexts=[]
        try:
            cx,page=open_page(binding);contexts.append(cx)
            foreign_ctx,foreign_page=open_page(foreign);contexts.append(foreign_ctx)
            no_ctx,other_page=open_page(other);contexts.append(no_ctx)
            old_ctx,old_page=open_page(late);contexts.append(old_ctx)
            actual=verify(page,partial,'partial')
            verify(foreign_page,missing,'foreign_missing')
            denied=show(other_page);expect('gm_same_tenant_no_queue_403',denied['status'],403)
            expect('gm_same_tenant_empty_denial',denied['body'],{})
            other_page.get_by_text('No verified readiness information available',exact=True).wait_for()
            expect('gm_denied_not_fake_missing',cell(other_page,'versioned_brand_facts').inner_text(),'Not available')
            expect('gm_no_generation_control',page.locator('.gm-readiness button').count(),1)
            expect('gm_queue_admission_preserved',page.get_by_role('button',name='Request strategy draft',exact=True).count(),1)
            expect('gm_a13_existing_view_preserved',page.get_by_role('button',name='View analysis draft',exact=True).count(),1)
            expect('gm_no_generation_authority_label',page.get_by_text('GM generation is not authorized.',exact=False).count(),1)
            page.set_viewport_size({'width':1440,'height':900});page.locator('.gm-readiness').screenshot(path=str(output/'gm-en-1440-card.png'),animations='disabled')
            page.screenshot(path=str(output/'gm-en-1440-full.png'),full_page=True,animations='disabled')
            page.set_viewport_size({'width':390,'height':844});page.get_by_role('button',name='Türkçe',exact=True).click()
            page.get_by_role('button',name='Strateji',exact=True).click()
            page.get_by_role('button',name='GM kanıtlarını kontrol et',exact=True).scroll_into_view_if_needed()
            expect('gm_tr_ready',cell(page,'versioned_brand_facts').inner_text(),'Hazır')
            expect('gm_tr_missing',cell(page,'A01_competitor_profile').inner_text(),'Eksik')
            expect('gm_mobile_no_horizontal_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
            page.locator('.gm-readiness').screenshot(path=str(output/'gm-tr-390-card.png'),animations='disabled')
            page.screenshot(path=str(output/'gm-tr-390-full.png'),full_page=True,animations='disabled')
            page.get_by_role('button',name='English',exact=True).click()
            page.set_viewport_size({'width':1440,'height':900})
            tag=actual['viewTag']
            for name,suffix,opts,want in (('query','?job=foreign',{},400),('header','',{'headers':{'X-SMARTON-Session-View':tag,'X-Job-ID':'foreign'}},400),('method','',{'method':'POST','headers':{'X-SMARTON-Session-View':tag}},405)):
                result=page.evaluate('async ({path,opts})=>{const r=await fetch(path,opts);return r.status}',{'path':_PATH+suffix,'opts':opts})
                expect('gm_http_denial_'+name,result,want)
            old_page.evaluate('()=>gmDelayFixture.arm=true')
            old_page.get_by_role('button',name='Check GM evidence',exact=True).click()
            old_page.wait_for_function('()=>gmDelayFixture.held&&typeof gmDelayFixture.release==="function"')
            expect('gm_held_real_partial_status',old_page.evaluate('()=>gmDelayFixture.status'),200)
            old=gen.read(late);assert gen.clear(late,old.generation,late_digest) is not None
            replacement=_digest(authority.issue(VerifiedIdentity('Çam','Okur',True)))
            cleared=gen.read(late);new=gen.begin(late,cleared.generation)
            assert gen.commit(late,new.generation,replacement)==BrowserPointer(new.generation,replacement)
            old_page.get_by_role('button',name='Refresh',exact=True).click()
            old_page.wait_for_function('()=>!document.querySelector(".gm-readiness button").disabled')
            verify(old_page,missing,'rotated_missing')
            old_page.evaluate('()=>gmDelayFixture.release()')
            old_page.wait_for_timeout(300)
            expect('gm_stale_old_ready_discarded',cell(old_page,'versioned_brand_facts').inner_text(),'Missing')
            for name,change,values in transitions:
                # Trusted fixture operator performs original real SQL revoke;
                # browser only reads current verified statuses after commit.
                change();verify(page,values,name)
                if all(v=='READY' for v in values.values()):
                    expect('gm_all_six_no_generation_control',page.locator('.gm-readiness button').count(),1)
                    expect('gm_all_six_no_generation_authority',page.get_by_text('GM generation is not authorized.',exact=False).count(),1)
                    page.get_by_text('All six evidence categories ready',exact=True).wait_for()
                    page.locator('.gm-readiness').screenshot(path=str(output/'gm-complete-en-1440-card.png'),animations='disabled')
                    page.screenshot(path=str(output/'gm-complete-en-1440-full.png'),full_page=True,animations='disabled')
                    page.set_viewport_size({'width':390,'height':844})
                    page.get_by_role('button',name='Türkçe',exact=True).click()
                    page.get_by_role('button',name='Strateji',exact=True).click()
                    page.get_by_role('button',name='GM kanıtlarını kontrol et',exact=True).scroll_into_view_if_needed()
                    expect('gm_complete_tr_mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                    for k in values:expect('gm_complete_tr_'+k,cell(page,k).inner_text(),'Hazır')
                    page.locator('.gm-readiness').screenshot(path=str(output/'gm-complete-tr-390-card.png'),animations='disabled')
                    page.screenshot(path=str(output/'gm-complete-tr-390-full.png'),full_page=True,animations='disabled')
                    page.get_by_role('button',name='English',exact=True).click()
                    page.set_viewport_size({'width':1440,'height':900})
            page.get_by_role('button',name='Sign out',exact=True).click()
            page.wait_for_function('()=>document.querySelector(".gm-readiness button").disabled')
            expect('gm_logout_clears_status',cell(page,'versioned_brand_facts').inner_text(),'Not available')
        finally:
            for cx in contexts:cx.close()
            chrome.close()
