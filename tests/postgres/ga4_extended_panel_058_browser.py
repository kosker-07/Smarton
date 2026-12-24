"""Actual GA4 extended customer read-only UI using disposable 046 PG receipt."""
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
_PATH='/v1/observations/ga4/reports/'

def verify_browser(*,factory,database,authority,generations,reader,old_reader,gm_reader,a13_reader,status_reader,expect):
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
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=database,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,ga4_customer_repository=old_reader,ga4_extended_repository=reader,gm_readiness_repository=gm_reader,a13_customer_repository=a13_reader,gm_final_status_repository=status_reader)
            def no_exchange(_):raise AssertionError('external provider forbidden')
            app.append(GenerationOIDC(runtime,generations=generations,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-gm','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=database),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:_browser(origin,cert,authority,generations,binding,late,late_digest,foreign,other,expect,runtime)
            finally:server.shutdown();thread.join(timeout=5)

def _browser(origin,cert,authority,gen,binding,late,late_digest,foreign,other,expect,runtime):
    u=urlsplit(origin);assert u.scheme=='https' and u.hostname=='127.0.0.1' and u.port
    pub=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    pin=b64encode(sha256(pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
    output=Path(os.environ.get('SMARTON_GA4_EXT_SCREENSHOTS','/tmp/smarton-ga4-ext'));output.mkdir(parents=True,exist_ok=True)
    with sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin]);contexts=[]
        def open_page(b):
            ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce');contexts.append(ctx)
            ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
            ctx.add_cookies([{'name':_COOKIE,'value':b,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
            page=ctx.new_page();page.set_default_timeout(15000)
            page.add_init_script(script='''(() => {const base=globalThis.fetch.bind(globalThis);const state={arm:false,held:false,release:null,records:[],a13:null};Object.defineProperty(globalThis,'extFixture',{value:state});globalThis.fetch=async(...args)=>{const url=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);const exact=url.origin===location.origin&&url.pathname.startsWith('/v1/observations/ga4/reports/')&&!url.search;const hold=state.arm&&exact;if(hold)state.arm=false;const res=await base(...args);if(url.origin===location.origin&&url.pathname==='/v1/observations/a13/latest'&&!url.search){state.a13={status:res.status,body:await res.clone().json()};}if(exact){state.records.push({status:res.status,body:await res.clone().json(),cache:res.headers.get('cache-control'),tag:res.headers.get('x-smarton-session-view')});if(hold){state.held=true;await new Promise(r=>state.release=r);}}return res;};})();''')
            result=page.goto(origin+'/customer/',wait_until='domcontentloaded');expect('shell_'+str(len(contexts)),result.status,200)
            expect('secure_'+str(len(contexts)),page.evaluate('window.isSecureContext'),True)
            page.get_by_role('button',name='Reports',exact=True).click();page.get_by_role('button',name='View report',exact=True).wait_for();return page
        def show(page,kind,lang='en'):
            page.locator('[data-ga4-report="'+kind+'"]').click()
            before=page.evaluate('()=>extFixture.records.length')
            with page.expect_response(lambda r:urlsplit(r.url).path==_PATH+kind) as r:page.get_by_role('button',name='Raporu görüntüle' if lang=='tr' else 'View report',exact=True).click()
            page.wait_for_function('n=>extFixture.records.length>n',arg=before)
            reply=page.evaluate('n=>extFixture.records[n]',before);expect('actual_response_'+str(before)+'_'+kind,reply['status'],r.value.status);return reply
        def metric(page,period,group,kind):return page.locator('[data-ga4-period="'+period+'"] [data-ga4-group="'+group+'"] [data-ga4-metric="'+kind+'"]')
        try:
            page=open_page(binding);foreign_page=open_page(foreign);other_page=open_page(other);old_page=open_page(late)
            expect('no_automatic_report_fetch',page.evaluate('extFixture.records.length'),0)
            # Same current HTTPS browser, same source DB: strict GM readiness plus canonical latest-only A13 behavior.
            page.get_by_role('button',name='Strategy',exact=True).click()
            with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/observations/gm/readiness') as gm:page.get_by_role('button',name='Check GM evidence',exact=True).click()
            expect('053_browser_GM_readiness_status',gm.value.status,200);body=gm.value.json();expect('053_browser_exact_six_ready',set(body['inputs'].values()),{'READY'});expect('053_browser_GM_never_authorizes_generation',body['generationAuthorized'],False)
            with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/customer/strategy/final-status') as final:page.get_by_role('button',name='Check final status',exact=True).click()
            expect('058_browser_same_runtime_final_status_200',final.value.status,200)
            expect('058_browser_same_runtime_accepted_current',final.value.json(),{'kind':'GM_FINAL_STATUS','state':'ACCEPTED_CURRENT','generationAuthorized':False,'executionAuthorized':False})
            page.locator('[data-gm-final-status]').get_by_text('Independently accepted draft; source approvals current.',exact=True).wait_for()
            with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/observations/a13/latest') as a13:page.get_by_role('button',name='View analysis draft',exact=True).click()
            expect('053_browser_A13_superseded_latest_no_stale_fallback',a13.value.status,404);page.wait_for_function('()=>extFixture.a13!==null');a13_actual=page.evaluate('()=>extFixture.a13');expect('053_browser_A13_denial_actual_clone',a13_actual['status'],404);expect('053_browser_A13_denial_empty',a13_actual['body'],{});page.get_by_text('No verified analysis draft available',exact=True).wait_for()
            page.get_by_role('button',name='Reports',exact=True).click()

            with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/observations/ga4/latest') as r:page.get_by_role('button',name='View observation',exact=True).click()
            expect('existing_sessions_http',r.value.status,200);page.locator('[data-ga4-key="sessions"] dd').get_by_text('7',exact=True).wait_for()
            ov=show(page,'overview');expect('overview_status',ov['status'],200);expect('overview_no_store',ov['cache'],'no-store')
            metric(page,'current','all','keyEventsMicros').get_by_text('4.125',exact=True).wait_for();expect('overview_sessions',metric(page,'previous','all','sessions').inner_text(),'25')
            chan=show(page,'channels');expect('channel_status',chan['status'],200);metric(page,'current','Organic Search','activeUsers').get_by_text('21',exact=True).wait_for()
            daily=show(page,'daily');expect('daily_status',daily['status'],200);page.locator('[data-ga4-period="current"] [data-ga4-group]').first.wait_for();expect('daily_exact_seven',page.locator('[data-ga4-period="current"] [data-ga4-group]').count(),7)
            page.set_viewport_size({'width':1440,'height':900});page.locator('.ga4-ext-block').screenshot(path=str(output/'ga4-ext-en-1440.png'),animations='disabled')
            for width in (390,320):
                page.set_viewport_size({'width':width,'height':844});page.get_by_role('button',name='Türkçe',exact=True).click();page.get_by_role('button',name='Raporlar',exact=True).click();v=show(page,'overview','tr');expect('tr_http_'+str(width),v['status'],200);metric(page,'current','all','keyEventsMicros').get_by_text('4,125',exact=True).wait_for();expect('tr_no_overflow_'+str(width),page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True);expect('tr_full_card_metric_area_'+str(width),page.locator('.ga4-ext-card').first.evaluate("e=>getComputedStyle(e).display==='block'&&e.querySelector('.ga4-ext-metrics').getBoundingClientRect().width>e.getBoundingClientRect().width*.75"),True);expect('tr_unbroken_exact_number_'+str(width),metric(page,'current','all','keyEventsMicros').evaluate("e=>e.getBoundingClientRect().height<=parseFloat(getComputedStyle(e).lineHeight)*1.2&&e.scrollWidth<=e.clientWidth"),True);page.locator('.ga4-ext-block').screenshot(path=str(output/f'ga4-ext-tr-{width}.png'),animations='disabled')
            page.get_by_role('button',name='English',exact=True).click();page.set_viewport_size({'width':1440,'height':900})
            for p2 in (foreign_page,other_page):
                reply=show(p2,'overview');expect('foreign_or_other_denied',reply['status'],404);expect('empty_denial',reply['body'],{});p2.get_by_text('No approved report available',exact=True).wait_for();expect('no_fake_rows',p2.locator('[data-ga4-group]').count(),0)
            # Actual service unavailable path, no fabricated values; restore adapter afterwards.
            saved=runtime._ga4_extended;runtime._ga4_extended=None
            try:
                reply=show(page,'overview');expect('missing_service_503',reply['status'],503);page.get_by_text('No approved report available',exact=True).wait_for();expect('error_cleared_rows',page.locator('[data-ga4-group]').count(),0)
            finally:runtime._ga4_extended=saved
            old_page.evaluate('extFixture.arm=true');old_page.get_by_role('button',name='View report',exact=True).click();old_page.wait_for_function('()=>extFixture.held&&typeof extFixture.release==="function"');old=gen.read(late);assert gen.clear(late,old.generation,late_digest) is not None
            replacement=_digest(authority.issue(VerifiedIdentity('Çam','Okur',True)));cleared=gen.read(late);new=gen.begin(late,cleared.generation);assert gen.commit(late,new.generation,replacement)==BrowserPointer(new.generation,replacement)
            old_page.get_by_role('button',name='Refresh',exact=True).click();old_page.wait_for_function('()=>!document.querySelector(".ga4-ext-block .queue-heading button").disabled');expect('rotated_read_denied',show(old_page,'overview')['status'],404);old_page.evaluate('extFixture.release()');old_page.wait_for_timeout(300);expect('stale_response_no_rows',old_page.locator('[data-ga4-group]').count(),0)
            tag=show(page,'overview')['tag']
            for suffix,opts,want in [('?account=foreign',{},400),('',{'headers':{'X-SMARTON-Session-View':tag,'X-Account':'foreign'}},400),('',{'method':'POST','headers':{'X-SMARTON-Session-View':tag}},405)]:
                status=page.evaluate('async ({path,opts})=>(await fetch(path,opts)).status',{'path':_PATH+'overview'+suffix,'opts':opts});expect('no_arbitrary_scope_or_write',status,want)
            page.get_by_role('button',name='Sign out',exact=True).click();page.wait_for_function('()=>!document.querySelector("[data-ga4-group]")');expect('logout_clears',page.locator('[data-ga4-group]').count(),0)
        finally:
            for cx in contexts:cx.close()
            chrome.close()
