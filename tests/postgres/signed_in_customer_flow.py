"""The whole signed-in customer visit in a real browser, once in Turkish and once in English.

Real: the branded customer origin with its customer-only boundary, HTTPS, PostgreSQL sessions,
the authorization code flow with PKCE and signed tokens, the unchanged token exchange, the GA4
receipt and the independently accepted strategy draft of this fixture.
Not real: the identity provider (a test server of this file, no person behind it), the mTLS
gateway in front of the boundary (its result is set here), and every customer.
Both names point to this machine only; the browser can reach nothing else.
"""
import base64,html,json,os,secrets,ssl,time
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qsl,urlencode,urlsplit
import subprocess
from wsgiref.simple_server import make_server
import jwt
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
from session_http_harness import TLSQuiet
from profile_019_harness import ConcurrentFixtureServer
from internal.auth.browser_generation import BrowserGenerations
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories,_ASSETS
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.public_oidc import GenerationOIDC,PinnedTokenExchange,ProviderPolicy
from internal.runtime.railway_mtls_customer import CustomerReadOnlyBoundary

HOST='smarton.4you-tech.com';ORIGIN='https://'+HOST;IDP='fixture-idp.example.invalid';ISSUER='https://'+IDP
CLIENT='fixture-customer-panel';ACR='fixture:mfa';AT={HOST:'127.41.7.3',IDP:'127.41.7.2'}
VIEWS=('overview','strategy','agents','competitors','creative','connections','profiles','budget','reports','audit')
TEXT={'tr':dict(pick='Türkçe',sign_in='Giriş yap',sign_out='Çıkış yap',verified='Doğrulanmış oturum',ga4='Gözlemi görüntüle',ga4_none='Doğrulanmış gözlem kullanılamıyor',draft='Onaylı taslağı oku',draft_none='Güncel onaylı strateji içeriği bulunmuyor.',
        views=('Genel bakış','Strateji','Ajanlar ve faaliyetler','Rakip analizi','İçerik stüdyosu','Bağlantılar','Pazarlama profilleri','Maliyetler ve bütçeler','Raporlar','Denetim ve istisnalar')),
      'en':dict(pick='English',sign_in='Sign in',sign_out='Sign out',verified='Verified session',ga4='View observation',ga4_none='No verified observation available',draft='Read approved draft',draft_none=None,
        views=('Overview','Strategy','Agents and activity','Competitor insights','Creative studio','Connections','Marketing profiles','Costs and budgets','Reports','Audit and exceptions'))}

# Every private answer the customer address lets through, and the panel's own reads it does not.
PRIVATE=('/v1/customer/connections/status','/v1/customer/strategy/final-status','/v1/customer/strategy/approved-draft','/v1/observations/gm/readiness','/v1/observations/a13/latest','/v1/observations/ga4/latest',
    '/v1/observations/ga4/reports/overview','/v1/observations/ga4/reports/channels','/v1/observations/ga4/reports/daily',*('/v1/profiles/'+k+'/latest' for k in ('product','brand','market','price','goal')))
NOT_LET_THROUGH=('/v1/jobs/status','/v1/budgets/operating/2026-12-01/USD','/v1/snapshots/x/versions/1')
class TestIdentityProvider:
    """A separate site: it asks who signs in, and gives one code for one exact token request."""
    def __init__(self,secret):
        self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048);self.secret=secret;self.codes={};self.visits=[];self.exchanges=[]
    def token(self,ask,who):
        now=int(time.time());mfa=who!='no-mfa'
        return jwt.encode({'iss':ISSUER,'sub':who,'aud':CLIENT,'exp':now+120,'iat':now-1,'auth_time':now-2,'nonce':ask['nonce'],'acr':ACR if mfa else 'fixture:password','amr':['pwd','mfa'] if mfa else ['pwd']},self.key,algorithm='RS256',headers={'kid':'k1'})
    def __call__(self,env,start):
        path,method=env['PATH_INFO'],env['REQUEST_METHOD'];form=dict(parse_qsl(env['wsgi.input'].read(int(env.get('CONTENT_LENGTH') or 0)).decode())) if method=='POST' else {}
        def say(status,body=b'',kind='text/html; charset=utf-8',*more):start(status,[('Content-Type',kind),('Content-Length',str(len(body))),('Cache-Control','no-store'),*more]);return [body]
        if (method,path)==('GET','/authorize'):
            ask=dict(parse_qsl(env['QUERY_STRING'],strict_parsing=True))
            good=(ask.get('response_type'),ask.get('client_id'),ask.get('redirect_uri'),ask.get('code_challenge_method'),ask.get('scope'),ask.get('prompt'),ask.get('acr_values'))==('code',CLIENT,ORIGIN+'/oidc/callback','S256','openid','login',ACR) and all(ask.get(k) for k in ('state','nonce','code_challenge'))
            self.visits.append((good,'__Host-smarton' in env.get('HTTP_COOKIE','')))
            if not good:return say('400 Bad Request')
            ticket=secrets.token_urlsafe(24);self.codes[ticket]=ask
            return say('200 OK',('<!doctype html><title>Test sign-in</title><h1>Test identity provider, no real person</h1><form method="post" action="/approve"><input type="hidden" name="ticket" value="'+html.escape(ticket)+'">'+''.join('<button name="who" value="'+w+'">'+w+'</button>' for w in ('customer','other-tenant','stranger','no-mfa'))+'</form>').encode())
        if (method,path)==('POST','/approve') and form.get('ticket') in self.codes:
            ask=self.codes.pop(form['ticket']);code=secrets.token_urlsafe(24);self.codes[code]=(ask,form['who'])
            return say('303 See Other',b'','text/plain',('Location',ask['redirect_uri']+'?'+urlencode({'code':code,'state':ask['state']})))
        if (method,path)==('POST','/token'):
            found=self.codes.pop(form.get('code'),None)
            good=type(found) is tuple and form.get('grant_type')=='authorization_code' and form.get('client_id')==CLIENT and secrets.compare_digest(form.get('client_secret',''),self.secret) and form.get('redirect_uri')==ORIGIN+'/oidc/callback' and base64.urlsafe_b64encode(sha256(form.get('code_verifier','').encode()).digest()).rstrip(b'=').decode()==found[0]['code_challenge']
            self.exchanges.append(good)
            return say('200 OK',json.dumps({'id_token':self.token(*found),'token_type':'Bearer'}).encode(),'application/json') if good else say('400 Bad Request',b'{}','application/json')
        return say('404 Not Found')

@contextmanager
def served(name,app,cert,key):
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
    for left in range(20,-1,-1):
        # Once a run found this port taken; who holds it is printed, and the start waits a little.
        try:server=make_server(AT[name],443,app,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet);break
        except OSError:
            if left in (20,0):print('STAT port taken',name,subprocess.run('sudo ss -tanp | grep :443; grep -i :01BB /proc/net/tcp /proc/net/tcp6',shell=True,text=True,capture_output=True).stdout[-1500:],flush=True)
            if not left:raise
            time.sleep(.5)
    with server:
        server.socket=tls.wrap_socket(server.socket,server_side=True);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield
        finally:server.shutdown();thread.join(timeout=5)

def run(shared,*,database,status_repository,draft_repository,draft):
    factory,tenant,subject=(shared[k] for k in ('factory','tenant','subject'));checks=[];cert,key=(os.environ[k] for k in ('GM_PROVIDER_CERT','GM_PROVIDER_KEY'))
    def expect(name,actual,wanted):
        if actual!=wanted:raise AssertionError('signed-in flow: '+name+': '+repr(actual)[:300])
        checks.append(name)
    secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret);keys={'k1':idp.key.public_key()};mfa=frozenset({ACR})
    bindings={'customer':SubjectBinding(tenant,subject),'other-tenant':SubjectBinding('Çam',subject),'no-mfa':SubjectBinding(tenant,subject)}
    policy=ProviderPolicy(ISSUER,ISSUER+'/authorize',ISSUER+'/token',ISSUER+'/jwks',CLIENT,'fixture',keys,bindings,mfa)
    ga4=CustomerGA4Repository(factory('ga4_customer_reader'),expected_database=database);expect('ga4_reader_ready',ga4.ready(),True)
    challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=database);generations=BrowserGenerations(factory('browser_session_runtime'),expected_database=database)
    runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=database,allowed_origin=ORIGIN,identity_provider_ready=lambda:challenges.ready() and generations.ready(),
        oidc_verifier=OIDCIdentityVerifier(issuer=ISSUER,audience=CLIENT,keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False),ga4_customer_repository=ga4,gm_final_status_repository=status_repository,gm_customer_draft_repository=draft_repository)
    boundary=CustomerReadOnlyBoundary(GenerationOIDC(runtime,policy=policy,challenges=challenges,generations=generations,cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=PinnedTokenExchange(policy,client_secret=secret),enabled=lambda:True),ORIGIN,_ASSETS)
    def gateway(env,start):env['smarton.gateway.peer_verified']=True;return boundary(env,start)
    pin=base64.b64encode(sha256(x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    with served(HOST,gateway,cert,key),served(IDP,idp,cert,key),sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin,'--host-resolver-rules='+','.join('MAP '+n+' '+a for n,a in AT.items())+',MAP * ~NOTFOUND'])
        try:
            for lang in ('tr','en'):visit(chrome,lang,TEXT[lang],idp,ga4,draft,expect)
        finally:chrome.close()
    expect('every_authorization_exact_and_without_customer_cookies',set(idp.visits),{(True,False)});expect('every_code_exchanged_once',(len(idp.exchanges),set(idp.exchanges)),(len(idp.visits),{True}))
    print(json.dumps({'signed_in_customer_flow':len(checks),'languages':['tr','en'],'identity':'test provider, not a real customer identity','failed':0,'checks':checks}),flush=True)

def visit(chrome,lang,text,idp,ga4,draft,expect):
    context=chrome.new_context(service_workers='block',locale='tr-TR' if lang=='tr' else 'en-GB',reduced_motion='reduce',viewport={'width':1440,'height':900});page=context.new_page();page.set_default_timeout(15000)
    ok=lambda name,actual,wanted=True:expect(lang+'_'+name,actual,wanted)
    button=lambda name:page.get_by_role('button',name=name,exact=True)
    fetch=lambda path,method='GET':page.evaluate("async ([path,method])=>{const s=await fetch('/v1/session/status').then(r=>r.json()).catch(()=>({}));const r=await fetch(path,{method,redirect:'manual',headers:s.viewTag?{'x-smarton-session-view':s.viewTag}:{}});return [r.status,await r.text()]}",[path,method])
    def shot(name):
        target=os.getenv('SMARTON_SIGNED_IN_SCREENSHOTS')
        if target:Path(target).mkdir(parents=True,exist_ok=True);page.screenshot(path=str(Path(target)/('signed-in-'+lang+'-'+name+'.png')),full_page=True)
    def signed_out(name):
        button(text['sign_in']).wait_for();ok(name+'_no_session',fetch('/v1/session/status')[0],401)
        ok(name+'_no_private_data',{x:fetch(x)[0] for x in PRIVATE},{x:401 for x in PRIVATE})
    def sign_in(who):
        button(text['sign_in']).click();page.wait_for_url(ISSUER+'/authorize?**');ok(who+'_sees_the_other_site',page.get_by_role('heading',level=1).inner_text(),'Test identity provider, no real person')
        with page.expect_navigation(url=lambda u:u.startswith(ORIGIN+'/')):button(who).click()
    def open_view(name):button(text['views'][VIEWS.index(name)]).click()
    def read(label,path):
        with page.expect_response(lambda r:urlsplit(r.url).path==path) as event:button(label).click()
        return event.value.status
    try:
        page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');button(text['pick']).click();ok('page_language',page.evaluate('document.documentElement.lang'),lang);signed_out('before')
        # A stranger and a sign-in without the second factor come back without a session.
        for who in ('stranger','no-mfa'):
            sign_in(who);ok(who+'_refused',urlsplit(page.url).path,'/oidc/callback');page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');signed_out(who)
        sign_in('customer');button(text['sign_out']).wait_for();ok('back_on_the_panel',page.url,ORIGIN+'/customer/');ok('language_kept',page.evaluate('document.documentElement.lang'),lang)
        ok('verified_session_shown',text['verified'] in page.locator('.status-strip').inner_text());ok('cookies_hidden_from_page',page.evaluate("document.cookie.includes('__Host-smarton')"),False)
        for name,label in zip(VIEWS,text['views']):
            for width,height in ((1440,900),(390,844)):
                page.set_viewport_size({'width':width,'height':height});open_view(name)
                ok(name+'_'+str(width),(page.locator('#view-title').inner_text(),page.evaluate('document.documentElement.scrollWidth<=innerWidth')),(label,True))
        page.set_viewport_size({'width':1440,'height':900})
        # The customer's own numbers: what the page shows is what the database holds for this person.
        open_view('reports');ok('ga4_read',read(text['ga4'],'/v1/observations/ga4/latest'),200);body=json.loads(fetch('/v1/observations/ga4/latest')[1])
        shown=page.locator('[data-ga4-key="sessions"] dd');page.wait_for_function("document.querySelector('[data-ga4-key=day] dd').textContent.startsWith('20')")
        print('STAT signed-in answers',lang,json.dumps({x:fetch(x)[0] for x in PRIVATE}),flush=True);ok('ga4_shown_is_recorded',(shown.inner_text(),page.locator('[data-ga4-key="day"] dd').inner_text()),(f"{body['sessions']:,}".replace(',','.' if lang=='tr' else ','),body['day']));shot('ga4')
        open_view('strategy');ok('draft_read',read(text['draft'],'/v1/customer/strategy/approved-draft'),200);area=page.locator('[data-gm-customer-draft]');strategy=draft['strategy']
        area.get_by_text(strategy['objective'][lang],exact=True).wait_for();ok('draft_body_exact',json.loads(fetch('/v1/customer/strategy/approved-draft')[1])==draft)
        other='en' if lang=='tr' else 'tr';ok('draft_every_recommendation_in_this_language',[(area.get_by_text(x['title'][lang],exact=True).count()>=1,x['title'][other]!=x['title'][lang] and area.get_by_text(x['title'][other],exact=True).count()>0) for x in strategy['recommendations']],[(True,False)]*len(strategy['recommendations']));shot('draft')
        page.set_viewport_size({'width':390,'height':844});ok('draft_mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'));shot('draft-mobile');page.set_viewport_size({'width':1440,'height':900})
        # A signed-in customer gets nothing of the owner, of the queue or of the key vault.
        for path,method in (('/owner/login','GET'),('/owner/login','POST'),('/owner/setup','GET'),('/owner/status','GET'),('/owner/assets','GET'),('/owner/source-register','GET'),('/v1/admin/provider-key/status','GET'),('/v1/admin/provider-key/rotate','POST'),('/v1/jobs','POST'),*((x,'GET') for x in NOT_LET_THROUGH)):
            ok('closed_'+method+path.replace('/','_'),fetch(path,method),[404,''])
        def leave(name):
            button(text['sign_out']).click();signed_out(name);page.reload(wait_until='domcontentloaded');signed_out(name+'_after_reload')
        leave('customer_left');open_view('strategy');ok('draft_gone_from_page',strategy['objective'][lang] in page.locator('main').inner_text(),False)
        # Another customer in the same browser sees none of it.
        sign_in('other-tenant');button(text['sign_out']).wait_for();open_view('strategy');ok('other_tenant_no_draft',read(text['draft'],'/v1/customer/strategy/approved-draft'),404)
        if text['draft_none']:page.locator('[data-gm-customer-draft]').get_by_text(text['draft_none'],exact=True).wait_for()
        open_view('reports');ok('other_tenant_no_ga4',read(text['ga4'],'/v1/observations/ga4/latest'),404);page.locator('.ga4-block [role=status]').get_by_text(text['ga4_none'],exact=True).wait_for()
        ok('other_tenant_sees_nothing_of_the_first',strategy['objective'][lang] in page.locator('body').inner_text(),False);leave('other_tenant_left')
    finally:context.close()
