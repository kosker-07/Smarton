"""Actual TLS Chromium final-status checks against accepted/revoked real 051 PG fixture."""
import os,secrets,ssl
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit
from wsgiref.simple_server import make_server
from base64 import b64encode
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from session_http_harness import TLSQuiet,pem_files
from profile_019_harness import ConcurrentFixtureServer
from psycopg import sql
import w07_service_harness as pg
_PATH='/v1/customer/strategy/final-status'
_COOKIE='__Host-smarton-browser-session'
def body(state):return {'kind':'GM_FINAL_STATUS','state':state,'generationAuthorized':False,'executionAuthorized':False}
def run_status_browser(shared,*,revoke):
    db,factory,admin,expect,tenant,subject=(shared[k] for k in ('db','factory','admin','expect','tenant','subject'))
    role='gm_final_status_reader'
    # Already installed before the exact populated restore in 058.
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    generations=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    repo=GMFinalStatusRepository(factory(role),expected_database=pg.DB)
    expect('054_exact_status_ACL',repo.ready(),True)
    def issue(t,s,mfa=True):
        digest=_digest(authority.issue(VerifiedIdentity(t,s,mfa)))
        b=generations.bootstrap();p=generations.begin(b,0)
        assert generations.commit(b,p.generation,digest)==BrowserPointer(p.generation,digest)
        return b,digest
    binding,digest=issue(tenant,subject);foreign,fd=issue('Çam',subject);other,od=issue(tenant,'Other')
    expect('054_actual_PG_accepted',repo.latest(digest).body,body('ACCEPTED_CURRENT'))
    expect('054_actual_PG_foreign_no_result',repo.latest(fd).body,body('NOT_AVAILABLE'))
    expect('054_actual_PG_other_denied',repo.latest(od).status,403)
    expect('054_actual_PG_bad_digest',repo.latest(b'x'*32).status,401)
    with TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        apps=[]
        def serve(env,start):return apps[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding(tenant,subject)};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-gm',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,gm_final_status_repository=repo)
            def no_exchange(_):raise AssertionError('provider forbidden')
            apps.append(GenerationOIDC(runtime,generations=generations,policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-gm','fixture',keys,bindings,mfa),challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=pg.DB),cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=no_exchange,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                pub=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
                pin=b64encode(sha256(pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
                with sync_playwright() as p:
                    chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
                    context=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce')
                    context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
                    context.add_cookies([{'name':_COOKIE,'value':binding,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
                    page=context.new_page();page.set_default_timeout(15000);page.set_viewport_size({'width':1440,'height':900})
                    response=page.goto(origin+'/customer/',wait_until='domcontentloaded')
                    expect('054_actual_shell_TLS',response.status,200)
                    page.get_by_role('button',name='Strategy',exact=True).click()
                    def read(label,status,dom):
                        with page.expect_response(lambda x:urlsplit(x.url).path==_PATH) as result:
                            page.get_by_role('button',name=label,exact=True).click()
                        response=result.value
                        expect('054_actual_HTTP_'+status,response.status,200)
                        expect('054_actual_body_'+status,response.json(),body(status))
                        expect('054_actual_no_store_'+status,response.headers.get('cache-control'),'no-store')
                        page.locator('[data-gm-final-status]').get_by_text(dom,exact=True).wait_for()
                        expect('054_actual_DOM_'+status,page.locator('[data-gm-final-status]').inner_text(),dom)
                        return response.headers.get('x-smarton-session-view')
                    tag=read('Check final status','ACCEPTED_CURRENT','Independently accepted draft; source approvals current.')
                    def shot(name):
                        target=os.getenv('SMARTON_GM_STATUS_SCREENSHOTS')
                        if target:
                            path=Path(target);path.mkdir(parents=True,exist_ok=True)
                            page.screenshot(path=str(path/('gm-status-'+name+'.png')),full_page=True)
                    shot('en-accepted')
                    def direct(path=_PATH,method='GET',extra=None):
                        return page.evaluate('''({path,method,headers})=>fetch(path,{method,headers,credentials:"same-origin"}).then(async r=>({status:r.status,body:await r.json()}))''',{'path':path,'method':method,'headers':{'x-smarton-session-view':tag,**(extra or {})}})
                    expect('054_no_query_ID',direct(_PATH+'?job=wrong')['status'] in (400,403),True)
                    expect('054_no_header_ID',direct(extra={'X-Job-Id':'wrong'})['status'],400)
                    expect('054_method_POST_denied',direct(method='POST')['status'],405)
                    expect('054_one_read_only_control',page.locator('.gm-final-status button').count(),1)
                    page.set_viewport_size({'width':390,'height':844})
                    page.get_by_role('button',name='Türkçe',exact=True).click()
                    expect('054_TR_current',page.locator('[data-gm-final-status]').inner_text(),'Bağımsız kabul edildi; kaynak onayları güncel.')
                    revoke()
                    expect('054_actual_PG_revoked_stale',repo.latest(digest).body,body('ACCEPTED_STALE'))
                    read('Son durumu kontrol et','ACCEPTED_STALE','Daha önce kabul edildi; kaynak onayları değişti veya süresi doldu.')
                    expect('054_mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                    shot('tr-stale-mobile')
                    expect('054_revoke_browser_session',authority.revoke_digest(digest),True)
                    expect('054_revoked_HTTP_session',direct()['status'],401)
                    context.close();chrome.close()
            finally:server.shutdown();thread.join(timeout=5)
    return repo


def install_status(shared):
    admin,factory,expect=(shared[k] for k in ('admin','factory','expect'))
    role='gm_final_status_reader';pg.ROLES[role]='fixture_'+secrets.token_hex(24)
    with admin() as c:
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute((pg.ROOT/'internal/db/054_gm_final_customer_status.proposal.sql').read_text(),prepare=False)
        expect('054_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),shared['ledger'])
    repo=GMFinalStatusRepository(factory(role),expected_database=pg.DB)
    expect('058_status_reader_ready_before_restore',repo.ready(),True)
    return repo
