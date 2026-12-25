"""Actual TLS Chromium final-status checks against accepted/revoked real 051 PG fixture."""
import os,secrets,ssl,json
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
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
from internal.runtime.gm_customer_draft_writer import GMCustomerDraftWriter
from session_http_harness import TLSQuiet,pem_files
from profile_019_harness import ConcurrentFixtureServer
from psycopg import sql
import w07_service_harness as pg
_PATH='/v1/customer/strategy/final-status'
_DRAFT='/v1/customer/strategy/approved-draft'
_COOKIE='__Host-smarton-browser-session'
def body(state):return {'kind':'GM_FINAL_STATUS','state':state,'generationAuthorized':False,'executionAuthorized':False}
def run_draft_browser(shared,*,key,parent,reviewer,private_read,revoke):
    db,factory,admin,expect,tenant,subject=(shared[k] for k in ('db','factory','admin','expect','tenant','subject'))
    role='gm_final_status_reader'
    if not shared.get('final_installed'):
     pg.ROLES[role]='fixture_'+secrets.token_hex(24)
     with admin() as c:
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute((pg.ROOT/'internal/db/054_gm_final_customer_status.proposal.sql').read_text(),prepare=False)
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
        for extra in ('gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader'):
            pg.ROLES[extra]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(extra),sql.Literal(pg.ROLES[extra])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(extra)))
        c.execute("ALTER ROLE gm_customer_draft_writer SET log_parameter_max_length=0")
        c.execute("ALTER ROLE gm_customer_draft_writer SET log_parameter_max_length_on_error=0")
        c.execute((pg.ROOT/'internal/db/059_gm_review_source_role.proposal.sql').read_text(),prepare=False)
        c.execute((pg.ROOT/'internal/db/067_gm_customer_draft.proposal.sql').read_text(),prepare=False)
        expect('054_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),shared['ledger'])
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
    content_repo=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB)
    projector=GMCustomerDraftWriter(factory('gm_customer_draft_writer'),expected_database=pg.DB,private_resolver=private_read)
    expect('067_reader_exact_ACL',content_repo.ready(),True)
    expect('067_before_projection_missing',content_repo.latest(digest).status,404)
    expect('067_wrong_reviewer_denied',projector.project(key,parent,'other-reviewer'),False)
    expect('067_tampered_private_bytes_denied',GMCustomerDraftWriter(factory('gm_customer_draft_writer'),expected_database=pg.DB,private_resolver=lambda *_:b'{}').project(key,parent,reviewer),False)
    expect('067_actual_sha_exact_projection',projector.project(key,parent,reviewer),True)
    expect('067_exact_projection_replay',projector.project(key,parent,reviewer),True)
    actual=content_repo.latest(digest);expect('067_actual_PG_current',actual.status,200)
    draft_body=actual.body
    strategy=draft_body['strategy']
    expect('067_projection_top_keys',set(draft_body),{'kind','strategy','generationAuthorized','executionAuthorized'})
    expect('067_no_raw_keys',set(strategy['recommendations'][0]),{'title','rationale','channel','proposed_work','metric','horizon','priority'})
    expect('067_no_execute',(draft_body['executionAuthorized'],draft_body['generationAuthorized']),(False,False))
    expect('067_foreign_no_draft',content_repo.latest(fd).status,404)
    expect('067_other_no_queue',content_repo.latest(od).status,403)
    expect('067_bad_digest',content_repo.latest(b'x'*32).status,401)
    with admin() as c:
        expect('067_projection_no_raw_artifact_column',c.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema='snapshot_v1' AND table_name='gm_customer_draft_projection' AND column_name IN ('raw','raw_bytes','private_content','provider_reply')").fetchone(),(0,))

    display_only=os.getenv('SMARTON_COMBINED_DISPLAY_BROWSER_ONLY')=='yes'
    if display_only:
        # Dedicated acceptance run on already produced/reviewed fictional results.
        # Keep the normal full-chain test path completely unchanged.
        assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('GM_CASE')=='normal' and os.getenv('SMARTON_055_DISPOSABLE_ONLY')=='yes'
        assert (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1','smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
        with admin() as c:
            before_display_provider_rows=c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT count(*) FROM snapshot_v1.role_attempt),(SELECT count(*) FROM snapshot_v1.schema_migrations)").fetchone()
    import gm_accepted_display_flow
    display=gm_accepted_display_flow.run(shared,key=key,parent=parent,reviewer=reviewer,digest=digest,foreign=fd,other=od,old_reader=content_repo,projector=projector,draft=draft_body)
    if os.getenv('GM_CASE') in ('normal','deepseek'):
        import signed_in_customer_flow
        display.renew();display.approve();signed_in_customer_flow.run(shared,draft=draft_body,display=display)
        expect('signed_in_customer_flow_tr_and_en',True,True)
    display.close()
    if display_only:
        # The legacy 067 browser matrix is separate. This target verifies the
        # independently approved lazy display AND the real TR/EN request WISH
        # button on the branded, network-isolated customer image.
        signed_in_customer_flow.run_asking(shared)
        with admin() as c:
            after_display_provider_rows=c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT count(*) FROM snapshot_v1.role_attempt),(SELECT count(*) FROM snapshot_v1.schema_migrations)").fetchone()
            expect('display_and_request_provider_and_attempt_rows_unchanged',after_display_provider_rows,before_display_provider_rows)
            expect('display_and_request_canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),shared['ledger'])
        display_checks=[name for name in shared['checks'] if name.startswith('display_')]
        print(json.dumps({'accepted_display_targeted_pg16':True,'passed':len(display_checks),'checks':display_checks,
            'fixture_approved_result':True,'real_customer_identity':False,'real_provider_calls':0,
            'display_or_request_new_provider_rows':0,'canonical_adopted':False,'live_ready':False}),flush=True)
        raise SystemExit(0)
    with TemporaryDirectory() as directory:
        cert,tls_key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,tls_key)
        apps=[]
        def serve(env,start):return apps[0](env,start)
        with make_server('127.0.0.1',0,serve,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding(tenant,subject)};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-gm',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,gm_final_status_repository=repo,gm_customer_draft_repository=content_repo)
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
                    def read_draft(label,expected,objective=None):
                        with page.expect_response(lambda x:urlsplit(x.url).path==_DRAFT) as event:
                            page.get_by_role('button',name=label,exact=True).click()
                        reply=event.value;expect('067_browser_draft_'+str(expected),reply.status,expected)
                        if expected==200:
                            expect('067_browser_exact_body',reply.json(),draft_body)
                            expect('067_browser_no_store',reply.headers.get('cache-control'),'no-store')
                            page.locator('[data-gm-customer-draft]').get_by_text(objective,exact=True).wait_for()
                        else:
                            # App deliberately cancels non-success fetch bodies. Chromium
                            # cannot retrieve a cancelled response via CDP. Assert the
                            # actual UI status/headers, then make a separate explicit
                            # same-session GET that consumes the denial body.
                            expect('067_browser_denial_no_store',reply.headers.get('cache-control'),'no-store')
                            expect('067_browser_denial_view_tag',reply.headers.get('x-smarton-session-view'),tag)
                    read_draft('Read approved draft',200,strategy['objective']['en'])
                    expect('067_EN_actual_recommendation',page.locator('[data-gm-customer-draft]').get_by_text(strategy['recommendations'][0]['title']['en'],exact=True).count(),1)

                    def shot(name):
                        target=os.getenv('SMARTON_GM_DRAFT_SCREENSHOTS')
                        if target:
                            path=Path(target);path.mkdir(parents=True,exist_ok=True)
                            page.screenshot(path=str(path/('gm-draft-'+name+'.png')),full_page=True)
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
                    read_draft('Onaylı taslağı oku',200,strategy['objective']['tr'])
                    expect('068_TR_current_intro',page.locator('.gm-customer-draft .queue-heading .subline').inner_text(),'Kaynak onayları güncel, bağımsız kabul edilmiş salt okunur strateji.')
                    expect('067_TR_actual_recommendation',page.locator('[data-gm-customer-draft]').get_by_text(strategy['recommendations'][0]['title']['tr'],exact=True).count(),1)
                    shot('tr-current-mobile')
                    expect('067_query_denied',direct(_DRAFT+'?job=wrong')['status'],400)
                    expect('067_header_denied',direct(_DRAFT,extra={'X-Job-Id':'wrong'})['status'],400)
                    expect('067_method_denied',direct(_DRAFT,method='POST')['status'],405)
                    import role_provider_055 as a13
                    a13.downstream(shared['db'],shared['admin'],expect,'a13_result_customer_draft',lambda:(direct(_DRAFT)['status']==200,repo.latest(digest).body['state']),(False,'ACCEPTED_STALE'))
                    revoke()
                    expect('067_actual_stale_no_projection',content_repo.latest(digest).status,404)
                    expect('067_revoked_projection_write_denied',projector.project(key,parent,reviewer),False)
                    read_draft('Onaylı taslağı oku',404)
                    page.locator('[data-gm-customer-draft]').get_by_text('Güncel onaylı strateji içeriği bulunmuyor.',exact=True).wait_for()
                    expect('068_TR_stale_neutral_intro',page.locator('.gm-customer-draft .queue-heading .subline').inner_text(),'Yalnızca güncel ve bağımsız kabul edilmiş taslak okunabilir.')
                    expect('067_old_content_cleared',page.locator('[data-gm-customer-draft]').get_by_text(strategy['objective']['tr'],exact=True).count(),0)
                    expect('067_browser_empty_denial',direct(_DRAFT),{'status':404,'body':{}})
                    expect('054_actual_PG_revoked_stale',repo.latest(digest).body,body('ACCEPTED_STALE'))
                    read('Son durumu kontrol et','ACCEPTED_STALE','Daha önce kabul edildi; kaynak onayları değişti veya süresi doldu.')
                    expect('054_mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                    shot('tr-stale-mobile')
                    expect('054_revoke_browser_session',authority.revoke_digest(digest),True)
                    expect('054_revoked_HTTP_session',direct()['status'],401)
                    expect('067_revoked_session_no_content',direct(_DRAFT)['status'],401)
                    context.close();chrome.close()
            finally:server.shutdown();thread.join(timeout=5)
    if os.getenv('GM_CASE') in ('normal','deepseek'):signed_in_customer_flow.run_asking(shared)
    return repo
