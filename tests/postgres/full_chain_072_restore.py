"""Same-DB fixture gate: current GM projection + source status + populated restore.
No new roles or production release; exact 069 DDL already independently observed.
"""
import os,secrets,json,ssl,subprocess,tempfile
from pathlib import Path
from threading import Thread
from base64 import b64encode
from hashlib import sha256
from urllib.parse import urlsplit
from urllib.request import urlopen,Request
from urllib.error import HTTPError
from wsgiref.simple_server import make_server
from psycopg import sql
import psycopg
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
import w07_service_harness as pg
from internal.db.profile_migration import _provision_profile_roles,_scram
from internal.db.a13_migration import _provision as provision_a13,ROLES as A13_ROLES
from internal.db.role_release_review import provision_fixture_roles,capture_catalog
from internal.recovery.quarantine import RecoveryQuarantine
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
from role_container_gm_projector_069 import project_accepted_069
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.play_country_status_repository import PlayCountryStatusRepository
from internal.runtime.apple_customer_repository import CustomerAppleRepository
from internal.runtime.source_status import status
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from role_release_058_populated_restore import catalog,data,ledger,repair_owner_representation

from role_release_065_fixture_operator import verify_prosrc
from source_receipts_065_fixture import seed_receipts
from full_chain_072_fixture import guard,EXPECTED,check_exact_fixture_072,load069
from session_http_harness import TLSQuiet,pem_files
from profile_019_harness import ConcurrentFixtureServer
_COOKIE='__Host-smarton-browser-session'
_DRAFT='/v1/customer/strategy/approved-draft'
_STATUS='/v1/customer/connections/status'
_KEYS={'ga4','firebase','google_play','apple_ads'}

def session(f):return PostgresSessionAuthority(f('session_resolver'),f('session_issuer'),f('session_revoker'),expected_database=pg.DB)
def readers(f):
    return {'ga4_customer_repository':CustomerGA4Repository(f('ga4_customer_reader'),expected_database=pg.DB),
        'play_country_status_repository':PlayCountryStatusRepository(f('play_country_status_reader'),expected_database=pg.DB),
        'apple_customer_repository':CustomerAppleRepository(f('apple_customer_reader'),expected_database=pg.DB),
        'gm_final_status_repository':GMFinalStatusRepository(f('gm_final_status_reader'),expected_database=pg.DB),
        'gm_customer_draft_repository':GMCustomerDraftRepository(f('gm_customer_draft_reader'),expected_database=pg.DB)}
def source_status(rs,d):
    return status(rs['ga4_customer_repository'],rs['play_country_status_repository'],d,rs['apple_customer_repository'])

def restore(shared,d,body,rs):
    guard()
    if os.getenv('RESTORE_PGPORT')!='55433':raise AssertionError('072 restore endpoint')
    expect,admin,factory=map(shared.__getitem__,('expect','admin','factory'))
    plan,pins=load069()
    with admin() as c:
        source_id=c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]
        source_catalog=catalog(c);source_ledger=ledger(c)
        expect('072_source_catalog_before_restore',capture_catalog(c,plan),EXPECTED)
    with admin() as c:source_data=data(c)
    for name in ('artifact_receipt','role_attempt','production_dispatch','production_usage_receipt','gm_output_source','gm_evidence_bundle','gm_evidence_seal','gm_hold_binding','gm_customer_draft_projection','ga4_live_observation','play_country_receipt','apple_live_receipt'):
        expect('072_populated_'+name,source_data[('snapshot_v1',name)][0]>0,True)
    expect('072_five_fixture_dispatches',source_data[('snapshot_v1','production_dispatch')][0],5)
    expect('072_one_projected_draft',source_data[('snapshot_v1','gm_customer_draft_projection')][0],1)
    from roles import CANONICAL,OWNER
    ca=Path(os.environ['PGSSLROOTCERT']).resolve()
    target_pw={role:'fixture072_restore_'+secrets.token_hex(32) for role in (OWNER,*CANONICAL,'profile_reader','profile_writer','profile_approver','ga4_customer_reader',*A13_ROLES,*plan.document['roles'])}
    expect('072_fresh_restore_role_credentials',all(target_pw[r]!=pg.ROLES.get(r) for r in target_pw),True)
    def target_db(role,database=pg.DB,autocommit=False):
        return psycopg.connect(host='127.0.0.1',port=55433,dbname=database,user=role,password=pg.ADMIN_PASSWORD if role==pg.ADMIN_USER else target_pw[role],sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5,autocommit=autocommit)
    def target_admin():return target_db(pg.ADMIN_USER)
    def tf(role):return lambda:target_db(role)
    with target_db(pg.ADMIN_USER,'postgres',True) as c:
        expect('072_target_actual_pg16_tls',c.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone(),(16,True))
        expect('072_distinct_target_cluster',c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]!=source_id,True)
        expect('072_target_roles_absent',c.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(target_pw)+['profile_owner'],)).fetchone(),(0,))
        expect('072_target_db_absent',c.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(pg.DB,)).fetchone(),(0,))
        for role in (OWNER,*CANONICAL):
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(_scram(target_pw[role]))))
        c.execute(sql.SQL('CREATE DATABASE {} OWNER snapshot_owner').format(sql.Identifier(pg.DB)))
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    with target_admin() as c:
        _provision_profile_roles(c,pg.DB,{r:target_pw[r] for r in ('profile_reader','profile_writer','profile_approver')})
        c.execute(sql.SQL('CREATE ROLE ga4_customer_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Literal(_scram(target_pw['ga4_customer_reader']))))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO ga4_customer_reader').format(sql.Identifier(pg.DB)))
        provision_a13(c,pg.DB,{r:target_pw[r] for r in A13_ROLES})
        provision_fixture_roles(c,plan,{r:target_pw[r] for r in plan.document['roles']},expected_database=pg.DB)
    def cli(command,port,archive):
        # Exact running pinned PG16 container client, no host apt or version drift.
        container='role057-pg16' if port==55432 else 'role072-target'
        args=['docker','exec','-i','-e','PGPASSWORD='+pg.ADMIN_PASSWORD,'-e','PGSSLMODE=verify-full','-e','PGSSLROOTCERT=/tmp/role057.pem',container,command,'--host=127.0.0.1','--port=5432','--username='+pg.ADMIN_USER,'--dbname='+pg.DB,'--no-password']
        if command=='pg_dump':
            with archive.open('wb') as out:
                result=subprocess.run([*args,'--format=custom','--schema=snapshot_v1','--schema=profile_v1'],stdout=out,stderr=subprocess.PIPE,timeout=120)
        else:
            with archive.open('rb') as inp:
                result=subprocess.run([*args,'--exit-on-error','--single-transaction'],stdin=inp,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        expect('072_'+command+'_TLS_exit',result.returncode,0)
    mode=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='072-fixture-private-') as tmp:
            archive=Path(tmp)/'fixture.dump';fd=os.open(archive,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            cli('pg_dump',55432,archive);expect('072_archive_nonempty',archive.stat().st_size>0,True);cli('pg_restore',55433,archive)
    finally:os.umask(mode)
    with target_admin() as c:expect('072_restored_all_table_digest_rows',data(c),source_data)
    with target_admin() as c:repair_owner_representation(c,source_catalog,source_ledger)
    with target_admin() as c:
        expect('072_restored_catalog_and_ACL',capture_catalog(c,plan),EXPECTED);verify_prosrc(c,pins)
        expect('072_restored_representation',catalog(c),source_catalog)
        expect('072_restored_original_065_ledger',ledger(c),source_ledger)
    # Never use restored customer readers until target quarantine committed.
    expect('072_target_quarantine',RecoveryQuarantine(tf('recovery_operator'),expected_database=pg.DB).quarantine(),True)
    tr=readers(tf)
    expect('072_target_old_session_denied',session(tf).verify_digest(d),None)
    expect('072_target_gm_draft_denied',tr['gm_customer_draft_repository'].latest(d).status,401)
    expect('072_target_sources_denied',source_status(tr,d).status,401)
    with target_admin() as c:after=data(c)
    allowed={('snapshot_v1','recovery_control'),('snapshot_v1','customer_session'),('snapshot_v1','oidc_challenge')}
    expect('072_quarantine_preserves_all_other_rows',{k:v for k,v in after.items() if k not in allowed},{k:v for k,v in source_data.items() if k not in allowed})
    expect('072_source_draft_still_current',rs['gm_customer_draft_repository'].latest(d).body,body)
    expect('072_source_four_still_observed',{k for k,v in source_status(rs,d).body['sources'].items() if v['state']=='OBSERVED'},_KEYS)
    with admin() as c:expect('072_source_still_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
    return tf

def browser_check(shared,d,body,rs,restore_then_revoke):
    expect,factory=shared['expect'],shared['factory']
    generations=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    binding=generations.bootstrap();p=generations.begin(binding,0)
    expect('072_browser_exact_session_binding',generations.commit(binding,p.generation,d),BrowserPointer(p.generation,d))
    with tempfile.TemporaryDirectory() as directory:
        cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key);app=[]
        with make_server('127.0.0.1',0,lambda e,s:app[0](e,s),server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True);origin='https://127.0.0.1:'+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048);issuer='https://fixture-idp.example.invalid'
            bindings={'fixture':SubjectBinding(shared['tenant'],shared['subject'])};keys={'fixture':signing.public_key()};mfa=frozenset({'fixture:mfa'})
            verifier=OIDCIdentityVerifier(issuer=issuer,audience='fixture-gm',keys=keys,bindings=bindings,mfa_acr=mfa,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,**rs)
            def blocked(_):raise AssertionError('070 external provider forbidden')
            cookie_key=secrets.token_bytes(32);view_key=secrets.token_bytes(32)
            policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','fixture-gm','fixture',keys,bindings,mfa)
            app.append(GenerationOIDC(runtime,generations=generations,policy=policy,challenges=PostgresAuthorizationChallenges(factory('oidc_challenge_runtime'),expected_database=pg.DB),cookie_key=cookie_key,view_key=view_key,exchange=blocked,enabled=lambda:True))
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                pub=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key();pin=b64encode(sha256(pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
                with sync_playwright() as pw:
                    chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
                    ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce')
                    ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
                    ctx.add_cookies([{'name':_COOKIE,'value':binding,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
                    page=ctx.new_page();page.set_default_timeout(15000)
                    # Clone actual response immediately to avoid canceled CDP response-body read.
                    page.add_init_script(script="""(()=>{const base=fetch.bind(globalThis);globalThis.g072=[];globalThis.fetch=async(...args)=>{const u=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);const r=await base(...args);if(['/v1/customer/strategy/approved-draft','/v1/customer/connections/status'].includes(u.pathname))g072.push({path:u.pathname,status:r.status,body:await r.clone().json(),cache:r.headers.get('cache-control'),tag:r.headers.get('x-smarton-session-view')});return r;};})();""")
                    expect('072_actual_https_shell',page.goto(origin+'/customer/',wait_until='domcontentloaded').status,200)
                    def click(path,view,button):
                        page.get_by_role('button',name=view,exact=True).click();n=page.evaluate('g072.length')
                        with page.expect_response(lambda r:urlsplit(r.url).path==path):page.get_by_role('button',name=button,exact=True).click()
                        page.wait_for_function('n=>g072.length>n',arg=n)
                        row=page.evaluate('n=>g072[n]',n);expect('072_'+path.split('/')[-1]+'_no_store',row['cache'],'no-store');return row
                    expect('072_no_automatic_read',page.evaluate('g072.length'),0)
                    st=click(_STATUS,'Connections','Check source status');expect('072_actual_four_sources_HTTP',st['status'],200)
                    expect('072_actual_four_observed',{k for k,v in st['body']['sources'].items() if v['state']=='OBSERVED'},_KEYS)
                    expect('072_status_no_provider',st['body']['providerRequestMade'],False)
                    page.locator('[data-source-key="apple_ads"] dd').get_by_text('Current observation',exact=True).wait_for()
                    dr=click(_DRAFT,'Strategy','Read approved draft');expect('072_actual_draft_HTTP',dr['status'],200);expect('072_exact_draft_HTTP_body',dr['body'],body)
                    page.locator('[data-gm-customer-draft]').get_by_text(body['strategy']['objective']['en'],exact=True).wait_for()
                    page.set_viewport_size({'width':390,'height':844});page.get_by_role('button',name='Türkçe',exact=True).click()
                    dr=click(_DRAFT,'Strateji','Onaylı taslağı oku');expect('072_TR_exact_draft',dr['body'],body)
                    page.locator('[data-gm-customer-draft]').get_by_text(body['strategy']['objective']['tr'],exact=True).wait_for()
                    expect('072_mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                    # Restore and quarantine distinct DB before any current source revocation.
                    def target_http(tf):
                        with tempfile.TemporaryDirectory() as targetdir:
                            tcert,tkey=pem_files(targetdir);ttls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ttls.load_cert_chain(tcert,tkey);ta=[]
                            with make_server('127.0.0.1',0,lambda e,z:ta[0](e,z),server_class=ConcurrentFixtureServer,handler_class=TLSQuiet) as ts:
                                ts.socket=ttls.wrap_socket(ts.socket,server_side=True);to='https://127.0.0.1:'+str(ts.server_port)
                                tr=CustomerRuntime(ConnectionFactories(**{r:tf(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=to,identity_provider_ready=lambda:True,oidc_verifier=verifier,**readers(tf))
                                ta.append(GenerationOIDC(tr,generations=BrowserGenerations(tf('browser_session_runtime'),expected_database=pg.DB),policy=policy,challenges=PostgresAuthorizationChallenges(tf('oidc_challenge_runtime'),expected_database=pg.DB),cookie_key=cookie_key,view_key=view_key,exchange=blocked,enabled=lambda:True))
                                tt=Thread(target=ts.serve_forever,daemon=True);tt.start()
                                try:
                                    sslctx=ssl.create_default_context(cafile=tcert)
                                    for path in (_DRAFT,_STATUS):
                                        req=Request(to+path,headers={'Cookie':_COOKIE+'='+binding,'X-SMARTON-Session-View':dr['tag']})
                                        try:
                                            with urlopen(req,context=sslctx,timeout=10) as out:code,raw=out.status,out.read()
                                        except HTTPError as e:code,raw=e.code,e.read()
                                        expect('072_target_actual_https_denied_'+path.split('/')[-1],code in (401,403,409,503),True)
                                        expect('072_target_actual_https_empty_'+path.split('/')[-1],json.loads(raw),{})
                                finally:ts.shutdown();tt.join(timeout=5)
                    restore_then_revoke(target_http)
                    dr=click(_DRAFT,'Strateji','Onaylı taslağı oku');expect('072_revoked_draft_HTTP',dr['status'],404);expect('072_revoked_draft_empty',dr['body'],{})
                    expect('072_old_draft_ui_cleared',page.locator('[data-gm-customer-draft]').get_by_text(body['strategy']['objective']['tr'],exact=True).count(),0)
                    st=click(_STATUS,'Bağlantılar','Kaynak durumunu kontrol et');expect('072_unrelated_sources_remain',{k for k,v in st['body']['sources'].items() if v['state']=='OBSERVED'},_KEYS)
                    page.locator('[data-source-key="apple_ads"] dd').get_by_text('Güncel gözlem',exact=True).wait_for()
                    ctx.close();chrome.close()
            finally:server.shutdown();thread.join(timeout=5)

def combined_gate_before_revoke(shared,key,parent,reviewer,private_read,store):
    guard();db,factory,admin,expect,d=map(shared.__getitem__,('db','factory','admin','expect','d'))
    check_exact_fixture_072(admin,expect,shared['ledger'],'before_projection')
    rs=readers(factory)
    expect('072_before_projection_unavailable',rs['gm_customer_draft_repository'].latest(d).status,404)
    # Only consume the actual ACCEPT child descriptor and its digest. No new plan/expiry.
    desc=shared.get('071_projection_handoff');desc_sha=shared.get('071_projection_handoff_sha256')
    if type(desc) is not dict:raise AssertionError('072 actual ACCEPT handoff missing')
    raw=json.dumps(desc,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
    expect('072_exact_actual_ACCEPT_descriptor',sha256(raw).hexdigest(),desc_sha)
    expect('072_exact_descriptor_parent',(desc['tenant'],desc['subject'],desc['job'],desc['generation'],desc['producer'],desc['reviewer'],desc['draftSHA256']),(key.tenant,key.subject,key.job_id,key.lease_generation,key.worker_actor,reviewer,parent))
    expect('072_exact_accepted_preview_commit',project_accepted_069(shared,key,parent,reviewer,private_read,descriptor=desc,expected=True,label='072_current'),True)
    body=rs['gm_customer_draft_repository'].latest(d).body
    expect('072_draft_execution_denied',(body['generationAuthorized'],body['executionAuthorized']),(False,False))
    seed_receipts(db,factory,d,expect)
    expect('072_same_database_four_source_observations',{k for k,v in source_status(rs,d).body['sources'].items() if v['state']=='OBSERVED'},_KEYS)
    def restore_then_revoke(check_target_http):
        tf=restore(shared,d,body,rs)
        check_target_http(tf)
        shared['revoke_a02']()
        # Require same ticket still current; expiry alone is not evidence of revocation.
        import time
        expect('072_revoked_ticket_still_current',type(desc['expiresAt']) is int and time.time()<desc['expiresAt'],True)
        expect('072_revoked_projection_cannot_recommit',project_accepted_069(shared,key,parent,reviewer,private_read,descriptor=desc,expected=False,label='072_revoked'),False)
    browser_check(shared,d,body,rs,restore_then_revoke)
    expect('072_final_current_projection_denied',rs['gm_customer_draft_repository'].latest(d).status,404)
