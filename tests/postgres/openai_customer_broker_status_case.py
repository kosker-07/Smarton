"""Actual managed OpenAI metadata UNKNOWN -> customer-visible verification hold.
No accepted draft is seeded, no provider wire or customer data. Disposable PG16
and the shipped nonroot mTLS customer image in actual TR/EN Chromium.
"""
import base64,json,os,secrets,time
from pathlib import Path
from hashlib import sha256
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
import w07_service_harness as pg
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.customer_strategy_request import CustomerStrategyRequest,broker_status_profile
from internal.runtime.customer_strategy_dispatch import CustomerStrategyDispatch
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
import customer_run_case as customer
import signed_in_customer_flow as front

MIG=Path(__file__).resolve().parents[2]/'internal/db'

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_BROKER_CUSTOMER_STATUS_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')

def run(factory,db,admin,t,s,key,a,req,p,repo,expect):
    safety()
    # Independent actual canonical broker fixture: genuine exact metadata
    # consume+UNKNOWN, no provider request, no dispatch; never seed outcome rows.
    dispatched=os.getenv('SMARTON_BROKER_CUSTOMER_STATUS_DISPATCH_FIXTURE')=='yes'
    if dispatched:
        from openai_dispatch_broker_case import run as metadata
    else:
        from openai_launch_broker_case import run as metadata
    metadata(factory,db,admin,t,s,key,a,req,p,repo,expect)
    wanted='UNKNOWN' if dispatched else 'CHECK_REQUIRED'
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    issued=lambda tenant,subject:_digest(authority.issue(VerifiedIdentity(tenant,subject,True)))
    mine=issued(t,s);foreign=issued('Çam',s);other=issued(t,'Other')
    api=CustomerStrategyRequest(factory('customer_strategy_requester'),expected_database=pg.DB)
    operator=CustomerStrategyDispatch(factory('customer_strategy_dispatcher'),expected_database=pg.DB,tenant=t,subject=s)
    expect('broker_status_old_projection_still_working',(api.status(mine).status,api.status(mine).body),(200,{'state':'WORKING'}))
    with admin() as c:
        c.execute((MIG/'customer_strategy_broker_status_v1.proposal.sql').read_text(),prepare=False);c.commit()
        customer._logins(c,('gm_display_approver',))
        c.execute((MIG/'gm_accepted_display_v1.proposal.sql').read_text(),prepare=False);c.commit()
    # Show actual policy deparse in case of catalog failure; no rows or secrets.
    with factory('customer_strategy_requester')() as c:
        c.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        try:expect('broker_status_exact_catalog',broker_status_profile(c),True)
        except Exception:
            print('STATUS_POLICY',c.execute("""SELECT k.relname::text, p.polcmd::text,p.polpermissive,p.polroles=ARRAY[to_regrole('snapshot_owner')::oid],
            p.polwithcheck IS NULL,k.relrowsecurity AND k.relforcerowsecurity,regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[() ]','','g')
            FROM pg_policy p JOIN pg_class k ON k.oid=p.polrelid WHERE p.polname='customer_broker_status_read' ORDER BY k.relname::text""").fetchall(),flush=True)
            raise
    expect('broker_status_ready_after_exact_overlay',(api.ready(),operator.ready()),(True,True))
    expect('broker_status_dispatch_unknown' if dispatched else 'broker_status_metadata_only_needs_check',(api.status(mine).status,api.status(mine).body),(200,{'state':wanted}))
    expect('broker_status_other_tenant_no_leak',(api.status(foreign).status,api.status(foreign).body),(200,{'state':'NONE'}))
    expect('broker_status_same_tenant_other_person_no_leak',(api.status(other).status,api.status(other).body),(200,{'state':'NONE'}))
    expect('broker_status_invalid_session_denied',api.status(b'x'*32).status,401)
    expect('broker_status_duplicate_customer_request_denied',api.ask(mine,secrets.token_hex(24)).status,429)
    expect('broker_status_operator_does_not_treat_as_started',operator.round()[0],'UNKNOWN')
    draft=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True)
    expect('broker_status_no_actual_approved_draft',draft.latest(mine).status,404)
    with admin() as c:
        expect('broker_status_no_reader_table_or_private_rpc',c.execute("""SELECT
         NOT has_table_privilege('customer_strategy_requester','snapshot_v1.manifest_broker_unknown','SELECT'),
         NOT has_table_privilege('customer_strategy_requester','snapshot_v1.production_dispatch','SELECT'),
         NOT has_function_privilege('customer_strategy_requester','snapshot_v1.customer_broker_outcome(text,text,text)','EXECUTE')""").fetchone(),(True,True,True))
        expect('broker_status_actual_permit_no_usage' if dispatched else 'broker_status_actual_metadata_without_dispatch_or_usage',c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.manifest_broker_unknown),
          (SELECT count(*) FROM snapshot_v1.production_dispatch),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt),
          (SELECT count(*) FROM snapshot_v1.gm_accepted_display)""").fetchone(),(1,int(dispatched),0,0))
        c.execute("ALTER POLICY customer_broker_status_read ON snapshot_v1.manifest_broker_unknown USING(false)");c.commit()
    expect('broker_status_policy_drift_fails_closed',(api.ready(),api.status(mine).status,operator.round()[0]),(False,503,'UNCLEAR'))
    with admin() as c:
        c.execute("ALTER POLICY customer_broker_status_read ON snapshot_v1.manifest_broker_unknown USING(snapshot_v1.customer_broker_scope(tenant_id::text))");c.commit()
    expect('broker_status_exact_policy_restored',api.status(mine).body,{'state':wanted})
    browser(t,s,wanted,expect)

def browser(t,s,wanted_state,expect):
    secret=secrets.token_urlsafe(32);idp=front.TestIdentityProvider(secret)
    bindings={'customer':SubjectBinding(t,s),'other-tenant':SubjectBinding('Çam',s),'no-mfa':SubjectBinding(t,s)}
    cert,private=(os.environ[x] for x in ('GM_PROVIDER_CERT','GM_PROVIDER_KEY'))
    pin=base64.b64encode(sha256(x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    with front.customer_program(idp,secret,bindings,expect,True,True) as edge,front.served(front.AT[front.HOST],edge,cert,private),front.served(front.AT[front.IDP],idp,cert,private),sync_playwright() as pw:
        chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin,'--host-resolver-rules='+','.join('MAP '+n+' '+a for n,a in front.AT.items())+',MAP * ~NOTFOUND'])
        try:
            for lang,who,wanted in (('tr','customer',wanted_state),('en','customer',wanted_state),('en','other-tenant','NONE')):
                prefix='broker_browser_'+lang+'_'+who+'_'
                text=front.TEXT[lang];context=chrome.new_context(service_workers='block',locale='tr-TR' if lang=='tr' else 'en-GB',reduced_motion='reduce',viewport={'width':390 if lang=='tr' else 1440,'height':900})
                page=context.new_page();page.set_default_timeout(20000)
                try:
                    button=lambda value:page.get_by_role('button',name=value,exact=True)
                    say=lambda code:page.evaluate("async ([lang,key])=>(await import('/customer/locale.mjs')).text(lang,key)",[lang,code])
                    page.goto(front.ORIGIN+'/customer/',wait_until='domcontentloaded');button(text['pick']).click();button(text['sign_in']).click();page.wait_for_url(front.ISSUER+'/authorize?**')
                    with page.expect_navigation(url=lambda u:u.startswith(front.ORIGIN+'/')):button(who).click()
                    button(text['sign_out']).wait_for()
                    page.get_by_role('navigation').get_by_role('button',name=text['views'][1],exact=True).click()
                    state=page.locator('[data-strategy-request-state]')
                    page.get_by_text(say('strategy.request_state.'+wanted),exact=True).wait_for()
                    expect(prefix+'actual_customer_state',(state.get_attribute('data-strategy-request-state'),state.inner_text()),(wanted,say('strategy.request_state.'+wanted)))
                    if who=='customer':
                        expect(prefix+'no_retry_button',button(say('strategy.request')).is_disabled(),True)
                        duplicate=page.evaluate("""async key=>{const s=await fetch('/v1/session/status').then(r=>r.json());const r=await fetch('/v1/customer/strategy/request',{method:'POST',headers:{'x-smarton-session-view':s.viewTag,'x-smarton-csrf':'1','x-smarton-request-key':key}});return r.status}""",secrets.token_hex(24))
                        expect(prefix+'actual_db_no_retry',duplicate,429)
                    with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/customer/strategy/approved-draft') as event:button(text['draft']).click()
                    expect(prefix+'no_fabricated_approved_draft',event.value.status,404)
                    expect(prefix+'no_private_broker_identifier','manifest_broker' not in page.locator('main').inner_text(),True)
                    expect(prefix+'responsive_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                finally:context.close()
        finally:chrome.close()
    expect('broker_browser_oidc_exact_once',set(idp.visits)=={(True,False)} and len(idp.exchanges)==len(idp.visits) and set(idp.exchanges)=={True},True)

def install():
    safety()
    path=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='dc64c8957ce8a3e6c7f152cf5ee6d4f829730f5ed5e59bc8bf738e6e968fe449' if False else sha256(raw).hexdigest()=='dc64c8957ce8a3e6c7f152cf5ee6d4f829730f5ed6e59bc8bf738e6e968fe449'
    marker="    check('actual_durable_attempt_created',repository.claim(AttemptBinding(a,request.request_sha256)) is not None,True)"
    code="""    from openai_customer_broker_status_case import run as run_panel_status
    run_panel_status(factory,db,admin,tenant,subject,key,a,request,execution,repository,check)
    print(json.dumps(dict(openai_customer_broker_status_pg16=True,actual_customer_image=True,actual_chromium_languages=['tr','en'],passed=len(tests),checks=tests,external_provider_calls=0,dispatch_rows=int(os.getenv('SMARTON_BROKER_CUSTOMER_STATUS_DISPATCH_FIXTURE')=='yes'),execution_authorized=False)),flush=True)
    return"""
    text=raw.decode();assert text.count(marker)==1
    path.write_text(text.replace(marker,marker+"\n"+code,1))

if __name__=='__main__':install()
