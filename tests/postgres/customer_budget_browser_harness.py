"""Real signed-in customer image and read-only budget panel. All data/identities disposable."""
import os,sys,secrets,base64,json
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import urlsplit
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql
from internal.db.migration_authority import migrate
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.contracts.service import Context
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.launch import load_configuration,LaunchConfigurationError
from internal.runtime.railway_owner_ingress_081 import route_ok
from signed_in_customer_flow import (TestIdentityProvider,customer_program,served,sync_playwright,ORIGIN,ISSUER,AT,HOST,IDP,TEXT,VIEWS,until)
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=('127.0.0.1','smarton_ci','shared_role_union_disposable_test_only'):
    raise AssertionError('disposable only')
sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
from roles import CANONICAL
pg.ROLES.update({r:'fixture_budget_browser_'+r for r in CANONICAL})
pg.ensure_roles_and_database()
def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
def f(role):return lambda:db(role)
def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
checks=[]
def expect(n,a,b=True):
    if a!=b:raise AssertionError((n,str(a)[:300],str(b)[:300]))
    checks.append(n)
with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
month=datetime.now(timezone.utc).date().replace(day=1)
path=f'/v1/budgets/operating/{month}/USD'
expect('default_gateway_closed',route_ok(path,'GET',set(),False),False)
expect('explicit_gateway_read',route_ok(path,'GET',set(),False,True),True)
expect('owner_gateway_stays_closed',route_ok(path,'GET',set(),True,True),False)
expect('write_gateway_closed',route_ok(path,'POST',set(),False,True),False)
with admin() as c:
    pg.ROLES['customer_budget_reader']='fixture_'+secrets.token_hex(24)
    c.execute(sql.SQL('CREATE ROLE customer_budget_reader LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS').format(sql.Literal(pg.ROLES['customer_budget_reader'])))
    c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO customer_budget_reader').format(sql.Identifier(pg.DB)))
    c.commit();c.execute((pg.ROOT/'internal/db/customer_budget_read_v1.proposal.sql').read_text(),prepare=False);c.commit()
    for tenant in ('alpha','beta'):
        c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(tenant,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,'viewer','viewer',true)",(tenant,))
    c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(%s,1000,%s)",(month,'a'*64))
    for tenant,cap in [('alpha',4000),('beta',3000)]:
        c.execute('INSERT INTO snapshot_v1.tenant_model_allocation VALUES(%s,%s,%s)',(tenant,month,cap))
        c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES(%s,'operating',%s,'USD',%s)",(tenant,month,cap))
with db('snapshot_owner') as c:
    pg.bind(c,'alpha');c.execute("INSERT INTO snapshot_v1.customer_budget_read_approval VALUES('alpha','viewer',clock_timestamp()+interval '1 hour',true)")
budget=BudgetAuthority(f('budget_runtime'),f('budget_receipt_issuer'),f('budget_reconciler'),expected_database=pg.DB)
ctx=Context('alpha','viewer',True)
for label,amount in [('held',300),('unknown',400)]:
    req=Request(label,'operating',month,'USD',amount);expect('actual_reserve_'+label,budget.reserve(ctx,req,enabled=True).reason,'reserved')
    if label=='unknown':expect('actual_unknown',budget.mark_unknown(ctx,req).reason,'marked')
expected=dict(schemaVersion=1,unit='minor_currency_unit',kind='operating',periodStart=str(month),currency='USD',capMinor=4000,heldMinor=700,settledMinor=0,unknownHeldMinor=400,unknownHoldCount=1,availableMinor=3300)
def visit(chrome,lang,on):
    text=TEXT[lang];prefix=lang+('_enabled_' if on else '_off_');context=chrome.new_context(service_workers='block',locale='tr-TR' if lang=='tr' else 'en-GB',reduced_motion='reduce',viewport={'width':1440,'height':900});page=context.new_page();page.set_default_timeout(15000)
    ok=lambda name,actual,wanted=True:expect(prefix+name,actual,wanted)
    button=lambda name:page.get_by_role('button',name=name,exact=True)
    say=lambda key:page.evaluate("async ([lang,key])=>(await import('/customer/locale.mjs')).text(lang,key)",[lang,key])
    def enter(who):
        button(text['sign_in']).click();page.wait_for_url(ISSUER+'/authorize?**')
        with page.expect_navigation(url=lambda u:u.startswith(ORIGIN+'/')):button(who).click()
        button(text['sign_out']).wait_for()
    def fetch(target=path,method='GET',extra=None):
        return page.evaluate("async ([p,m,more])=>{const s=await fetch('/v1/session/status').then(r=>r.json()).catch(()=>({}));const r=await fetch(p,{method:m,headers:{...(s.viewTag?{'x-smarton-session-view':s.viewTag}:{}),...more}});return [r.status,await r.text(),s.viewTag||'']}",[target,method,extra or {}])
    def open_budget():page.get_by_role('navigation').get_by_role('button',name=text['views'][VIEWS.index('budget')],exact=True).click()
    try:
        page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');button(text['pick']).click();ok('locale',page.evaluate('document.documentElement.lang'),lang)
        ok('anonymous_denied',fetch()[0],401 if on else 404)
        enter('customer');open_budget()
        if not on:
            ok('closed_route',fetch()[0],404);ok('closed_panel',button(say('budget.read')).count(),0);return
        ok('fixed_scope_copy',page.get_by_text(say('budget.current_scope'),exact=True).count(),1)
        ok('current_scope_locked',page.locator('select[name=kind]').is_disabled() and page.locator('input[name=period]').is_disabled() and page.locator('select[name=currency]').is_disabled(),True)
        ok('scope_value',(page.locator('select[name=kind]').input_value(),page.locator('input[name=period]').input_value(),page.locator('select[name=currency]').input_value()),('operating',str(month)[:7],'USD'))
        with page.expect_response(lambda r:urlsplit(r.url).path==path) as event:button(say('budget.read')).click()
        ok('real_read',event.value.status,200)
        until(page,lambda:page.locator('.budget-block [role=status]').get_attribute('data-state')=='AVAILABLE')
        raw=fetch();ok('exact_own_projection',json.loads(raw[1]),expected)
        for k,v in expected.items():
            if k.endswith('Minor'):
                rendered=page.evaluate("async ([lang,v])=>(await import('/customer/locale.mjs')).budgetMinor(lang,v,'USD')",[lang,v])
                ok('rendered_'+k,page.locator('[data-budget-key='+k+'] dd').inner_text(),rendered)
        page.set_viewport_size({'width':390,'height':844});ok('mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'))
        ok('prior_month_denied',fetch('/v1/budgets/operating/2025-01-01/USD')[0],404)
        ok('ads_currency_denied',fetch(path.replace('/operating/','/ads/'))[0],404)
        ok('unsafe_post_denied',fetch(path,'POST')[0],404)
        ok('scope_spoof_denied',fetch(extra={'x-tenant':'beta'})[0],400)
        ok('tampered_view_denied',fetch(extra={'x-smarton-session-view':'0'*64})[0],409)
        ok('vault_still_closed',fetch('/v1/admin/provider-key/status')[0],404)
        old=raw[2];button(text['sign_out']).click();button(text['sign_in']).wait_for()
        enter('other-tenant');open_budget();ok('old_view_denied',fetch(extra={'x-smarton-session-view':old})[0],409)
        ok('new_tenant_denied',fetch()[0],404)
        with page.expect_response(lambda r:urlsplit(r.url).path==path) as event:button(say('budget.read')).click()
        ok('new_tenant_panel_read_denied',event.value.status,404)
        until(page,lambda:page.locator('.budget-block [role=status]').get_attribute('data-state')=='UNKNOWN')
        ok('first_tenant_amount_cleared',page.locator('[data-budget-key=capMinor] dd').inner_text(),say('data.no_value'))
    finally:context.close()
cert,key=(os.environ[k] for k in ('GM_PROVIDER_CERT','GM_PROVIDER_KEY'))
pin=base64.b64encode(sha256(x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
for on in (False,True):
    secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret);bindings={'customer':SubjectBinding('alpha','viewer'),'other-tenant':SubjectBinding('beta','viewer')}
    def program_check(name,actual,wanted):expect(('enabled_' if on else 'off_')+name,actual,wanted)
    with customer_program(idp,secret,bindings,program_check,budget_only=True,budget_enabled=on) as edge,served(AT[HOST],edge,cert,key),served(AT[IDP],idp,cert,key),sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin,'--host-resolver-rules='+','.join('MAP '+n+' '+a for n,a in AT.items())+',MAP * ~NOTFOUND'])
        try:
            for lang in ('tr','en'):visit(chrome,lang,on)
        finally:chrome.close()
    expect(('enabled_' if on else 'off_')+'every_auth_exact',set(idp.visits),{(True,False)})
    expect(('enabled_' if on else 'off_')+'every_code_exchanged_once',(len(idp.exchanges),set(idp.exchanges)),(len(idp.visits),{True}))
print(json.dumps({'actual_signed_in_budget':len(checks),'languages':['tr','en'],'failed':0,'checks':checks,'external_provider_calls':0}))
