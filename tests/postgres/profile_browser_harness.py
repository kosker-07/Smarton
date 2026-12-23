"""Strict Chromium acceptance against actual customer WSGI HTTPS and PG16.
Synthetic identity only: no live IdP, data, provider or browser credentials.
"""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
import sys
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.auth.browser_generation import BrowserPointer
from internal.auth.session import VerifiedIdentity,_digest

_COOKIE='__Host-smarton-browser-session'
_VIEW='X-SMARTON-Session-View'
_STATUS='/v1/session/status'
_BRAND='/v1/profiles/brand/versions/'

def verify_browser(*,origin,cert,browser,browser2,generations,authority,expect):
    # Pin just the ephemeral loopback HTTPS certificate, never disable TLS.
    u=urlsplit(origin)
    if u.scheme!='https' or u.hostname!='127.0.0.1' or not u.port:
        raise AssertionError('browser_fixture_origin')
    key=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    pin=b64encode(sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
    def query(page,path,tag=None,method='GET',extra=None,body=None):
        headers={'Accept':'application/json',**(extra or {})}
        if tag is not None:headers[_VIEW]=tag
        return page.evaluate('''async ({path,method,headers,body})=>{
            const result=await fetch(path,{method,headers,credentials:'same-origin',mode:'same-origin',
                redirect:'error',cache:'no-store',...(body===null?{}:{body})});
            const value=await result.json();
            return {status:result.status,body:value,cache:result.headers.get('cache-control'),
                contentType:result.headers.get('content-type'),view:result.headers.get('x-smarton-session-view')};
        }''',dict(path=path,method=method,headers=headers,body=body))
    def status(page):
        value=query(page,_STATUS)
        expect('chromium_status_auth_'+str(status.n),value['status'],200)
        expect('chromium_status_nostore_'+str(status.n),value['cache'],'no-store')
        tag=value['body'].get('viewTag')
        expect('chromium_status_tag_'+str(status.n),value['body'].get('authenticated') is True and isinstance(tag,str) and len(tag)==64,True)
        status.n+=1
        return tag
    status.n=0
    with sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
        expect('chromium_instantiated',bool(chrome.version),True)
        def new_page(binding=None):
            ctx=chrome.new_context(service_workers='block')
            ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
            if binding is not None:
                ctx.add_cookies([{'name':_COOKIE,'value':binding,'domain':'127.0.0.1','path':'/',
                                  'secure':True,'httpOnly':True,'sameSite':'Strict'}])
                cookies=[x for x in ctx.cookies(origin) if x['name']==_COOKIE]
                expect('chromium_cookie_delivery_'+str(new_page.n),len(cookies)==1 and cookies[0]['secure'] and cookies[0]['httpOnly'] and cookies[0]['sameSite']=='Strict',True)
            page=ctx.new_page();page.set_default_timeout(15000)
            # Synthetic fixture only: bounded route/failure class, no query, cookies or bodies.
            def failed(req):
                path=urlsplit(req.url).path
                code=req.failure or 'unknown'
                print('BROWSER_REQUEST_FAILED',path,code[:100],flush=True)
            page.on('requestfailed',failed)
            resp=page.goto(origin+'/customer/',wait_until='domcontentloaded',timeout=30000)
            expect('chromium_customer_shell_'+str(new_page.n),resp.status,200)
            expect('chromium_real_customer_root_'+str(new_page.n),page.locator('#customer-root').count(),1)
            expect('chromium_secure_origin_'+str(new_page.n),page.evaluate('window.isSecureContext'),True)
            expect('chromium_cookie_not_script_readable_'+str(new_page.n),page.evaluate('name=>!document.cookie.includes(name)',_COOKIE),True)
            new_page.n+=1
            return ctx,page
        new_page.n=0
        a,pa=new_page(browser);b,pb=new_page(browser2);anon,pn=new_page()
        try:
            ta,tb=status(pa),status(pb)
            expect('chromium_distinct_views',ta!=tb,True)
            def js_status(page):
                return page.evaluate('''async ()=>{
                    const {createCookieSession}=await import('/customer/api.mjs');
                    const s=createCookieSession({origin:location.origin});
                    const a=await s.getAccount();const t=s.getViewTag();
                    return {verified:a?.verified===true,view:t,current:await s.verifyViewTag(t)};
                }''')
            expect('chromium_js_customer_session_a',js_status(pa),{'verified':True,'view':ta,'current':True})
            expect('chromium_js_customer_session_b',js_status(pb),{'verified':True,'view':tb,'current':True})
            own=query(pa,_BRAND+'2',ta)
            expect('chromium_actual_profile_a',own['status'],200)
            expect('chromium_actual_profile_payload_a',own['body'].get('payload',{}).get('name') in ('Second Brand','Third Brand'),True)
            expect('chromium_actual_response_fence_a',(own['view'],own['cache']),(ta,'no-store'))
            latest=query(pa,'/v1/profiles/brand/latest',ta)
            expect('chromium_latest_lale',(latest['status'],latest['body'].get('version')),(200,3))
            expect('chromium_latest_revoked',query(pa,'/v1/profiles/price/latest',ta)['status'],404)
            expect('chromium_latest_expired',query(pa,'/v1/profiles/market/latest',ta)['body'],{'status':'UNKNOWN'})
            expect('chromium_latest_cam',query(pb,'/v1/profiles/brand/latest',tb)['body'].get('payload'),{'name':'Cam Brand'})
            expect('chromium_latest_foreign_missing',query(pb,'/v1/profiles/price/latest',tb)['status'],404)
            # Exercise the real customer transport, not just browser fetch.
            def profile_client(page,kind,tag,version=None):
                return page.evaluate('''async ({kind,tag,version})=>{
                    const {createCookieSession,createCustomerClient}=await import('/customer/api.mjs');
                    const session=createCookieSession({origin:location.origin});
                    await session.getAccount();
                    const client=createCustomerClient({origin:location.origin,cookieSession:session});
                    return version===null?await client.profileLatest(kind,tag):await client.profileVersion(kind,version,tag);
                }''',dict(kind=kind,tag=tag,version=version))
            actual=profile_client(pa,'brand',ta)
            expect('chromium_actual_client_latest',(actual['state'],actual['profile']['version']),('AVAILABLE',3))
            expect('chromium_actual_client_cam',profile_client(pb,'brand',tb)['profile']['payload'],{'name':'Cam Brand'})
            expect('chromium_actual_client_revoked',profile_client(pa,'price',ta),{'state':'NOT_FOUND'})
            expect('chromium_actual_client_expired',profile_client(pa,'market',ta),{'state':'SOURCE_UNAVAILABLE'})
            expect('chromium_actual_client_foreign',profile_client(pb,'price',tb),{'state':'NOT_FOUND'})
            expect('chromium_actual_client_explicit_history',profile_client(pa,'price',ta,1)['profile']['version'],1)
            expect('chromium_actual_client_forged_tag',profile_client(pb,'brand',ta),{'state':'AUTH_REQUIRED'})
            cam=query(pb,_BRAND+'1',tb)
            expect('chromium_actual_profile_payload_b',(cam['status'],cam['body'].get('payload')),(200,{'name':'Cam Brand'}))
            expect('chromium_actual_response_fence_b',(cam['view'],cam['cache']),(tb,'no-store'))
            wrong=query(pb,_BRAND+'2',tb);missing=query(pb,_BRAND+'99',tb)
            expect('chromium_foreign_missing_identical',wrong,missing)
            expect('chromium_foreign_missing_hidden',(wrong['status'],wrong['body']),(404,{}))
            expect('chromium_revoked_equal_missing',query(pa,_BRAND+'1',ta),query(pa,_BRAND+'99',ta))
            expect('chromium_cross_context_view_denied',query(pb,_BRAND+'1',ta)['status'],409)
            expect('chromium_missing_view_denied',query(pa,_BRAND+'2')['status'],409)
            expect('chromium_forged_view_denied',query(pa,_BRAND+'2','0'*64)['status'],409)
            expect('chromium_forged_tenant_denied',query(pa,_BRAND+'2',ta,extra={'X-Tenant':'Cam'})['status'],400)
            expect('chromium_query_tenant_denied',query(pa,_BRAND+'2?tenant=Cam',ta)['status'],400)
            expect('chromium_forged_bearer_denied',query(pa,_BRAND+'2',ta,extra={'Authorization':'Bearer fixture-invalid-token'})['status'],400)
            write={'X-SMARTON-CSRF':'1','Content-Type':'application/json'}
            for method in ('POST','PUT','PATCH','DELETE'):
                blocked=query(pa,_BRAND+'2',ta,method=method,extra=write,body='{}')
                expect('chromium_forbidden_write_'+method,blocked['status'],405)
            expect('chromium_profile_unchanged',query(pa,_BRAND+'2',ta),own)
            expect('chromium_anonymous_session',query(pn,_STATUS)['status'],401)
            expect('chromium_anonymous_profile',query(pn,_BRAND+'2',ta)['status'],401)
            t=authority.issue(VerifiedIdentity('Lale','Okur',True));binding=generations.bootstrap()
            pointer=generations.begin(binding,0)
            assert generations.commit(binding,pointer.generation,_digest(t))==BrowserPointer(pointer.generation,_digest(t))
            c,pc=new_page(binding)
            try:
                old=status(pc)
                expect('chromium_rotation_old_tenant',query(pc,_BRAND+'2',old)['status'],200)
                signout=query(pc,'/v1/session/logout',old,method='POST',extra={'X-SMARTON-CSRF':'1'})
                expect('chromium_real_logout',(signout['status'],signout['body']),(200,{'authenticated':False}))
                expect('chromium_logout_db_revoked',authority.verify(t),None)
                expect('chromium_logout_no_profile',query(pc,_BRAND+'2',old)['status'],401)
                cleared=generations.read(binding);assert cleared.session_digest is None
                replacement=authority.issue(VerifiedIdentity('Çam','Okur',True))
                new=generations.begin(binding,cleared.generation)
                assert generations.commit(binding,new.generation,_digest(replacement))==BrowserPointer(new.generation,_digest(replacement))
                stable=[x for x in c.cookies(origin) if x['name']==_COOKIE]
                expect('chromium_stable_cookie_after_generation',len(stable)==1 and stable[0]['value']==binding,True)
                current=status(pc)
                expect('chromium_rotated_view_distinct',current!=old,True)
                expect('chromium_stale_view_rejected_same_browser',query(pc,_BRAND+'1',old)['status'],409)
                expect('chromium_actual_client_stale_generation',profile_client(pc,'brand',old),{'state':'AUTH_REQUIRED'})
                expect('chromium_actual_client_current_generation',profile_client(pc,'brand',current)['profile']['payload'],{'name':'Cam Brand'})
                expect('chromium_new_tenant_current',query(pc,_BRAND+'1',current)['body'].get('payload'),{'name':'Cam Brand'})
                expect('chromium_old_tenant_hidden_after_rotation',query(pc,_BRAND+'2',current)['status'],404)
                expect('chromium_other_context_unchanged',query(pa,_BRAND+'2',ta),own)
            finally:c.close()
        finally:
            anon.close();b.close();a.close();chrome.close()

if __name__=='__main__':
    from profile_019_harness import main
    main(browser_checks=True)
