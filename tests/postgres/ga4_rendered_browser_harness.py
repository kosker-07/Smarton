"""Actual customer UI, real loopback HTTPS and committed synthetic PG16 receipt."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit
import os,time
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright
from internal.auth.session import VerifiedIdentity,_digest
from internal.auth.browser_generation import BrowserPointer

_COOKIE='__Host-smarton-browser-session'
_PATH='/v1/observations/ga4/latest'

def verify_ga4_browser(*,origin,cert,authority,generations,expected_a,expected_b,other_binding,expect):
    url=urlsplit(origin)
    if url.scheme!='https' or url.hostname!='127.0.0.1' or not url.port:raise AssertionError('fixture_origin')
    key=x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key()
    pin=b64encode(sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode('ascii')
    output=Path(os.environ.get('SMARTON_GA4_SCREENSHOTS','/tmp/smarton-ga4-screens'))
    output.mkdir(parents=True,exist_ok=True)
    with sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin])
        def new_page(binding,hold=False):
            ctx=chrome.new_context(service_workers='block',locale='en-GB',reduced_motion='reduce')
            ctx.route('**/*',lambda route:route.continue_() if route.request.url.startswith(origin+'/') else route.abort())
            ctx.add_cookies([{'name':_COOKIE,'value':binding,'domain':'127.0.0.1','path':'/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
            page=ctx.new_page();page.set_default_timeout(15000)
            if hold:
                # A genuine TLS-pinned fetch response is held only in a
                # test's JS timing shim. No fake response or network mock.
                page.add_init_script(script='''(() => {
                    const original=globalThis.fetch.bind(globalThis);
                    const state={arm:false,held:false,status:null,release:null};
                    Object.defineProperty(globalThis,'ga4DelayFixture',{value:state});
                    globalThis.fetch=async(...args)=>{
                      const url=new URL(typeof args[0]==='string'?args[0]:args[0].url,location.origin);
                      const hold=state.arm&&url.origin===location.origin&&url.pathname==='/v1/observations/ga4/latest';
                      if(hold)state.arm=false;
                      const response=await original(...args);
                      if(hold){state.status=response.status;state.held=true;await new Promise(resolve=>state.release=resolve);}
                      return response;
                    };
                })();''')
            resp=page.goto(origin+'/customer/',wait_until='domcontentloaded',timeout=30000)
            expect('ga4_dom_shell_'+str(new_page.n),resp.status,200)
            expect('ga4_dom_secure_'+str(new_page.n),page.evaluate('window.isSecureContext'),True)
            expect('ga4_dom_cookie_hidden_'+str(new_page.n),page.evaluate('name=>!document.cookie.includes(name)',_COOKIE),True)
            expect('ga4_dom_csp_'+str(new_page.n),"script-src 'self'" in (resp.headers.get('content-security-policy') or ''),True)
            new_page.n+=1
            page.get_by_role('button',name='Reports',exact=True).click()
            return ctx,page
        new_page.n=0
        def show(page):
            with page.expect_response(lambda r:urlsplit(r.url).path==_PATH) as response:
                page.get_by_role('button',name='View observation',exact=True).click()
            return response.value
        def cell(page,key):return page.locator('[data-ga4-key="'+key+'"] dd')
        def visible(page,key,txt):cell(page,key).get_by_text(txt,exact=True).wait_for()
        def cookie_for(d):
            binding=generations.bootstrap();ptr=generations.begin(binding,0)
            assert generations.commit(binding,ptr.generation,d)==BrowserPointer(ptr.generation,d)
            return binding
        # Isolated additional sessions; tests may logout/revoke without
        # changing the prior raw fixture's sessions or business rows.
        tok=authority.issue(VerifiedIdentity('Lale','Okur',True));digest=_digest(tok)
        binding=cookie_for(digest)
        context,page=new_page(binding,hold=True)
        other_context,other=new_page(other_binding)
        try:
            unavailable=show(other)
            expect('ga4_dom_real_404',unavailable.status,404)
            other.get_by_text('No verified observation available',exact=True).wait_for()
            expect('ga4_dom_missing_not_zero',cell(other,'sessions').inner_text(),'Not available')
            positive=show(page)
            expect('ga4_dom_real_positive',positive.status,200)
            page.get_by_text('Observed, not final',exact=True).wait_for()
            expect('ga4_dom_positive_count',cell(page,'sessions').inner_text(),str(expected_a['sessions']))
            expect('ga4_dom_property_local_day',cell(page,'day').inner_text(),expected_a['day'])
            expect('ga4_dom_observed_utc_label',page.get_by_text('Observed at (UTC)',exact=True).count(),1)
            expect('ga4_dom_report_local_label',page.get_by_text('Reporting date (property-local)',exact=True).count(),1)
            expect('ga4_dom_no_account_selector',page.locator('.ga4-block select,.ga4-block input').count(),0)
            page.set_viewport_size({'width':1440,'height':900})
            page.screenshot(path=str(output/'ga4-positive-1440.png'),animations='disabled')
            def visible_in_viewport(locator):
                return locator.evaluate('node=>{const r=node.getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight&&r.left>=0&&r.right<=innerWidth&&r.width>0&&r.height>0}')
            def mobile_selected(name,button,metric):
                page.set_viewport_size({'width':390,'height':844})
                page.get_by_role('button',name=name,exact=True).click()
                heading=page.locator('#view-title')
                expect('ga4_mobile_focus_'+name,heading.evaluate('node=>document.activeElement===node'),True)
                expect('ga4_mobile_heading_visible_'+name,visible_in_viewport(heading),True)
                expect('ga4_mobile_action_visible_'+name,visible_in_viewport(page.get_by_role('button',name=button,exact=True)),True)
                expect('ga4_mobile_sessions_visible_'+name,visible_in_viewport(cell(page,'sessions')),True)
                expect('ga4_mobile_metric_'+name,cell(page,'sessions').inner_text(),metric)
                # Keyboard users continue directly to the relevant action.
                page.keyboard.press('Tab')
                expect('ga4_mobile_tab_to_action_'+name,page.get_by_role('button',name=button,exact=True).evaluate('node=>document.activeElement===node'),True)
            mobile_selected('Reports','View observation',str(expected_a['sessions']))
            page.screenshot(path=str(output/'ga4-positive-en-390.png'),animations='disabled')
            page.screenshot(path=str(output/'ga4-positive-en-390-full.png'),full_page=True,animations='disabled')
            page.locator('.ga4-block').screenshot(path=str(output/'ga4-positive-en-390-card.png'),animations='disabled')
            page.set_viewport_size({'width':1440,'height':900})
            page.evaluate('window.scrollTo(0,0)')

            # Read positive data from actual backend and hold response; then
            # rotate the same stable cookie's server-side authenticated pointer.
            page.evaluate('() => ga4DelayFixture.arm=true')
            held_started=time.monotonic()
            page.get_by_role('button',name='View observation',exact=True).click()
            page.wait_for_function('() => ga4DelayFixture.held && typeof ga4DelayFixture.release==="function"')
            expect('ga4_dom_delayed_real_positive_status',page.evaluate('() => ga4DelayFixture.status'),200)
            old=generations.read(binding)
            assert generations.clear(binding,old.generation,digest) is not None
            replacement=authority.issue(VerifiedIdentity('Çam','Okur',True));newdigest=_digest(replacement)
            cleared=generations.read(binding);new=generations.begin(binding,cleared.generation)
            assert generations.commit(binding,new.generation,newdigest)==BrowserPointer(new.generation,newdigest)
            page.get_by_role('button',name='Refresh',exact=True).click()
            zero=show(page)
            expect('ga4_dom_real_zero',zero.status,200)
            page.get_by_text('Observed, not final',exact=True).wait_for()
            expect('ga4_dom_zero_count',cell(page,'sessions').inner_text(),'0')
            expect('ga4_dom_zero_day',cell(page,'day').inner_text(),expected_b['day'])
            expect('ga4_dom_delayed_response_released_before_timeout',time.monotonic()-held_started<7.5,True)
            page.evaluate('() => ga4DelayFixture.release()');page.wait_for_timeout(200)
            expect('ga4_dom_stale_positive_not_rendered',cell(page,'sessions').inner_text(),'0')
            expect('ga4_dom_old_cookie_binding_stable',next(x for x in context.cookies(origin) if x['name']==_COOKIE)['value']==binding,True)
            for width,height in ((1440,900),(390,844)):
                page.set_viewport_size({'width':width,'height':height})
                expect('ga4_dom_no_horizontal_overflow_'+str(width),page.evaluate('document.documentElement.scrollWidth<=innerWidth'),True)
                page.screenshot(path=str(output/('ga4-'+str(width)+'.png')),animations='disabled')
            page.get_by_role('button',name='Türkçe',exact=True).click()
            page.get_by_role('heading',name='GA4 oturumları',exact=True).wait_for()
            expect('ga4_dom_turkish_zero',cell(page,'sessions').inner_text(),'0')
            expect('ga4_dom_turkish_qualification',page.get_by_text('Gözlemlenen, kesinleşmemiş',exact=True).count(),1)
            mobile_selected('Raporlar','Gözlemi görüntüle','0')
            page.screenshot(path=str(output/'ga4-zero-tr-390.png'),animations='disabled')
            page.screenshot(path=str(output/'ga4-zero-tr-390-full.png'),full_page=True,animations='disabled')
            page.locator('.ga4-block').screenshot(path=str(output/'ga4-zero-tr-390-card.png'),animations='disabled')
            # A second genuine held response must not repaint after actual
            # customer-initiated logout.
            page.evaluate('() => {ga4DelayFixture.arm=true;ga4DelayFixture.held=false;ga4DelayFixture.release=null;}')
            page.get_by_role('button',name='Gözlemi görüntüle',exact=True).click()
            page.wait_for_function('() => ga4DelayFixture.held && typeof ga4DelayFixture.release==="function"')
            with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/session/logout') as logout:
                page.get_by_role('button',name='Çıkış yap',exact=True).click()
            expect('ga4_dom_real_logout_status',logout.value.status,200)
            expect('ga4_dom_logout_revoked_session',authority.verify(replacement),None)
            page.get_by_text('Doğrulanmış gözlem kullanılamıyor',exact=True).wait_for()
            page.evaluate('() => ga4DelayFixture.release()');page.wait_for_timeout(200)
            expect('ga4_dom_logout_no_stale_zero',cell(page,'sessions').inner_text(),'Veri yok')
            expect('ga4_dom_logout_no_day',cell(page,'day').inner_text(),'Veri yok')
        finally:
            other_context.close();context.close();chrome.close()

if __name__=='__main__':
    from ga4_customer_observation_harness import main
    main(browser_checks=True)

