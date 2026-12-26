"""Unprivileged real Chromium, native password+TOTP, actual branded panel."""
import json,os,re,time,hmac,struct
from hashlib import sha1
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
HOST="smarton.4you-tech.com";ORIGIN="https://"+HOST
IDP="identity.smarton.4you-tech.com";ISSUER="https://"+IDP+"/realms/smarton-customers"
TEXT={"tr":("Türkçe","Giriş yap","Çıkış yap","Strateji","Bağlantılar"),"en":("English","Sign in","Sign out","Strategy","Connections")}
CHECKS=[]
def check(n,v):
    if not v or n in CHECKS:raise AssertionError(n)
    CHECKS.append(n)
    print("STACK_BROWSER_CHECK "+n,file=__import__("sys").stderr,flush=True)
def otp(secret,counter):
    digest=hmac.new(secret.encode(),struct.pack(">Q",counter),sha1).digest();i=digest[-1]&15
    return f"{(int.from_bytes(digest[i:i+4],'big')&0x7fffffff)%1000000:06d}"
def native_login_entry(page,lang,copy,label):
    """Actual UI only. One explicit read-only refresh if login is closed."""
    step=lambda s:print("STACK_BROWSER_STEP "+label+"_"+s,file=__import__("sys").stderr,flush=True)
    button=lambda x:page.get_by_role("button",name=x,exact=True)
    page.goto(ORIGIN+"/customer/",wait_until="domcontentloaded");step("panel_loaded")
    button(copy[0]).click()
    page.wait_for_function("lang=>document.documentElement.lang===lang",arg=lang);step("language_selected")
    translated=lambda k:page.evaluate("async ([l,k])=>(await import('/customer/locale.mjs')).text(l,k)",[lang,k])
    closed=translated("auth.sign_in_closed")
    page.wait_for_function("""([opened,closed])=>{const m=document.querySelector('main[aria-busy]'),b=document.querySelector('button.action.primary');return !!m&&m.getAttribute('aria-busy')==='false'&&!!b&&[opened,closed].includes(b.textContent)}""",arg=[copy[1],closed])
    if button(closed).count()==1:
        # Safe redacted status probe and actual customer's Refresh control,
        # not a direct /login call, credential replay, or strategy submission.
        status=page.evaluate("""async()=>{const r=await fetch('/login/status',{credentials:'same-origin',cache:'no-store',redirect:'error'});let available=null;try{const j=await r.json();if(typeof j.available==='boolean')available=j.available}catch{}return {status:r.status,available}}""")
        print("STACK_BROWSER_LOGIN_PROBE "+json.dumps({"label":label,"status":status["status"],"available":status["available"]}),file=__import__("sys").stderr,flush=True)
        step("login_closed_refresh_requested")
        button(translated("action.refresh")).click()
        page.wait_for_function("""opened=>{const m=document.querySelector('main[aria-busy]'),b=document.querySelector('button.action.primary');return !!m&&m.getAttribute('aria-busy')==='false'&&!!b&&!b.disabled&&b.textContent===opened}""",arg=copy[1])
    step("login_button_ready")
    button(copy[1]).click();step("login_clicked")
    page.wait_for_url(ISSUER+"/protocol/openid-connect/auth?**");step("native_authorize_url")
def main():
    assert os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_STACK_BROWSER_FIXTURE_ONLY")=="yes"
    args=json.loads(Path(os.environ["SMARTON_CURRENT115_BROWSER_PLAN"]).read_text())
    assert set(args)=={"customer_ip","identity_ip","pins","identities"}
    used={};last_key=None;own_tag=None
    with sync_playwright() as pw:
        chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+",".join(args["pins"]),"--host-resolver-rules=MAP "+HOST+" "+args["customer_ip"]+",MAP "+IDP+" "+args["identity_ip"]+",MAP * ~NOTFOUND"])
        try:
            cases=(("en","other-tenant","NONE","default_no_grant"),("tr","customer","NONE","own_tr"),("en","customer","QUEUED","own_en"),("en","other-tenant","NONE","other_tenant"),("tr","other-person","NONE","other_person"))
            focused=os.getenv("SMARTON_CURRENT115_OPTIMIZED_FOCUSED_CUSTOMER_FIXTURE_ONLY")=="yes"
            if focused:cases=(("tr","customer","NONE","own_tr"),)
            for lang,who,state,label in cases:
                text=TEXT[lang];creds=args["identities"][who]
                ctx=chrome.new_context(service_workers="block",locale="tr-TR" if lang=="tr" else "en-GB",reduced_motion="reduce",viewport={"width":390 if lang=="tr" else 1440,"height":900})
                page=ctx.new_page();page.set_default_timeout(25000)
                try:
                    button=lambda x:page.get_by_role("button",name=x,exact=True)
                    native_login_entry(page,lang,text,label)
                    q=urlsplit(page.url);check(label+"_actual_native_auth",q.scheme=="https" and q.netloc==IDP)
                    page.locator("input[name=username]").fill(creds["username"])
                    page.locator("input[name=password]").fill(creds["password"])
                    page.locator("input[type=submit],button[type=submit]").first.click()
                    page.locator("input[name=otp]").wait_for()
                    check(label+"_actual_password_requires_mfa",urlsplit(page.url).netloc==IDP)
                    while int(time.time())//30==used.get(who) or time.time()%30>26:time.sleep(.3)
                    counter=int(time.time())//30;used[who]=counter
                    page.locator("input[name=otp]").fill(otp(creds["otp"],counter))
                    page.locator("input[type=submit],button[type=submit]").first.click()
                    button(text[2]).wait_for(timeout=35000)
                    check(label+"_actual_signed_native_session",urlsplit(page.url).netloc==HOST and page.evaluate("async()=>await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json())").get("authenticated") is True)
                    session=page.evaluate("async()=>await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json())")
                    if own_tag is not None:
                        wrong=page.evaluate("async tag=>{const r=await fetch('/v1/customer/strategy/request-status',{cache:'no-store',headers:{'x-smarton-session-view':tag}});return r.status}",own_tag)
                        check(label+"_other_or_retired_view_tag_denied",wrong==409 and session["viewTag"]!=own_tag)
                    if who=="customer":own_tag=session["viewTag"]
                    say=lambda k:page.evaluate("async ([l,k])=>(await import('/customer/locale.mjs')).text(l,k)",[lang,k])
                    def query(p):
                        return page.evaluate("""async p=>{const s=await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json());const r=await fetch(p,{cache:'no-store',credentials:'same-origin',headers:{'x-smarton-session-view':s.viewTag}});return [r.status,await r.json()]}""",p)
                    page.get_by_role("navigation").get_by_role("button",name=text[3],exact=True).click()
                    path="/v1/customer/strategy/request-status"
                    row=page.locator("[data-strategy-request-state]")
                    def shown(wanted,tag):
                        page.wait_for_function("s=>document.querySelector('[data-strategy-request-state]')?.dataset.strategyRequestState===s",arg=wanted)
                        check(tag+"_scope_exact_status",query(path)==[200,{"state":wanted}])
                        check(tag+"_translated_display",row.inner_text()==say("strategy.request_state."+wanted))
                    shown(state,label)
                    if who!="customer":
                        with page.expect_response(lambda r:urlsplit(r.url).path=="/v1/customer/strategy/request" and r.request.method=="POST") as event:button(say("strategy.request")).click()
                        response=event.value;key=response.request.headers.get("x-smarton-request-key")
                        print("STACK_BROWSER_REQUEST "+json.dumps({"label":label,"status":response.status,"bodyless":response.request.post_data is None,"key_shape":type(key) is str and bool(re.fullmatch(r"[0-9a-f]{48}",key))}),file=__import__("sys").stderr,flush=True)
                        check(label+"_absent_queue_grant_exact_403",response.status==403 and response.request.post_data is None and type(key) is str and bool(re.fullmatch(r"[0-9a-f]{48}",key)))
                        # CDP response bytes can disappear after the UI rerenders;
                        # a distinct intentional negative request reads exact bytes
                        # in Chromium JS, never replay the prior key.
                        denial=page.evaluate("""async key=>{const s=await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json());const r=await fetch('/v1/customer/strategy/request',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'x-smarton-session-view':s.viewTag,'x-smarton-csrf':'1','x-smarton-request-key':key}});return [r.status,await r.json()]}""",os.urandom(24).hex())
                        check(label+"_independent_denial_exact_body",denial==[403,{}])
                        # Current UI intentionally discards the prior displayed
                        # read after denied submission. Only explicit refresh
                        # re-establishes authoritative NONE.
                        page.wait_for_function("v=>document.querySelector('.strategy-block [role=status]')?.textContent===v",arg=say("strategy.state.DENIED"))
                        check(label+"_denial_clears_stale_display",row.get_attribute("data-strategy-request-state")=="")
                        with page.expect_response(lambda r:urlsplit(r.url).path==path) as fresh:button(say("strategy.request_state.read")).click()
                        check(label+"_explicit_refresh_200",fresh.value.status==200)
                        shown("NONE",label+"_after_denial")
                    if label=="own_tr":
                        with page.expect_response(lambda r:urlsplit(r.url).path=="/v1/customer/strategy/request" and r.request.method=="POST") as event:button(say("strategy.request")).click()
                        response=event.value;last_key=response.request.headers.get("x-smarton-request-key")
                        print("STACK_BROWSER_REQUEST "+json.dumps({"label":label,"status":response.status,"bodyless":response.request.post_data is None,"key_shape":type(last_key) is str and bool(re.fullmatch(r"[0-9a-f]{48}",last_key))}),file=__import__("sys").stderr,flush=True)
                        check("native_tr_bodyless_customer_request",response.status==202 and response.request.post_data is None and type(last_key) is str and bool(re.fullmatch(r"[0-9a-f]{48}",last_key)))
                        with page.expect_response(lambda r:urlsplit(r.url).path==path):button(say("strategy.request_state.read")).click()
                        shown("QUEUED","own_tr_after_request")
                    draft=query("/v1/customer/strategy/approved-draft")
                    check(label+"_no_fake_or_cross_scope_draft",draft in ([404,{}],[403,{}]))
                    final=query("/v1/customer/strategy/final-status")
                    check(label+"_no_generation_or_execution_authorization",(final[0]==200 and final[1].get("generationAuthorized") is False and final[1].get("executionAuthorized") is False and final[1].get("state")!="ACCEPTED_SHOWN") or final in ([403,{}],[404,{}]))
                    page.get_by_role("navigation").get_by_role("button",name=text[4],exact=True).click()
                    source=query("/v1/customer/connections/status")
                    check(label+"_no_provider_request",source[0]==200 and source[1]["providerRequestMade"] is False and source[1]["readOnly"] is True)
                    check(label+"_responsive",page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                    button(text[2]).click();button(text[1]).wait_for()
                    check(label+"_signed_logout_closed",page.evaluate("async()=>{const r=await fetch('/v1/session/status',{cache:'no-store'});return r.status}")==401)
                finally:ctx.close()
        finally:chrome.close()
    report={"actual_native_customer_chromium":True,"passed":len(CHECKS),"checks":CHECKS,"failed":0,"request_key_sha256":__import__("hashlib").sha256(last_key.encode()).hexdigest(),"production":False}
    if focused:report["focused_optimized_source"]=True
    print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__":main()
