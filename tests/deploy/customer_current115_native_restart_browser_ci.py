"""Read-only re-login after actual all-container restart, no new strategy submission."""
import json,os,time
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from customer_current115_native_stack_browser_ci import HOST,ORIGIN,IDP,ISSUER,TEXT,otp,check,CHECKS

def main():
    assert os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_RESTART_BROWSER_FIXTURE_ONLY")=="yes"
    args=json.loads(Path(os.environ["SMARTON_CURRENT115_BROWSER_PLAN"]).read_text())
    assert set(args)=={"customer_ip","identity_ip","pins","identities"}
    # The original fixture already authenticated these identities. Do not repeat
    # a previously accepted TOTP counter even if full restart was very fast.
    old=int(time.time())//30
    while int(time.time())//30==old:time.sleep(.3)
    with sync_playwright() as pw:
        chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+",".join(args["pins"]),"--host-resolver-rules=MAP "+HOST+" "+args["customer_ip"]+",MAP "+IDP+" "+args["identity_ip"]+",MAP * ~NOTFOUND"])
        try:
            for lang,who,expected in (("tr","customer","QUEUED"),("en","other-tenant","NONE"),("tr","other-person","NONE")):
                prefix=who.replace("-","_");copy=TEXT[lang];creds=args["identities"][who]
                ctx=chrome.new_context(service_workers="block",locale="tr-TR" if lang=="tr" else "en-GB",reduced_motion="reduce",viewport={"width":390 if lang=="tr" else 1440,"height":900})
                page=ctx.new_page();page.set_default_timeout(25000)
                try:
                    button=lambda x:page.get_by_role("button",name=x,exact=True)
                    page.goto(ORIGIN+"/customer/",wait_until="domcontentloaded")
                    button(copy[0]).click();button(copy[1]).click();page.wait_for_url(ISSUER+"/protocol/openid-connect/auth?**")
                    check(prefix+"_actual_native_auth_after_restart",urlsplit(page.url).netloc==IDP)
                    page.locator("input[name=username]").fill(creds["username"]);page.locator("input[name=password]").fill(creds["password"])
                    page.locator("input[type=submit],button[type=submit]").first.click();page.locator("input[name=otp]").wait_for()
                    check(prefix+"_native_mfa_still_required",urlsplit(page.url).netloc==IDP)
                    while time.time()%30>26:time.sleep(.3)
                    page.locator("input[name=otp]").fill(otp(creds["otp"],int(time.time())//30));page.locator("input[type=submit],button[type=submit]").first.click()
                    button(copy[2]).wait_for(timeout=35000)
                    check(prefix+"_fresh_signed_session",page.evaluate("async()=>await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json())").get("authenticated") is True)
                    page.get_by_role("navigation").get_by_role("button",name=copy[3],exact=True).click()
                    page.wait_for_function("s=>document.querySelector('[data-strategy-request-state]')?.dataset.strategyRequestState===s",arg=expected)
                    def query(p):
                        return page.evaluate("""async p=>{const s=await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json());const r=await fetch(p,{cache:'no-store',credentials:'same-origin',headers:{'x-smarton-session-view':s.viewTag}});return [r.status,await r.json()]}""",p)
                    check(prefix+"_persistent_scope_exact_status",query("/v1/customer/strategy/request-status")==[200,{"state":expected}])
                    say=page.evaluate("async ([l,k])=>(await import('/customer/locale.mjs')).text(l,k)",[lang,"strategy.request_state."+expected])
                    check(prefix+"_translated_persistent_state",page.locator("[data-strategy-request-state]").inner_text()==say)
                    check(prefix+"_no_unverified_or_cross_scope_draft",query("/v1/customer/strategy/approved-draft") in ([404,{}],[403,{}]))
                    final=query("/v1/customer/strategy/final-status")
                    check(prefix+"_no_generation_or_execution_authority",(final[0]==200 and final[1].get("generationAuthorized") is False and final[1].get("executionAuthorized") is False and final[1].get("state")!="ACCEPTED_SHOWN") or final in ([403,{}],[404,{}]))
                    button(copy[2]).click();button(copy[1]).wait_for()
                    check(prefix+"_signed_logout_closed",page.evaluate("async()=>{const r=await fetch('/v1/session/status',{cache:'no-store'});return r.status}")==401)
                finally:ctx.close()
        finally:chrome.close()
    print(json.dumps({"actual_restart_native_browser":True,"passed":len(CHECKS),"checks":CHECKS,"failed":0,"provider_calls":0,"production":False},sort_keys=True),flush=True)
if __name__=="__main__":main()
