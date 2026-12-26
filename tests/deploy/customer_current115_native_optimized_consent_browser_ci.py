"""Actual native optimized consent decline, no action authority or callback wire."""
import base64,hashlib,json,os,secrets,time
from pathlib import Path
from urllib.parse import parse_qs,urlencode,urlsplit
from playwright.sync_api import sync_playwright
from customer_current115_native_stack_browser_ci import IDP,otp,check,CHECKS

ISSUER="https://"+IDP+"/realms/smarton-ga4-consent"
CLIENT="smarton-ga4-consent"
REDIRECT="https://consent.smarton.4you-tech.com/ga4/callback"
SCOPE="smarton_fixture_consent_denial"
PRESENTATION="Disposable consent denial check; no collection authority"
def main():
    assert os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_OPTIMIZED_CONSENT_BROWSER_FIXTURE_ONLY")=="yes"
    p=json.loads(Path(os.environ["SMARTON_CURRENT115_BROWSER_PLAN"]).read_text())
    assert set(p)=={"identity_ip","identity_pin","user","label"} and p["label"] in ("initial","restart")
    label=p["label"];u=p["user"]
    verifier=secrets.token_urlsafe(32);state=secrets.token_urlsafe(32);nonce=secrets.token_urlsafe(32)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    args={"response_type":"code","client_id":CLIENT,"redirect_uri":REDIRECT,"scope":"openid "+SCOPE,"state":state,"nonce":nonce,"code_challenge":challenge,"code_challenge_method":"S256","prompt":"consent"}
    observed={}
    # Do not load or submit anything to the future consent callback service.
    # Chromium intercepts the expected native decline redirect before DNS.
    def intercept(route):
        target=urlsplit(route.request.url);q=parse_qs(target.query)
        observed.update(exact=target._replace(query="").geturl()==REDIRECT and not target.fragment,state=q.get("state")==[state],issuer=q.get("iss")==[ISSUER],denied=q.get("error")==["access_denied"],no_code="code" not in q)
        route.abort()
    with sync_playwright() as pw:
        chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+p["identity_pin"],"--host-resolver-rules=MAP "+IDP+" "+p["identity_ip"]+",MAP * ~NOTFOUND"])
        try:
            ctx=chrome.new_context(service_workers="block",locale="en-GB")
            page=ctx.new_page();page.set_default_timeout(30000)
            page.route(REDIRECT+"?**",intercept)
            page.goto(ISSUER+"/protocol/openid-connect/auth?"+urlencode(args),wait_until="domcontentloaded")
            page.locator("input[name=username]").wait_for()
            check(label+"_optimized_consent_actual_native_username_form",urlsplit(page.url).netloc==IDP and not observed)
            page.locator("input[name=username]").fill(u["username"]);page.locator("input[name=password]").fill(u["password"])
            page.locator("input[type=submit],button[type=submit]").first.click()
            page.locator("input[name=otp]").wait_for()
            check(label+"_optimized_consent_password_alone_no_code",urlsplit(page.url).netloc==IDP and not observed)
            if label=="restart":
                old=int(time.time())//30
                while int(time.time())//30==old:time.sleep(.3)
            while time.time()%30>26:time.sleep(.3)
            page.locator("input[name=otp]").fill(otp(u["otp"],int(time.time())//30))
            page.locator("input[type=submit],button[type=submit]").first.click()
            accept=page.locator("button[name=accept],input[name=accept]");cancel=page.locator("button[name=cancel],input[name=cancel]")
            cancel.wait_for()
            check(label+"_optimized_consent_MFA_stops_at_explicit_review",urlsplit(page.url).netloc==IDP and not observed and accept.is_visible() and cancel.is_visible())
            check(label+"_optimized_consent_exact_fixture_scope_presentation",PRESENTATION in page.locator("body").inner_text())
            form=urlsplit(cancel.evaluate("e=>e.form.action"))
            action_path="/realms/smarton-ga4-consent/login-actions/consent"
            check(label+"_optimized_consent_actual_form_action_fixed_realm_client",form.scheme=="https" and form.netloc==IDP and form.path==action_path and parse_qs(form.query).get("client_id")==[CLIENT] and not form.fragment)
            # Use the exact rendered native cancel form in the same Chromium
            # page/cookie context. Manual redirect is essential: the real
            # customer consent callback is deliberately not provisioned here.
            with page.expect_response(lambda r:urlsplit(r.url).path==action_path and r.request.method=="POST") as action_event:
                manual=cancel.evaluate("""async e=>{const f=e.form,fields=new FormData(f,e);if(!fields.has('cancel')||fields.has('accept'))throw Error('fixture cancel submitter');const body=new URLSearchParams();for(const [k,v] of fields){if(typeof v!=='string')throw Error('fixture form field');body.append(k,v)}const r=await fetch(f.action,{method:'POST',body,credentials:'same-origin',mode:'same-origin',cache:'no-store',redirect:'manual'});return {type:r.type,status:r.status,redirected:r.redirected}}""")
            response=action_event.value
            location=response.header_value("location") or ""
            target=urlsplit(location);params=parse_qs(target.query)
            check(label+"_optimized_consent_actual_POST_decline_redirect",response.status in (302,303) and target._replace(query="").geturl()==REDIRECT and not target.fragment and params.get("state")==[state] and params.get("iss")==[ISSUER] and params.get("error")==["access_denied"] and "code" not in params)
            page.wait_for_timeout(250)
            check(label+"_optimized_consent_native_decline_no_code_no_callback_wire",manual=={"type":"opaqueredirect","status":0,"redirected":False} and not observed and urlsplit(page.url).netloc==IDP)
            ctx.close()
        finally:chrome.close()
    print(json.dumps({"actual_optimized_native_consent_decline":True,"label":label,"passed":len(CHECKS),"checks":CHECKS,"failed":0,"collection_authorized":False,"external":0,"production":False}),flush=True)
if __name__=="__main__":main()
