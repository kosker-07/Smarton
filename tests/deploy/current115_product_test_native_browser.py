"""Actual future isolated native browser precursor driver; default closed."""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
from urllib.parse import urlsplit,parse_qs
from ipaddress import IPv4Address,IPv4Network
import base64,hmac,os,re,struct,time
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CALLBACK
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,SyntheticUser,activation_guard,private_net,private_ip,need
ROOT=Path(__file__).resolve().parents[2]
AUTH=ISSUER+"/protocol/openid-connect/auth"
STATE_HEADER="x-smarton-product-test-state"
DIAGNOSTIC_STAGES=frozenset(("child_guard","plan_read","browser_guard","browser_launch","customer_context","customer_health","customer_login_navigation","customer_authorize_wait","customer_authorize_exact","customer_username","customer_password_submit","customer_otp_wait","customer_otp_submit","customer_callback_wait","customer_form_check","customer_auth_checkpoint","customer_action_submit","customer_action_checkpoint","reviewer_context","reviewer_health","reviewer_login_navigation","reviewer_authorize_wait","reviewer_authorize_exact","reviewer_username","reviewer_password_submit","reviewer_otp_wait","reviewer_otp_submit","reviewer_callback_wait","reviewer_form_check","reviewer_auth_checkpoint","reviewer_action_submit","reviewer_action_checkpoint","complete"))
HTTP_CATEGORIES=frozenset(("customer_health","customer_login","customer_callback","customer_form","customer_post","reviewer_health","reviewer_login","reviewer_callback","reviewer_form","reviewer_post","issuer_authorize","issuer_login"))
PAGE_CATEGORIES=frozenset(("unobserved","issuer_otp_rejected","issuer_otp_error","issuer_otp_form","issuer_required_action","issuer_username_error","issuer_username_form","issuer_error_page","issuer_other","app_callback","app_action","app_login","other"))
def native_login_page_category(page,*,site,callback,action):
    """Only finite native page category; never emit text/URL/credential values."""
    try:
        u=urlsplit(page.url);issuer=urlsplit(ISSUER);app=urlsplit(site)
        if (u.scheme,u.netloc)==(issuer.scheme,issuer.netloc):
            if u.path.startswith(issuer.path+"/login-actions/required-action") or any(page.locator(x).count()>0 for x in ("#kc-totp-settings-form","#kc-update-profile-form","#kc-passwd-update-form")):return "issuer_required_action"
            if page.locator("input[name=otp]").count()>0:
                if any(page.get_by_text(x,exact=True).count()>0 for x in ("Invalid authenticator code.","Invalid authenticator code","Invalid one-time password.")):return "issuer_otp_rejected"
                if any(page.locator(x).count()>0 for x in ("#input-error-otp-code","#input-error",".kc-feedback-text[aria-live]","[role=alert]")):return "issuer_otp_error"
                return "issuer_otp_form"
            if page.locator("input[name=username]").count()>0:
                return "issuer_username_error" if any(page.locator(x).count()>0 for x in ("#input-error","#input-error-username","[role=alert]")) else "issuer_username_form"
            if page.locator("#kc-error-message").count()>0:return "issuer_error_page"
            return "issuer_other"
        if (u.scheme,u.netloc)==(app.scheme,app.netloc):
            if u.path==urlsplit(callback).path:return "app_callback"
            if u.path==action:return "app_action"
            if u.path=="/login":return "app_login"
        return "other"
    except Exception:return "unobserved"
HTTP_STATES=frozenset(("INITIAL_NATIVE_LOGIN_REQUIRED","NATIVE_IDENTITY_VERIFIED","EXPLICIT_PRECURSOR_REQUIRED","TEST_PRECURSOR_RECORDED_NO_AUTHORITY","HOLD","unobserved","other"))
def classify_response(response,*,mode,site,action,callback):
    """Only numeric status and finite route/state category; no raw URL/header."""
    try:
        u=urlsplit(response.url);origin=urlsplit(site);issuer=urlsplit(ISSUER)
        if (u.scheme,u.netloc)==(origin.scheme,origin.netloc):
            if u.path=="/":category=mode+"_health"
            elif u.path=="/login":category=mode+"_login"
            elif u.path==urlsplit(callback).path:category=mode+"_callback"
            elif u.path==action:category=mode+("_post" if response.request.method=="POST" else "_form")
            else:return None
        elif (u.scheme,u.netloc)==(issuer.scheme,issuer.netloc):
            if u.path==urlsplit(AUTH).path:category="issuer_authorize"
            elif u.path.startswith(issuer.path+"/login-actions/"):category="issuer_login"
            else:return None
        else:return None
        status=response.status;need(type(status) is int and 100<=status<=599)
        value=response.headers.get(STATE_HEADER);state=value if value in HTTP_STATES else "unobserved" if value is None else "other"
        return category,status,state
    except Exception:return None

@dataclass(frozen=True,slots=True,repr=False)
class BrowserPlan:
    issuer_ip:str
    app_ip:str
    ui_cidr:str
    issuer_pin:str
    ui_pin:str
    customer:SyntheticUser
    reviewer:SyntheticUser
    expires_at:int
    def __post_init__(self):
        n=private_net(self.ui_cidr);need(private_ip(self.issuer_ip,n)!=private_ip(self.app_ip,n))
        for v in (self.issuer_pin,self.ui_pin):
            need(type(v) is str and len(base64.b64decode(v,validate=True))==32 and base64.b64encode(base64.b64decode(v)).decode()==v)
        need(self.issuer_pin!=self.ui_pin and type(self.customer) is type(self.reviewer) is SyntheticUser and self.customer.external_sub!=self.reviewer.external_sub and type(self.expires_at) is int)
def exact_authorize(url,*,audience,callback):
    u=urlsplit(url);a=urlsplit(AUTH);need((u.scheme,u.netloc,u.path,u.fragment)==(a.scheme,a.netloc,a.path,""))
    p=parse_qs(u.query,strict_parsing=True,keep_blank_values=True,max_num_fields=12);need(set(p)=={"client_id","response_type","scope","redirect_uri","state","nonce","code_challenge","code_challenge_method","acr_values","prompt","max_age"} and all(len(x)==1 for x in p.values()))
    v={k:x[0] for k,x in p.items()};need((v["client_id"],v["response_type"],v["scope"],v["redirect_uri"],v["code_challenge_method"],v["acr_values"],v["prompt"],v["max_age"])==(audience,"code","openid",callback,"S256","2","login","0"))
    need(all(re.fullmatch(r"[A-Za-z0-9_-]{43}",v[k]) is not None for k in ("state","nonce","code_challenge")) and len({v[k] for k in ("state","nonce","code_challenge")})==3)
def otp(secret,counter):
    raw=hmac.digest(secret.encode("ascii"),struct.pack(">Q",counter),"sha1");offset=raw[-1]&15
    return "%06d"%((int.from_bytes(raw[offset:offset+4],"big")&0x7fffffff)%1000000)
def run_native_precursors(plan,*,checkpoint,check,diagnostic_stage=None,diagnostic_http=None,diagnostic_page=None):
    def stage(name):
        if diagnostic_stage is not None:diagnostic_stage(name)
    stage("browser_guard");activation_guard();need(type(plan) is BrowserPlan and callable(checkpoint) and callable(check) and time.time()<plan.expires_at)
    from playwright.sync_api import sync_playwright
    hosts=[urlsplit(x).hostname for x in (ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN)]
    blocked=[]
    def allowed(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc in hosts:route.continue_()
        else:blocked.append(True);route.abort()
    rules="MAP "+hosts[0]+" "+plan.issuer_ip+", MAP "+hosts[1]+" "+plan.app_ip+", MAP "+hosts[2]+" "+plan.app_ip+", MAP * ~NOTFOUND"
    stage("browser_launch")
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.ui_pin,"--host-resolver-rules="+rules,"--no-proxy-server"])
        try:
            for mode,site,aud,callback,action,user,choice in (
                ("customer",CUSTOMER_ORIGIN,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,"/consent",plan.customer,"CONSENT_PRECURSOR"),
                ("reviewer",REVIEW_ORIGIN,AUDIENCE,CALLBACK,"/review/decision",plan.reviewer,"REVIEW_PRECURSOR")):
                stage(mode+"_context");need(time.time()<plan.expires_at);ctx=browser.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allowed)
                try:
                    page=ctx.new_page();page.set_default_timeout(10000)
                    def observe(response):
                        try:
                            value=classify_response(response,mode=mode,site=site,action=action,callback=callback)
                            if value is not None and diagnostic_http is not None:diagnostic_http(*value)
                        except Exception:pass
                    page.on("response",observe)
                    stage(mode+"_health");r=page.goto(site+"/",wait_until="domcontentloaded");need(r is not None and r.status==404 and not blocked)
                    stage(mode+"_login_navigation");page.goto(site+"/login",wait_until="domcontentloaded");stage(mode+"_authorize_wait");page.wait_for_url(AUTH+"?**");stage(mode+"_authorize_exact");exact_authorize(page.url,audience=aud,callback=callback)
                    stage(mode+"_username");page.locator("input[name=username]").wait_for();page.locator("input[name=username]").fill(user.username);page.locator("input[name=password]").fill(user.password);stage(mode+"_password_submit");page.locator("input[type=submit],button[type=submit]").first.click()
                    stage(mode+"_otp_wait");page.locator("input[name=otp]").wait_for();need(time.time()<plan.expires_at);page.locator("input[name=otp]").fill(otp(user.otp,int(time.time())//30));stage(mode+"_otp_submit");page.locator("input[type=submit],button[type=submit]").first.click()
                    stage(mode+"_callback_wait");page.wait_for_url(site+action);stage(mode+"_form_check");page.get_by_role("heading",name="Synthetic product test — no product authority",exact=True).wait_for()
                    form=page.locator("form[method=POST][action='"+action+"']");check(mode+"_native_mfa_and_exact_precursor_form",form.count()==1 and not blocked)
                    stage(mode+"_auth_checkpoint");checkpoint(mode+"_INITIAL_NATIVE_AUTHENTICATED_NO_NEW_PRECURSOR")
                    stage(mode+"_action_submit")
                    with page.expect_response(lambda r:r.request.method=="POST" and r.url==site+action) as response:
                        form.locator("button[name=choice][value='"+choice+"']").click(no_wait_after=True)
                    r=response.value;check(mode+"_explicit_native_precursor",r.status==200 and r.headers.get(STATE_HEADER)=="TEST_PRECURSOR_RECORDED_NO_AUTHORITY" and not blocked)
                    stage(mode+"_action_checkpoint");checkpoint(mode+"_EXPLICIT_PRECURSOR_STORED")
                except Exception:
                    try:
                        if diagnostic_page is not None:diagnostic_page(native_login_page_category(page,site=site,callback=callback,action=action))
                    except Exception:pass
                    raise
                finally:ctx.close()
            stage("complete");return {"nativeCustomerAndReviewerUI":True,"requiresIndependentLocalPrecursorCount":True,"productConsentReceipt":False,"executionAuthorized":False,"providerCalls":0}
        finally:browser.close()
