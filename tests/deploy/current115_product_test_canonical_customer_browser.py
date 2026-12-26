"""Future genuine native canonical request browser, no prior precursor receipt.
Source pins closed; supervisor independently verifies real PG request row.
"""
from dataclasses import dataclass
from urllib.parse import urlsplit
from ipaddress import IPv4Network
import base64,time
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,SyntheticUser,private_net,private_ip,need
from internal.runtime.current115_product_test_canonical_binding import gate
from current115_product_test_native_browser import exact_authorize,otp,AUTH
BROWSER_STAGES=frozenset(("child_guard","plan_read","guard","launch","context","health","login_navigation","authorize_wait","authorize_exact","username","password_submit","otp_wait","otp_submit","callback_wait","form_check","auth_checkpoint","request_submit","request_checkpoint","complete"))
HTTP_STATES=frozenset(("HOLD","NATIVE_LOGIN_REQUIRED","CANONICAL_CUSTOMER_AUTHENTICATED","EXPLICIT_CANONICAL_REQUEST_REQUIRED","CANONICAL_REQUEST_QUEUED","CANONICAL_REQUEST_UNKNOWN_HOLD","unobserved","other"))
HTTP_ROUTES=frozenset(("health","login","callback","form","request","issuer_authorize","issuer_login"))
def response_category(response):
    try:
        u=urlsplit(response.url);site=urlsplit(CUSTOMER_ORIGIN);issuer=urlsplit(ISSUER)
        if (u.scheme,u.netloc)==(site.scheme,site.netloc):
            if u.path=="/":key="health"
            elif u.path=="/login":key="login"
            elif u.path==urlsplit(CUSTOMER_CALLBACK).path:key="callback"
            elif u.path=="/request/strategy":key="request" if response.request.method=="POST" else "form"
            else:return None
        elif (u.scheme,u.netloc)==(issuer.scheme,issuer.netloc):
            if u.path==urlsplit(AUTH).path:key="issuer_authorize"
            elif u.path.startswith(issuer.path+"/login-actions/"):key="issuer_login"
            else:return None
        else:return None
        status=response.status;need(type(status) is int and 100<=status<=599);v=response.headers.get("x-smarton-product-test-state")
        return key,status,v if v in HTTP_STATES else "unobserved" if v is None else "other"
    except Exception:return None
@dataclass(frozen=True,slots=True,repr=False)
class CustomerPlan:
    issuer_ip:str
    customer_ui_ip:str
    ui_cidr:str
    issuer_pin:str
    customer_pin:str
    customer:SyntheticUser
    expires_at:int
    def __post_init__(self):
        n=private_net(self.ui_cidr);need(private_ip(self.issuer_ip,n)!=private_ip(self.customer_ui_ip,n))
        need(type(self.customer) is SyntheticUser and self.customer.username.startswith("product-test-customer-") and type(self.expires_at) is int)
        for x in (self.issuer_pin,self.customer_pin):need(type(x) is str and len(base64.b64decode(x,validate=True))==32 and base64.b64encode(base64.b64decode(x)).decode()==x)
        need(self.issuer_pin!=self.customer_pin)
def run_customer(plan,*,checkpoint,check,diagnostic_stage=None,diagnostic_http=None):
    def stage(name):
        if diagnostic_stage is not None:diagnostic_stage(name)
    stage("guard");gate();need(type(plan) is CustomerPlan and callable(checkpoint) and callable(check) and time.time()<plan.expires_at)
    from playwright.sync_api import sync_playwright
    hosts=(urlsplit(ISSUER).hostname,urlsplit(CUSTOMER_ORIGIN).hostname);blocked=[]
    def allow(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc in hosts:route.continue_()
        else:blocked.append(True);route.abort()
    rules="MAP "+hosts[0]+" "+plan.issuer_ip+", MAP "+hosts[1]+" "+plan.customer_ui_ip+", MAP * ~NOTFOUND"
    stage("launch")
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.customer_pin,"--host-resolver-rules="+rules,"--no-proxy-server"])
        try:
            stage("context");ctx=browser.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allow)
            page=ctx.new_page();page.set_default_timeout(10000)
            def observe(response):
                try:
                    v=response_category(response)
                    if v is not None and diagnostic_http is not None:diagnostic_http(*v)
                except Exception:pass
            page.on("response",observe)
            stage("health");r=page.goto(CUSTOMER_ORIGIN+"/",wait_until="domcontentloaded");need(r is not None and r.status==404 and not blocked)
            stage("login_navigation");page.goto(CUSTOMER_ORIGIN+"/login",wait_until="domcontentloaded");stage("authorize_wait");page.wait_for_url(AUTH+"?**");stage("authorize_exact");exact_authorize(page.url,audience=CUSTOMER_AUDIENCE,callback=CUSTOMER_CALLBACK)
            stage("username");page.locator("input[name=username]").wait_for();page.locator("input[name=username]").fill(plan.customer.username);page.locator("input[name=password]").fill(plan.customer.password);stage("password_submit");page.locator("input[type=submit],button[type=submit]").first.click()
            stage("otp_wait");page.locator("input[name=otp]").wait_for();need(time.time()<plan.expires_at);page.locator("input[name=otp]").fill(otp(plan.customer.otp,int(time.time())//30));stage("otp_submit");page.locator("input[type=submit],button[type=submit]").first.click()
            stage("callback_wait");page.wait_for_url(CUSTOMER_ORIGIN+"/request/strategy");stage("form_check");page.get_by_role("heading",name="Request a synthetic strategy draft — no execution authority",exact=True).wait_for()
            check("actual_genuine_native_customer_request_form",not blocked)
            stage("auth_checkpoint");checkpoint("CUSTOMER_NATIVE_PG_SESSION_NO_REQUEST")
            stage("request_submit")
            with page.expect_response(lambda r:r.request.method=="POST" and r.url==CUSTOMER_ORIGIN+"/request/strategy") as result:
                page.get_by_role("button",name="Request strategy draft",exact=True).click(no_wait_after=True)
            r=result.value;check("actual_explicit_canonical_request_ui_queued",r.status==202 and r.headers.get("x-smarton-product-test-state")=="CANONICAL_REQUEST_QUEUED" and not blocked)
            stage("request_checkpoint");checkpoint("CUSTOMER_CANONICAL_REQUEST_COMMITTED_QUEUED")
            stage("complete");return {"actualCustomerRequestUI":True,"requiresIndependentPGWitness":True,"executionAuthorized":False,"productReceipt":False}
        finally:browser.close()
