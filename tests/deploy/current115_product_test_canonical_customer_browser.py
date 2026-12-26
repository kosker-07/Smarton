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
def run_customer(plan,*,checkpoint,check):
    gate();need(type(plan) is CustomerPlan and callable(checkpoint) and callable(check) and time.time()<plan.expires_at)
    from playwright.sync_api import sync_playwright
    hosts=(urlsplit(ISSUER).hostname,urlsplit(CUSTOMER_ORIGIN).hostname);blocked=[]
    def allow(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc in hosts:route.continue_()
        else:blocked.append(True);route.abort()
    rules="MAP "+hosts[0]+" "+plan.issuer_ip+", MAP "+hosts[1]+" "+plan.customer_ui_ip+", MAP * ~NOTFOUND"
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.customer_pin,"--host-resolver-rules="+rules,"--no-proxy-server"])
        try:
            ctx=browser.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allow)
            page=ctx.new_page();page.set_default_timeout(10000)
            r=page.goto(CUSTOMER_ORIGIN+"/",wait_until="domcontentloaded");need(r is not None and r.status==404 and not blocked)
            page.goto(CUSTOMER_ORIGIN+"/login",wait_until="domcontentloaded");page.wait_for_url(AUTH+"?**");exact_authorize(page.url,audience=CUSTOMER_AUDIENCE,callback=CUSTOMER_CALLBACK)
            page.locator("input[name=username]").wait_for();page.locator("input[name=username]").fill(plan.customer.username);page.locator("input[name=password]").fill(plan.customer.password);page.locator("input[type=submit],button[type=submit]").first.click()
            page.locator("input[name=otp]").wait_for();need(time.time()<plan.expires_at);page.locator("input[name=otp]").fill(otp(plan.customer.otp,int(time.time())//30));page.locator("input[type=submit],button[type=submit]").first.click()
            page.wait_for_url(CUSTOMER_ORIGIN+"/request/strategy");page.get_by_role("heading",name="Request a synthetic strategy draft — no execution authority",exact=True).wait_for()
            check("actual_genuine_native_customer_request_form",not blocked)
            checkpoint("CUSTOMER_NATIVE_PG_SESSION_NO_REQUEST")
            with page.expect_response(lambda r:r.request.method=="POST" and r.url==CUSTOMER_ORIGIN+"/request/strategy") as result:
                page.get_by_role("button",name="Request strategy draft",exact=True).click(no_wait_after=True)
            r=result.value;check("actual_explicit_canonical_request_ui_queued",r.status==202 and r.headers.get("x-smarton-product-test-state")=="CANONICAL_REQUEST_QUEUED" and not blocked)
            checkpoint("CUSTOMER_CANONICAL_REQUEST_COMMITTED_QUEUED")
            return {"actualCustomerRequestUI":True,"requiresIndependentPGWitness":True,"executionAuthorized":False,"productReceipt":False}
        finally:browser.close()
