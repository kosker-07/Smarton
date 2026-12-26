"""Actual private distinct reviewer browser, initial identity only (HOLD).
Keeps one fresh context alive for the later independently reviewed scoped
metadata action/step-up driver. No old precursor, customer cookie or action.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit
import base64,time
from internal.runtime.current115_product_test_native_identity import SyntheticUser,private_net,private_ip,need
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,REVIEW_ORIGIN,CALLBACK
from tests.deploy.current115_product_test_reviewer_native import gate,AUTH,INITIAL_PAGE,IDENTITY_COOKIE,commitment,INITIAL,opaque
from tests.deploy.current115_product_test_native_browser import exact_authorize,otp
@dataclass(frozen=True,slots=True,repr=False)
class ReviewerBrowserPlan:
    issuer_ip:str
    reviewer_ip:str
    ui_cidr:str
    issuer_pin:str
    reviewer_pin:str
    reviewer:SyntheticUser
    expires_at:int
    def __post_init__(self):
        n=private_net(self.ui_cidr);need(private_ip(self.issuer_ip,n)!=private_ip(self.reviewer_ip,n))
        need(type(self.reviewer) is SyntheticUser and self.reviewer.username.startswith("product-test-reviewer-") and type(self.expires_at) is int)
        for pin in (self.issuer_pin,self.reviewer_pin):
            need(type(pin) is str and len(base64.b64decode(pin,validate=True))==32 and base64.b64encode(base64.b64decode(pin)).decode("ascii")==pin)
        need(self.issuer_pin!=self.reviewer_pin)
@dataclass(frozen=True,slots=True,repr=False)
class ReviewerBrowserSession:
    page:object
    session_sha:str
@contextmanager
def reviewer_browser(plan,check):
    gate();need(type(plan) is ReviewerBrowserPlan and callable(check) and time.time()<plan.expires_at)
    from playwright.sync_api import sync_playwright
    hosts=(urlsplit(ISSUER).hostname,urlsplit(REVIEW_ORIGIN).hostname)
    blocked=[]
    def allowed(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc in hosts:route.continue_()
        else:blocked.append(True);route.abort()
    rules="MAP "+hosts[0]+" "+plan.issuer_ip+", MAP "+hosts[1]+" "+plan.reviewer_ip+", MAP * ~NOTFOUND"
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.reviewer_pin,"--host-resolver-rules="+rules,"--no-proxy-server"])
        try:
            ctx=browser.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allowed)
            try:
                page=ctx.new_page();page.set_default_timeout(10000)
                r=page.goto(REVIEW_ORIGIN+"/",wait_until="domcontentloaded");need(r is not None and r.status==404 and not blocked)
                page.goto(REVIEW_ORIGIN+"/login",wait_until="domcontentloaded");page.wait_for_url(AUTH+"?**");exact_authorize(page.url,audience=AUDIENCE,callback=CALLBACK)
                page.locator("input[name=username]").wait_for();page.locator("input[name=username]").fill(plan.reviewer.username);page.locator("input[name=password]").fill(plan.reviewer.password)
                page.locator("input[type=submit],button[type=submit]").first.click()
                page.locator("input[name=otp]").wait_for();need(time.time()<plan.expires_at);page.locator("input[name=otp]").fill(otp(plan.reviewer.otp,int(time.time())//30))
                with page.expect_response(lambda r:r.request.method=="GET" and urlsplit(r.url)._replace(query="",fragment="").geturl()==CALLBACK) as observed:
                    page.locator("input[type=submit],button[type=submit]").first.click()
                response=observed.value;need(response.status==303 and response.headers.get("x-smarton-product-test-state")=="REVIEWER_INITIAL_AUTHENTICATED")
                page.wait_for_url(REVIEW_ORIGIN+INITIAL_PAGE);page.get_by_role("heading",name="Independent reviewer authenticated — no product decision",exact=True).wait_for()
                check("actual_distinct_reviewer_initial_native_mfa_only",not blocked and time.time()<plan.expires_at)
                # Caller can only continue under separately accepted current
                # action scope and durable step-up; this browser has no form or
                # authority before those separately reviewed gates.
                rows=[x for x in ctx.cookies(REVIEW_ORIGIN) if x["name"]==IDENTITY_COOKIE]
                need(len(rows)==1 and rows[0]["httpOnly"] is True and rows[0]["secure"] is True and rows[0]["path"]=="/" and rows[0]["domain"]==hosts[1] and opaque(rows[0]["value"]))
                session_sha=commitment(INITIAL,"session",rows[0]["value"])
                yield ReviewerBrowserSession(page,session_sha)
                need(not blocked)
            finally:ctx.close()
        finally:browser.close()
