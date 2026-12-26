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
    p=parse_qs(u.query,strict_parsing=True,keep_blank_values=True,max_num_fields=12);need(set(p)=={"client_id","response_type","scope","redirect_uri","state","nonce","code_challenge","code_challenge_method","acr_values","prompt"} and all(len(x)==1 for x in p.values()))
    v={k:x[0] for k,x in p.items()};need((v["client_id"],v["response_type"],v["scope"],v["redirect_uri"],v["code_challenge_method"],v["acr_values"],v["prompt"])==(audience,"code","openid",callback,"S256","2","login"))
    need(all(re.fullmatch(r"[A-Za-z0-9_-]{43}",v[k]) is not None for k in ("state","nonce","code_challenge")) and len({v[k] for k in ("state","nonce","code_challenge")})==3)
def otp(secret,counter):
    raw=hmac.digest(bytes.fromhex(secret),struct.pack(">Q",counter),"sha1");offset=raw[-1]&15
    return "%06d"%((int.from_bytes(raw[offset:offset+4],"big")&0x7fffffff)%1000000)
def run_native_precursors(plan,*,checkpoint,check):
    activation_guard();need(type(plan) is BrowserPlan and callable(checkpoint) and callable(check) and time.time()<plan.expires_at)
    from playwright.sync_api import sync_playwright
    hosts=[urlsplit(x).hostname for x in (ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN)]
    blocked=[]
    def allowed(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc in hosts:route.continue_()
        else:blocked.append(True);route.abort()
    rules="MAP "+hosts[0]+" "+plan.issuer_ip+", MAP "+hosts[1]+" "+plan.app_ip+", MAP "+hosts[2]+" "+plan.app_ip+", MAP * ~NOTFOUND"
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.ui_pin,"--host-resolver-rules="+rules,"--no-proxy-server"])
        try:
            for mode,site,aud,callback,action,user,choice in (
                ("customer",CUSTOMER_ORIGIN,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,"/consent",plan.customer,"CONSENT_PRECURSOR"),
                ("reviewer",REVIEW_ORIGIN,AUDIENCE,CALLBACK,"/review/decision",plan.reviewer,"REVIEW_PRECURSOR")):
                need(time.time()<plan.expires_at);ctx=browser.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allowed)
                try:
                    page=ctx.new_page();page.set_default_timeout(10000);r=page.goto(site+"/",wait_until="domcontentloaded");need(r is not None and r.status==404 and not blocked)
                    page.goto(site+"/login",wait_until="domcontentloaded");page.wait_for_url(AUTH+"?**");exact_authorize(page.url,audience=aud,callback=callback)
                    page.locator("input[name=username]").wait_for();page.locator("input[name=username]").fill(user.username);page.locator("input[name=password]").fill(user.password);page.locator("input[type=submit],button[type=submit]").first.click()
                    page.locator("input[name=otp]").wait_for();need(time.time()<plan.expires_at);page.locator("input[name=otp]").fill(otp(user.otp,int(time.time())//30));page.locator("input[type=submit],button[type=submit]").first.click()
                    page.wait_for_url(site+action);page.get_by_role("heading",name="Synthetic product test — no product authority",exact=True).wait_for()
                    form=page.locator("form[method=POST][action='"+action+"']");check(mode+"_native_mfa_and_exact_precursor_form",form.count()==1 and not blocked)
                    checkpoint(mode+"_INITIAL_NATIVE_AUTHENTICATED_NO_NEW_PRECURSOR")
                    with page.expect_response(lambda r:r.request.method=="POST" and r.url==site+action) as response:
                        form.locator("button[name=choice][value='"+choice+"']").click(no_wait_after=True)
                    r=response.value;check(mode+"_explicit_native_precursor",r.status==200 and r.headers.get(STATE_HEADER)=="TEST_PRECURSOR_RECORDED_NO_AUTHORITY" and not blocked)
                    checkpoint(mode+"_EXPLICIT_PRECURSOR_STORED")
                finally:ctx.close()
            return {"nativeCustomerAndReviewerUI":True,"requiresIndependentLocalPrecursorCount":True,"productConsentReceipt":False,"executionAuthorized":False,"providerCalls":0}
        finally:browser.close()
