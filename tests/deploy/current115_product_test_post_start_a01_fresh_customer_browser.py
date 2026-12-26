"""Dormant exact fresh synthetic customer browser: login only, no request/action.

Independent host must supply the fixed private network and signed current
scope, observe the actual database row and reap the child at the deadline.
The gate is closed; this test child has no provider or product operation.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit
import base64,json,os,select,stat,sys,time
from internal.auth.session import _digest
from internal.runtime.current115_product_test_native_identity import SyntheticUser,canonical,digest,private_net,private_ip,need,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN
from tests.deploy.current115_product_test_native_browser import exact_authorize,otp
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import gate,CURRENT,SESSION
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_exchange import AUTH,opaque

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_FRESH_CUSTOMER_BROWSER_V1"
FIELDS=frozenset(("purpose","scope_sha","issuer_ip","customer_ip","ui_cidr","issuer_pin","customer_pin","customer","expires_at"))
EVENT=b"PRODUCT_TEST_POST_START_FRESH_CUSTOMER_READY "
RETIRED=b"PRODUCT_TEST_POST_START_FRESH_CUSTOMER_RETIRED\n"

def _hex(v):
    return type(v) is str and len(v)==64 and all(c in "0123456789abcdef" for c in v)

@dataclass(frozen=True,slots=True,repr=False)
class FreshCustomerBrowserPlan:
    scope_sha:str
    issuer_ip:str
    customer_ip:str
    ui_cidr:str
    issuer_pin:str
    customer_pin:str
    customer:SyntheticUser
    expires_at:int
    def __post_init__(self):
        n=private_net(self.ui_cidr);need(private_ip(self.issuer_ip,n)!=private_ip(self.customer_ip,n))
        need(_hex(self.scope_sha) and type(self.customer) is SyntheticUser and self.customer.username.startswith("product-test-customer-") and type(self.expires_at) is int)
        for pin in (self.issuer_pin,self.customer_pin):
            need(type(pin) is str and len(base64.b64decode(pin,validate=True))==32 and base64.b64encode(base64.b64decode(pin)).decode("ascii")==pin)
        need(self.issuer_pin!=self.customer_pin)

def parse_plan(raw,*,expected_sha,now):
    """Fixed synthetic input format; this parser is not an authority."""
    need(type(raw) is bytes and 0<len(raw)<=4096 and _hex(expected_sha) and digest(raw)==expected_sha)
    def pairs(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==FIELDS and raw==canonical(v) and v["purpose"]==PURPOSE)
    user=v["customer"];need(type(user) is dict and set(user)=={"external_sub","username","password","otp"})
    p=FreshCustomerBrowserPlan(v["scope_sha"],v["issuer_ip"],v["customer_ip"],v["ui_cidr"],v["issuer_pin"],v["customer_pin"],SyntheticUser(**user),v["expires_at"])
    need(type(now) is int and now<p.expires_at<=now+120)
    return p

def _ident(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def read_plan(path,expected_sha):
    gate();need(os.geteuid() not in (0,65534) and os.getgid()==os.getegid())
    p=Path(path);s=p.parent.lstat();a=p.lstat()
    need(p.is_absolute() and p.parent.resolve()==p.parent and p.name=="fresh-customer-plan.json" and stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,os.getegid(),0o750))
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=4096)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        b=os.fstat(fd);raw=os.pread(fd,4097,0);c=os.fstat(fd)
        need(_ident(a)==_ident(b)==_ident(c)==_ident(p.lstat()) and _ident(s)==_ident(p.parent.lstat()) and len(raw)==a.st_size)
    finally:os.close(fd)
    return parse_plan(raw,expected_sha=expected_sha,now=int(time.time()))

def session_digest_sha(cookie):
    """Match the independent callback's double-hash commitment, never raw cookie."""
    need(opaque(cookie));d=_digest(cookie);need(type(d) is bytes and len(d)==32);return sha256(d).hexdigest()

def ready_event(scope_sha,session_sha):
    need(_hex(scope_sha) and _hex(session_sha))
    return EVENT+scope_sha.encode("ascii")+b" "+session_sha.encode("ascii")+b"\n"

def _timeout(until):
    remaining=until-time.time();need(remaining>0);return min(10000,max(1,int(remaining*1000)))

@contextmanager
def fresh_customer_browser(plan,check):
    gate();need(type(plan) is FreshCustomerBrowserPlan and callable(check) and time.time()<plan.expires_at)
    from playwright.sync_api import sync_playwright
    hosts=(urlsplit(ISSUER).hostname,urlsplit(CUSTOMER_ORIGIN).hostname)
    blocked=[]
    def allowed(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc in hosts:route.continue_()
        else:blocked.append(True);route.abort()
    rules="MAP "+hosts[0]+" "+plan.issuer_ip+", MAP "+hosts[1]+" "+plan.customer_ip+", MAP * ~NOTFOUND"
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.customer_pin,"--host-resolver-rules="+rules,"--no-proxy-server"])
        try:
            ctx=browser.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allowed)
            try:
                page=ctx.new_page();page.set_default_timeout(_timeout(plan.expires_at))
                page.goto(CUSTOMER_ORIGIN+"/login",wait_until="domcontentloaded",timeout=_timeout(plan.expires_at))
                page.wait_for_url(AUTH+"?**",timeout=_timeout(plan.expires_at));exact_authorize(page.url,audience=CUSTOMER_AUDIENCE,callback=CUSTOMER_CALLBACK)
                page.locator("input[name=username]").wait_for(timeout=_timeout(plan.expires_at))
                page.locator("input[name=username]").fill(plan.customer.username,timeout=_timeout(plan.expires_at))
                page.locator("input[name=password]").fill(plan.customer.password,timeout=_timeout(plan.expires_at))
                page.locator("input[type=submit],button[type=submit]").first.click(timeout=_timeout(plan.expires_at))
                page.locator("input[name=otp]").wait_for(timeout=_timeout(plan.expires_at))
                page.locator("input[name=otp]").fill(otp(plan.customer.otp,int(time.time())//30),timeout=_timeout(plan.expires_at))
                with page.expect_response(lambda r:r.request.method=="GET" and urlsplit(r.url)._replace(query="",fragment="").geturl()==CUSTOMER_CALLBACK,timeout=_timeout(plan.expires_at)) as observed:
                    page.locator("input[type=submit],button[type=submit]").first.click(timeout=_timeout(plan.expires_at))
                response=observed.value;need(response.status==303 and response.headers.get("x-smarton-product-test-state")=="FRESH_CUSTOMER_AUTHENTICATED")
                page.wait_for_url(CUSTOMER_ORIGIN+CURRENT,timeout=_timeout(plan.expires_at))
                page.get_by_text("Identity verified. No request or strategy operation is authorized.",exact=True).wait_for(timeout=_timeout(plan.expires_at))
                need(page.locator("form").count()==0 and not blocked)
                rows=[x for x in ctx.cookies(CUSTOMER_ORIGIN) if x["name"]==SESSION]
                need(len(rows)==1 and rows[0]["httpOnly"] is True and rows[0]["secure"] is True and rows[0]["path"]=="/" and rows[0]["domain"]==hosts[1] and rows[0]["sameSite"]=="Lax")
                s=session_digest_sha(rows[0]["value"]);del rows
                check("actual_fresh_customer_native_mfa_only",time.time()<plan.expires_at and not blocked)
                yield s
                need(not blocked)
            finally:ctx.close()
        finally:browser.close()

def event(plan):
    gate()
    def check(name,ok):need(name=="actual_fresh_customer_native_mfa_only" and ok is True)
    with fresh_customer_browser(plan,check) as sha:
        sys.stdout.buffer.write(ready_event(plan.scope_sha,sha));sys.stdout.buffer.flush()
        left=plan.expires_at-time.time();need(left>0 and bool(select.select([sys.stdin.buffer],[],[],left)[0]))
        need(sys.stdin.buffer.readline(32)==b"RETIRE_ONLY\n" and time.time()<plan.expires_at)
    sys.stdout.buffer.write(RETIRED);sys.stdout.buffer.flush()
if __name__=="__main__":
    try:need(len(sys.argv)==3);event(read_plan(sys.argv[1],sys.argv[2]))
    except Exception:raise SystemExit(78) from None
