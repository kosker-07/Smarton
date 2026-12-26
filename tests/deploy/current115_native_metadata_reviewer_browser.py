"""Source-only actual native reviewer browser composition for future scratch.

No execution is allowed until independent reviewed-profile pins are accepted.
A trusted supervisor supplies synthetic reviewer-only plan and starts fresh
canonical scope AFTER initial login. Nothing here calls DB/metadata/provider
RPCs or invents action evidence. UI result must be independently verified
against the actual durable reviewer decision store.
"""
from dataclasses import dataclass
from hashlib import sha1
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
from urllib.parse import urlsplit,parse_qs
import base64,hmac,os,re,struct,time
from internal.runtime.current115_metadata_reviewer_native_identity import ISSUER,AUDIENCE,CALLBACK,ACTION_PATH,CHOICES

ROOT=Path(__file__).resolve().parents[2]
PROFILE_PINS=() # explicit independent review required
ORIGIN="https://metadata-reviewer.smarton.invalid"
UI="metadata-reviewer.smarton.invalid"
IDP="identity.metadata-reviewer.smarton.invalid"
WAITING="Independent reviewer authenticated; awaiting independently opened metadata review."
DIAGNOSTIC_STAGES=["child_guard","plan_read","plan_validate","ipc_directories","browser_guard","browser_launch","context_create","preauth_health_navigation","initial_ui_navigation","initial_authorize_wait","initial_authorize_exact","initial_username_form","initial_password_submit","initial_otp_form","initial_otp_submit","initial_callback_wait","initial_waiting_message","initial_identity_check","initial_ipc_checkpoint","fresh_otp_wait","scope_wait","review_navigation","form_check","form_checkpoint","action_submit","action_checkpoint","stepup_authorize_wait","stepup_authorize_exact","stepup_username_form","stepup_password_submit","stepup_otp_form","stepup_otp_submit","stepup_callback_wait","callback_checkpoint","callback_replay","form_replay","complete"]
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("native reviewer browser HOLD")
def guard():
    need(os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY")=="yes" and bool(PROFILE_PINS))
    for path,want in PROFILE_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def pin(v):
    try:return type(v) is str and len(v)==44 and len(base64.b64decode(v,validate=True))==32 and base64.b64encode(base64.b64decode(v,validate=True)).decode()==v
    except Exception:return False
def opaque(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{32,128}",v) is not None
def private(v,n):
    ip=IPv4Address(v);need(str(ip)==v and ip in n and ip not in (n.network_address,n.broadcast_address));return ip
@dataclass(frozen=True,slots=True,repr=False)
class BrowserPlan:
    issuer_ip:str
    ui_ip:str
    ui_cidr:str
    issuer_pin:str
    ui_pin:str
    username:str
    password:str
    otp_secret:str
    operator_until:int
    def __post_init__(self):
        n=IPv4Network(self.ui_cidr,strict=True);need(str(n)==self.ui_cidr and any(n.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
        need(private(self.issuer_ip,n)!=private(self.ui_ip,n) and pin(self.issuer_pin) and pin(self.ui_pin) and self.issuer_pin!=self.ui_pin)
        need(type(self.username) is str and re.fullmatch(r"fixture-metadata-reviewer-[a-f0-9]{12}",self.username) is not None and type(self.password) is str and re.fullmatch(r"[A-Za-z0-9_-]{35,100}-Az1!",self.password) is not None and type(self.otp_secret) is str and re.fullmatch(r"[a-f0-9]{40}",self.otp_secret) is not None)
        need(type(self.operator_until) is int)
@dataclass(frozen=True,slots=True,repr=False)
class CurrentScopeReady:
    """Trusted supervisor witness, not a role/decision/approval."""
    intent_sha:str
    lease_until:int
    def __post_init__(self):need(type(self.intent_sha) is str and re.fullmatch(r"[a-f0-9]{64}",self.intent_sha) is not None and type(self.lease_until) is int)
def exact_authorize(url):
    p=urlsplit(url);need(p._replace(query="").geturl()==ISSUER+"/protocol/openid-connect/auth" and not p.fragment)
    q=parse_qs(p.query,strict_parsing=True,keep_blank_values=True,max_num_fields=12)
    need(set(q)=={"response_type","client_id","redirect_uri","scope","state","nonce","code_challenge","code_challenge_method","prompt","max_age","acr_values"} and all(len(v)==1 for v in q.values()))
    need({k:q[k][0] for k in ("response_type","client_id","redirect_uri","scope","code_challenge_method","prompt","max_age","acr_values")}=={"response_type":"code","client_id":AUDIENCE,"redirect_uri":CALLBACK,"scope":"openid","code_challenge_method":"S256","prompt":"login","max_age":"0","acr_values":"2"})
    fields=tuple(q[k][0] for k in ("state","nonce","code_challenge"));need(all(opaque(x) for x in fields) and len(fields[2])==43 and len(set(fields))==3);return fields
def otp(secret,counter):
    digest=hmac.new(secret.encode("ascii"),struct.pack(">Q",counter),sha1).digest();i=digest[-1]&15
    return f"{(int.from_bytes(digest[i:i+4],'big')&0x7fffffff)%1000000:06d}"

def action_response_category(response):
    # Only the exact existing status and fixed state header category. Never
    # return raw headers/body/URL or use this diagnostic as authority.
    try:
        status=response.status
        if type(status) is not int or not 100<=status<=599:status=None
        value=response.headers.get("x-smarton-review-state")
        state=value if value in ("STEP_UP_REQUIRED","NO_APPROVAL_OR_HOLD","HOLD") else ("missing" if value is None else "other")
        return status,state
    except Exception:return None,"unobserved"

def preauth_ui_health(page,blocked):
    """One unauthenticated same-origin GET before the original login path."""
    response=page.goto(ORIGIN+"/",wait_until="domcontentloaded")
    need(response is not None and response.status==404 and page.url==ORIGIN+"/" and not blocked)

def run_browser(plan,*,wait_current_scope,checkpoint,check,choice,diagnostic_stage=None,diagnostic_response=None):
    """Actual UI clicks only; wait_current_scope must be trusted supervisor IPC.
    Initial native auth happens BEFORE fresh A01 claim. Caller verifies actual
    durable scope/decision in DB; this function cannot establish authority.
    """
    def stage(name):
        if diagnostic_stage is not None:diagnostic_stage(name)
    stage("browser_guard")
    guard();need(type(plan) is BrowserPlan and callable(wait_current_scope) and callable(checkpoint) and callable(check) and choice in CHOICES and time.time()<plan.operator_until)
    from playwright.sync_api import sync_playwright
    blocked=[]
    def allowed(route):
        p=urlsplit(route.request.url)
        if p.scheme=="https" and p.netloc in (UI,IDP):route.continue_()
        else:blocked.append(True);route.abort()
    def login(page,until,prefix):
        need(time.time()<until)
        stage(prefix+"_authorize_wait");page.wait_for_url(ISSUER+"/protocol/openid-connect/auth?**")
        stage(prefix+"_authorize_exact");oauth=exact_authorize(page.url)
        stage(prefix+"_username_form");page.locator("input[name=username]").wait_for();page.locator("input[name=username]").fill(plan.username)
        page.locator("input[name=password]").fill(plan.password)
        stage(prefix+"_password_submit");page.locator("input[type=submit],button[type=submit]").first.click()
        stage(prefix+"_otp_form");page.locator("input[name=otp]").wait_for();need(time.time()<until)
        counter=int(time.time())//30;page.locator("input[name=otp]").fill(otp(plan.otp_secret,counter))
        stage(prefix+"_otp_submit");page.locator("input[type=submit],button[type=submit]").first.click()
        return oauth,counter
    stage("browser_launch")
    with sync_playwright() as pw:
        chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+plan.issuer_pin+","+plan.ui_pin,"--host-resolver-rules=MAP "+IDP+" "+plan.issuer_ip+",MAP "+UI+" "+plan.ui_ip+",MAP * ~NOTFOUND"])
        try:
            stage("context_create");ctx=chrome.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allowed)
            page=ctx.new_page();page.set_default_timeout(10000)
            stage("preauth_health_navigation");preauth_ui_health(page,blocked)
            stage("initial_ui_navigation");page.goto(ORIGIN+ACTION_PATH,wait_until="domcontentloaded")
            first,counter=login(page,plan.operator_until,"initial")
            stage("initial_callback_wait");page.wait_for_url(ORIGIN+ACTION_PATH)
            stage("initial_waiting_message");page.get_by_text(WAITING,exact=True).wait_for()
            stage("initial_identity_check");check("actual_native_reviewer_initial_identity_only",not blocked and page.locator("form[action='"+ACTION_PATH+"']").count()==0)
            stage("initial_ipc_checkpoint");checkpoint("INITIAL_AUTHENTICATED")
            # OTP policy forbids reuse. Wait for a fresh counter BEFORE the
            # supervisor starts the short new A01 lease, never after claim.
            stage("fresh_otp_wait")
            while int(time.time())//30==counter:
                need(time.time()+1<plan.operator_until);time.sleep(.1)
            stage("scope_wait");scope=wait_current_scope();need(type(scope) is CurrentScopeReady and time.time()<scope.lease_until<=plan.operator_until)
            page.set_default_timeout(min(10000,max(1,int((scope.lease_until-time.time())*1000))))
            stage("review_navigation");page.goto(ORIGIN+ACTION_PATH,wait_until="domcontentloaded")
            stage("form_check");page.get_by_role("heading",name="Metadata-only review",exact=True).wait_for()
            form=page.locator("form[method=POST][action='"+ACTION_PATH+"']")
            check("actual_exact_current_intent_display_and_action_fields",form.count()==1 and page.get_by_text(scope.intent_sha,exact=True).count()==1 and form.locator("input[type=hidden][name=state_token]").count()==1 and form.locator("input[type=hidden][name=csrf_token]").count()==1)
            stage("form_checkpoint");checkpoint("FORM_OPENED")
            # Exact original hidden state retained ONLY in synthetic browser
            # memory for denial/replay proof; no logging, file or root output.
            original_form={"state_token":form.locator("input[name=state_token]").input_value(),"csrf_token":form.locator("input[name=csrf_token]").input_value(),"choice":choice}
            need(all(opaque(original_form[k]) for k in ("state_token","csrf_token")))
            # Actual human-equivalent native UI submit. Never read hidden raw
            # tokens nor dispatch a direct RPC/fabricated receipt.
            stage("action_submit")
            with page.expect_response(lambda response: response.request.method=="POST" and response.url==ORIGIN+ACTION_PATH) as action:
                form.locator("button[name=choice][value='"+choice+"']").click(no_wait_after=True)
            response=action.value
            if diagnostic_response is not None:diagnostic_response(*action_response_category(response))
            if choice=="DENY_METADATA_ONLY":
                check("actual_explicit_denial_no_stepup",response.status==200 and response.headers.get("x-smarton-review-state")=="NO_APPROVAL_OR_HOLD" and not blocked)
                return {"actualUiDenial":True,"actualBrokerEpoch":False,"actualTransport":False}
            check("actual_explicit_POST_stepup_required_not_decision",response.status==303 and response.headers.get("x-smarton-review-state")=="STEP_UP_REQUIRED")
            stage("action_checkpoint");checkpoint("ACTION_STORED")
            second,current=login(page,scope.lease_until,"stepup")
            check("actual_new_issuer_state_nonce_pkce_and_fresh_otp",all(a!=b for a,b in zip(first,second)) and current!=counter and not blocked)
            stage("stepup_callback_wait");page.wait_for_url(ORIGIN+"/review/oidc/callback?**")
            page.get_by_text("Independent metadata-only reviewer decision recorded. No provider call, enrollment epoch or transport permission.",exact=True).wait_for()
            check("actual_UI_callback_review_recorded_requires_DB_confirmation",time.time()<scope.lease_until and not blocked)
            callback_replay=page.url # same actual code/state, private memory only
            stage("callback_checkpoint");checkpoint("REVIEW_CALLBACK")
            need(time.time()<scope.lease_until)
            stage("callback_replay");replay=page.goto(callback_replay,wait_until="domcontentloaded")
            check("actual_same_callback_replay_refused",replay.status==403 and replay.headers.get("x-smarton-review-state")=="HOLD")
            checkpoint("CALLBACK_REPLAY_REFUSED")
            # Same exact original browser form, same session; no direct RPC.
            # Actual durable store must refuse a second action/decision.
            stage("form_replay")
            with page.expect_response(lambda res: res.request.method=="POST" and res.url==ORIGIN+ACTION_PATH) as replay_post:
                page.evaluate("""([path,values])=>{const f=document.createElement('form');f.method='POST';f.action=path;for(const [k,v] of Object.entries(values)){const i=document.createElement('input');i.type='hidden';i.name=k;i.value=v;f.appendChild(i)}document.body.appendChild(f);f.requestSubmit()}""",[ACTION_PATH,original_form])
            rr=replay_post.value
            check("actual_same_form_replay_refused",rr.status in (200,403) and rr.headers.get("x-smarton-review-state") in ("NO_APPROVAL_OR_HOLD","HOLD"))
            checkpoint("FORM_REPLAY_REFUSED")
            stage("complete");return {"actualUiReviewResponse":True,"requiresIndependentDurableDbConfirmation":True,"actualReplayRefused":True,"actualBrokerEpoch":False,"actualTransport":False}
        finally:chrome.close()
