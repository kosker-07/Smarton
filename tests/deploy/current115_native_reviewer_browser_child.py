"""Future trusted unprivileged browser child; exact one-way phase IPC.

No SQL/role/approval/DB access. Root supervisor validates every milestone
against actual scoped DB state before ack. No raw state/CSRF/token/code,
credentials or provider data written to phase messages. Disabled until
independent reviewed profile pins; no actual browser execution in source CI.
"""
from hashlib import sha1,sha256
from pathlib import Path
import errno,json,os,re,stat,sys,time
from current115_native_reviewer_ipc import publish_phase
from current115_native_metadata_reviewer_browser import BrowserPlan,CurrentScopeReady,run_browser,DIAGNOSTIC_STAGES,Hold as BrowserHold

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_IPC_PINS=()
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("native reviewer browser IPC HOLD")
def guard():
    need(os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_IPC_PINS))
    for p,want in REVIEWED_IPC_PINS:
        raw=(ROOT/p).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
DIAGNOSTIC_STAGE="child_guard"
ACTION_HTTP_STATUS=None
ACTION_STATE="unobserved"
def action_response(status,state):
    global ACTION_HTTP_STATUS,ACTION_STATE
    if (status is None or type(status) is int and 100<=status<=599) and state in ("STEP_UP_REQUIRED","NO_APPROVAL_OR_HOLD","HOLD","missing","other","unobserved"):
        ACTION_HTTP_STATUS=status;ACTION_STATE=state
def stage(name):
    global DIAGNOSTIC_STAGE
    need(name in DIAGNOSTIC_STAGES);DIAGNOSTIC_STAGE=name

NETWORK_CATEGORIES=frozenset(["ERR_NAME_NOT_RESOLVED","ERR_CONNECTION_REFUSED","ERR_CONNECTION_RESET","ERR_CONNECTION_CLOSED","ERR_CONNECTION_TIMED_OUT","ERR_TIMED_OUT","ERR_ADDRESS_UNREACHABLE","ERR_NETWORK_CHANGED","ERR_INTERNET_DISCONNECTED","ERR_PROXY_CONNECTION_FAILED","ERR_TUNNEL_CONNECTION_FAILED","ERR_NO_SUPPORTED_PROXIES","ERR_CERT_AUTHORITY_INVALID","ERR_CERT_COMMON_NAME_INVALID","ERR_CERT_DATE_INVALID","ERR_CERT_INVALID","ERR_SSL_PROTOCOL_ERROR","ERR_SSL_VERSION_OR_CIPHER_MISMATCH","ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN","ERR_CERT_WEAK_SIGNATURE_ALGORITHM","ERR_ABORTED","ERR_BLOCKED_BY_CLIENT","ERR_BLOCKED_BY_RESPONSE","ERR_FAILED","ERR_TOO_MANY_REDIRECTS","ERR_HTTP2_PROTOCOL_ERROR","ERR_INVALID_RESPONSE","ERR_EMPTY_RESPONSE","ERR_UNSAFE_REDIRECT","ERR_CONNECTION_ABORTED"])
def failure_network_category(exc):
    # Inspect only in process memory; never return the exception string or
    # a non-allowlisted identifier, URL, selector or credential.
    if not type(exc).__module__.startswith("playwright"):return "not_playwright"
    matches=set(re.findall(r"\bnet::(ERR_[A-Z0-9_]+)\b",str(exc)))
    if not matches:return "unclassified"
    if len(matches)!=1:return "ambiguous"
    code=next(iter(matches));return code if code in NETWORK_CATEGORIES else "other"

def failure_errno_category(exc):
    if not isinstance(exc,OSError):return "not_os_error"
    return {errno.EACCES:"EACCES",errno.ENOENT:"ENOENT",errno.EPERM:"EPERM",errno.EEXIST:"EEXIST",errno.ELOOP:"ELOOP",errno.EIO:"EIO",errno.ENOTDIR:"ENOTDIR"}.get(exc.errno,"other")

def failure_category(exc):
    if isinstance(exc,(Hold,BrowserHold)):return "guard_hold"
    if type(exc).__name__=="TimeoutError" and type(exc).__module__.startswith("playwright"):return "playwright_timeout"
    if isinstance(exc,TimeoutError):return "timeout"
    if isinstance(exc,ImportError):return "import_error"
    if isinstance(exc,OSError):return "os_error"
    if isinstance(exc,ValueError):return "value_error"
    if type(exc).__module__.startswith("playwright"):return "playwright_error"
    return "other"

PHASES=("INITIAL_AUTHENTICATED","READY_FOR_NATIVE_CLAIM","FORM_OPENED","ACTION_STORED","REVIEW_CALLBACK","CALLBACK_REPLAY_REFUSED","FORM_REPLAY_REFUSED")
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def read_file(path,*,uid,gid,mode,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(uid,gid,mode,1) and 0<a.st_size<=limit)
        raw=os.pread(fd,limit+1,0);z=os.fstat(fd)
        ident=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(len(raw)==a.st_size and ident(a)==ident(z));return raw
    finally:os.close(fd)
def main():
    stage("child_guard");guard()
    stage("plan_read");base=Path(os.environ["SMARTON_REVIEWER_BROWSER_IPC_ROOT"]);need(base.is_absolute())
    # Exact synthetic private plan, no DB/client secret or root FD.
    raw=read_file(base/"plan.json",uid=os.geteuid(),gid=os.getegid(),mode=0o400,limit=8192)
    need(sha256(raw).hexdigest()==os.environ["SMARTON_REVIEWER_BROWSER_PLAN_SHA256"])
    v=json.loads(raw);need(type(v) is dict and set(v)=={"purpose","issuer_ip","ui_ip","ui_cidr","issuer_pin","ui_pin","username","password","otp_secret","operator_until"} and v.pop("purpose")=="SMARTON_CURRENT115_NATIVE_REVIEWER_BROWSER_FIXTURE_V1")
    stage("plan_validate");plan=BrowserPlan(**v)
    stage("ipc_directories");events=base/"events";acks=base/"acks"
    a=events.lstat();d=acks.lstat()
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(os.geteuid(),os.getegid(),0o700))
    need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,os.getegid(),0o750))
    progress=[];checks=[];lease=None
    def checkpoint(phase):
        nonlocal lease
        need(len(progress)<len(PHASES) and phase==PHASES[len(progress)])
        until=plan.operator_until if lease is None else lease
        need(time.time()<until)
        path=events/phase
        publish_phase(path,canonical({"phase":phase}),uid=os.geteuid(),gid=os.getegid(),mode=0o400)
        ack=acks/phase
        while not ack.exists():
            need(time.time()<until);time.sleep(.025)
        raw=read_file(ack,uid=0,gid=os.getegid(),mode=0o440,limit=1024)
        obj=json.loads(raw);need(raw==canonical(obj) and obj["phase"]==phase and obj["accepted"] is True)
        if phase=="READY_FOR_NATIVE_CLAIM":
            need(set(obj)=={"phase","accepted","intent_sha","lease_until"} and time.time()<obj["lease_until"]<=plan.operator_until)
            lease=obj["lease_until"];progress.append(phase)
            return CurrentScopeReady(obj["intent_sha"],lease)
        need(set(obj)=={"phase","accepted"});progress.append(phase)
    def check(name,ok):need(ok is True and name not in checks);checks.append(name)
    result=run_browser(plan,wait_current_scope=lambda:checkpoint("READY_FOR_NATIVE_CLAIM"),checkpoint=checkpoint,check=check,choice="APPROVE_METADATA_ONLY",diagnostic_stage=stage,diagnostic_response=action_response)
    need(progress==list(PHASES) and result["actualUiReviewResponse"] is True and result["actualReplayRefused"] is True and result["requiresIndependentDurableDbConfirmation"] is True and result["actualBrokerEpoch"] is result["actualTransport"] is False)
    print(json.dumps({"actual_native_reviewer_browser_ui_response":True,"checked_phases":progress,"checks":checks,"passed":len(checks),"failed":0,"requiresIndependentDurableDbConfirmation":True,"brokerEpoch":False,"transport":False,"production":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception as exc:
        print(json.dumps({"reviewer_browser_child_diagnostic":True,"stage":DIAGNOSTIC_STAGE,"category":failure_category(exc),"errno_category":failure_errno_category(exc),"network_category":failure_network_category(exc),"action_http_status":ACTION_HTTP_STATUS,"action_state":ACTION_STATE},sort_keys=True),flush=True)
        print("REVIEWER_BROWSER_IPC_HOLD",flush=True);raise SystemExit(78)
