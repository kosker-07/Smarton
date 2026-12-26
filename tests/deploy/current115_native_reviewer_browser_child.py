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
REVIEWED_IPC_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
    ("internal/runtime/current115_metadata_reviewer_identity.py","252acd71fc0f54d0b55e5a4969a2819ad4682359"),
    ("internal/runtime/current115_metadata_application_repository.py","488168c1325f730a5d0cd55f4d5b0b0e9abf6001"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_metadata_operator_scope_signature.py","bf5dcf2e1d4a52acffde4028f4fbeb83e390f50f"),
    ("internal/runtime/current115_metadata_ui_store_repository.py","86e25749770c7950f0bf0e7b4fdb6084451d8684"),
    ("internal/runtime/current115_metadata_review_action.py","c11ab89561f2af988a5b2ea8cc0a6b5a14997fe6"),
    ("internal/runtime/current115_metadata_review_ui.py","120fc5c42fd5c81a45fc5992bec70b77f39adcae"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/entry.sh","bf4afa77eea747324ade29d0dbe67acb7d5082d3"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/Dockerfile","d27c776887edd288fcc014bc3d64ca4dd60c94cf"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile","7f01bf5a665c177c9788216f03cb6c8443aef7d1"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh","c0e5ba5830387a8283cf6cd3517005bf12e5e6a9"),
    ("internal/db/current115_metadata_owner_decision_v1.proposal.sql","262c8f288acafeae591587c42e28ee3762d96450"),
    ("internal/db/current115_metadata_admission_v1.proposal.sql","d0b0e8e9673226f2c59251506a682e5152c60b75"),
    ("internal/db/current115_metadata_ui_v1.proposal.sql","f53a76bee52efc23fe97ccec24215def25520b2c"),
    ("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql","f194a8b36907ea3e5944fdc45df6e9fafb8c8d42"),
    ("tests/deploy/customer_current115_native_metadata_review_stack_ci.py","c686e3723f84c94fd6740f7cb7133bf88e83784e"),
    ("tests/deploy/customer_current115_native_metadata_review_e2e_ci.py","38d20c8bf56f1ebed94ccde960bde72c942d5001"),
    ("tests/deploy/current115_metadata_operator_setup.py","d3e95d55d9785da4e1e9caf41d712d0cab43cd9b"),
    ("tests/deploy/current115_native_reviewer_issuer_diagnostic_ci.py","c5af8da32a6372bf8ed1e85b80fbda1d3d1151e0"),
    ("tests/deploy/test_current115_reviewer_issuer_diagnostic_source.py","fdbd7c05fb18281278848dc0d4cc2dad610e9a87"),
    ("tests/deploy/test_current115_reviewer_issuer_entry_hold_categories.py","70320fe5ea08e2a5fce2c9e59d9ef8ff70eb1065"),
    ("docs/review/current115-issuer-bash-readonly-mount-20261226.md","ac38250d063a952effe01bfefdc8db149e5d8ac8"),
    ("tests/deploy/test_current115_reviewer_generated_namespaces.py","7e6831b23c4e2bc078da3b3099f85c9a4a4a1050"),
    ("docs/review/current115-reviewer-generated-namespaces-20261226.md","7d2dba77a2e99ea95dceec7cefe2bbb9ccbcb0bd"),
    ("tests/deploy/current115_metadata_owner_policy_version_probe.py","e2898d1f73cef25966636f479be898e80d657879"),
    ("tests/deploy/current115_metadata_owner_decision_diagnostic.py","dc95ebd4dde8fd33029c8db182bbf16ea7456673"),
    ("tests/deploy/test_current115_metadata_owner_decision_diagnostic.py","ea78215d42718f90cb855a111c2d83a29d6fab33"),
    ("docs/review/current115-metadata-owner-readonly-diagnostic-20261226.md","50040f94896a5cdbc9d9142aba9f364b086aa5ea"),
    ("tests/deploy/current115_native_reviewer_browser_preparation_ci.py","3c3ca6d2404be885cd92d6a9c092bda68c216608"),
    ("tests/deploy/test_current115_reviewer_browser_diagnostic_source.py","804a643ccda34894a970d284c69bc71bc933333a"),
    ("docs/review/current115-reviewer-browser-phase-diagnostic-20261226.md","1a2584b3e5d19bb9abefc21a9ff5a3d47ebadd25"),
    ("tests/deploy/test_current115_reviewer_preauth_network_stability.py","cc18f2120682846fbd6ed8e6bc977457a21c4971"),
    ("docs/review/current115-reviewer-preauth-network-stability-20261226.md","31ea01455cad3a803af7a5c297101307c13238bf"),
    ("docs/review/current115-reviewer-action-response-diagnostic-20261226.md","92995c4ff566ea1a4800c93a3ad0da130311853b"),
    ("tests/deploy/test_current115_reviewer_http_hold_diagnostic.py","fc2f5ba7d3790f035af97883f236b9be460a41db"),
    ("docs/review/current115-reviewer-private-post-hold-diagnostic-20261226.md","fd3aff41df3022c5802e907a7ea6d3cf04edf332"),
    ("tests/deploy/current115_native_reviewer_ipc.py","26cc0a304a9d0bbe9cbdfd2e6b7240ca1a46f0a7"),
    ("tests/deploy/test_current115_reviewer_atomic_phase_ipc.py","5efe3d5a5786b3fc3ad243a4b29033a2691dccb0"),
    ("tests/deploy/test_current115_reviewer_exact_browser_headers.py","36941c77ddc9433c493189ad07ee9fbe50691491"),
    ("docs/review/current115-reviewer-phase-ipc-and-header-proof-20261226.md","41e004141a12caa6a12f0f21959548730d3c9fb8"),
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)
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
