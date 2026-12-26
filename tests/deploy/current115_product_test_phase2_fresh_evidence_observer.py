"""Dormant distinct independent fresh-issuer-only evidence profile.
No signing intent, preliminary custody, stopped reviewer, MFA, A01 or role.
Fixed finite process frames carry WHEN only, never a hash or authority.
"""
from dataclasses import dataclass,field,replace
from pathlib import Path
from hashlib import sha1
import errno,fcntl,json,os,re,select,stat,subprocess,sys,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,hexn,need,parse
from tests.deploy import current115_product_test_phase2_observer_process as common

ROOT=Path(__file__).resolve().parents[2]
PARENT=ROOT/"tests/deploy/current115_product_test_phase2_fresh_evidence_entry.py"
CHILD=ROOT/"tests/deploy/current115_product_test_phase2_fresh_evidence_observer.py"
ENV="SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY"
INTENT_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_INTENT_V1"
INTENT_ACTION="OBSERVE_ONE_FRESH_ISSUER_ONLY"
INTENT_ACTOR="synthetic-independent-fresh-issuer-evidence-observer"
FALSE_FIELDS=("execution_authorized","identity_authorized","signing_authorized","issuance_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","role_authorized","reviewer_authorized","consent_authorized")
INTENT_FIELDS=frozenset(("purpose","action","observer_actor","tenant","reviewed_recipe_manifest_sha","expires_at","fixture_only","read_only_evidence_only",*FALSE_FIELDS))
REVIEWED_FRESH_EVIDENCE_RECIPE_PINS=(
    ("tests/deploy/current115_product_test_phase2_public_history.py","7eb23a0b516bcf2f9b81c0efddbbcee72076b907"),
    ("tests/deploy/current115_product_test_phase2_observer_process.py","723a3de86e826025047e63996e3f6b23ce85c183"),
    ("tests/deploy/current115_product_test_phase2_child_runtime_locator.py","322eb9cab1f7b86e711e7caf1ab858418b644d51"),
    ("tests/deploy/current115_product_test_phase2_old_native_live_observer.py","33fa57dff5fe040d5affc7bad06eac1cabe03fcb"),
    ("tests/deploy/current115_product_test_post_start_a01_native_locator.py","eafb474845363255f417913aa101363f67ab79a4"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
)
REQUIRED_RECIPE=frozenset((
    "tests/deploy/current115_product_test_phase2_public_history.py",
    "tests/deploy/current115_product_test_phase2_observer_process.py",
    "tests/deploy/current115_product_test_phase2_child_runtime_locator.py",
    "tests/deploy/current115_product_test_phase2_old_native_live_observer.py",
    "tests/deploy/current115_product_test_post_start_a01_native_locator.py",
    "internal/runtime/current115_metadata_review_scope.py"))
# Parent launcher pins this module, parent entry and native wrapper separately;
# do not introduce a reciprocal/self source hash.
def gate():
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate as parent_gate
    parent_gate()
    need(os.getenv(ENV)=="yes" and os.geteuid()==os.getegid()==0)
    reviewed_recipe_manifest_sha()
    _self_profile()

@dataclass(frozen=True,slots=True,repr=False)
class FreshEvidenceIntent:
    intent_sha:str
    recipe_sha:str
    expires_at:int
    execution_authorized:bool=False

def reviewed_recipe_manifest_sha():
    pins=REVIEWED_FRESH_EVIDENCE_RECIPE_PINS
    need(type(pins) is tuple and len(pins)==len(REQUIRED_RECIPE) and {p for p,_ in pins}==REQUIRED_RECIPE)
    for path,want in pins:
        f=ROOT/path;need(f.is_file() and not f.is_symlink() and re.fullmatch(r"[a-f0-9]{40}",want) is not None)
        raw=f.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    return digest(canonical(sorted(pins)))

def validate_fresh_evidence_intent(raw,expected_sha,expected_recipe_sha,now):
    v=parse(raw,expected_sha,INTENT_FIELDS)
    need((v["purpose"],v["action"],v["observer_actor"],v["tenant"])==(INTENT_PURPOSE,INTENT_ACTION,INTENT_ACTOR,"product-test-tenant"))
    need(v["fixture_only"] is True and v["read_only_evidence_only"] is True and all(v[k] is False for k in FALSE_FIELDS))
    need(hexn(expected_recipe_sha,64) and v["reviewed_recipe_manifest_sha"]==expected_recipe_sha and type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+900)
    return FreshEvidenceIntent(expected_sha,expected_recipe_sha,v["expires_at"])

def read_fresh_evidence_intent_fds(intent_fd,intent_pin_fd):
    gate();need(type(intent_fd) is type(intent_pin_fd) is int and min(intent_fd,intent_pin_fd)>=3 and intent_fd!=intent_pin_fd)
    pin=_read_fd(intent_pin_fd,65);need(re.fullmatch(rb"[a-f0-9]{64}\n",pin) is not None)
    return validate_fresh_evidence_intent(_read_fd(intent_fd,8192),pin[:-1].decode("ascii"),reviewed_recipe_manifest_sha(),int(time.time()))

def _budget(intent):
    need(type(intent) is FreshEvidenceIntent and intent.execution_authorized is False)
    wall,mono=common._clock();expiry=intent.expires_at*1000000;remaining=expiry-wall
    need(type(intent.expires_at) is int and 0<remaining<=900000000)
    return common.ObserverBudget(expiry,mono+remaining*1000)

# Diagnostic only: fixed locally selected failure checkpoints. A return
# code is not provenance, authority, a cleanup barrier, or a success fact.
_CHILD_HOLD_CODES={
    40:"old_live_after_initial_locator",41:"old_live_policy",42:"old_live_approval",43:"old_live_public_certs",44:"old_live_mount_first",45:"old_live_config_first",46:"old_live_db_first",47:"old_live_tls_before",48:"old_live_oidc_discovery",49:"old_live_jwks",50:"old_live_tls_after",51:"old_live_mount_repeat",52:"old_live_config_repeat",53:"old_live_db_repeat",54:"old_live_public_repeat",55:"old_live_scope_repeat",56:"old_live_locator_repeat",57:"old_live_after_locator_repeat",58:"old_live_terminal",59:"old_native_readback_complete",
    10:"fresh_child_scope",11:"fresh_child_current_before",12:"fresh_child_old_history",13:"fresh_child_locator",14:"fresh_child_inventory_before",15:"fresh_child_native_observation",16:"fresh_child_disjoint_public",17:"fresh_child_topology",18:"fresh_child_current_repeat",19:"fresh_child_observation_complete",
    20:"wait_fresh_origin",21:"wait_fresh_peer_before",22:"wait_fresh_poll",23:"wait_fresh_frame",24:"wait_fresh_peer_after",25:"wait_fresh_stage_elapsed",26:"wait_fresh_budget_elapsed",27:"wait_fresh_near_stage_boundary",28:"wait_fresh_transition",
    60:"wait_retired_origin",61:"wait_retired_peer_before",62:"wait_retired_poll",63:"wait_retired_frame",64:"wait_retired_peer_after",65:"wait_retired_stage_elapsed",66:"wait_retired_budget_elapsed",67:"wait_retired_near_stage_boundary",68:"wait_retired_transition",
    80:"boot",81:"history",82:"wait_started",83:"started_scope",
    84:"started_runtime",85:"started_config",86:"started_roles",
    87:"started_business_inventory",88:"started_old_native",
    89:"started_browser",90:"started_lock",91:"started_phase_projection",
    92:"started_clock_clip",93:"old_live_public",94:"started_ack",
    95:"wait_retired",96:"retired_current",97:"retired_ack",
    98:"wait_fresh_issuer",99:"fresh_issuer_current",100:"fresh_issuer_ack",
    101:"terminal_receipt",102:"wait_started_origin",103:"wait_started_peer_before",
    104:"wait_started_poll",105:"wait_started_frame",106:"wait_started_peer_after",
    107:"wait_started_stage_elapsed",108:"wait_started_budget_elapsed",109:"wait_started_transition",110:"wait_started_near_stage_boundary",111:"old_native_public_root",112:"old_native_policy",113:"old_native_inventory",114:"old_native_issuer",115:"old_native_db",116:"old_native_customer",117:"old_native_reviewer",118:"old_native_reviewer_state",119:"old_native_network",120:"old_native_final_readback",121:"old_native_approval",122:"old_native_public_map",123:"old_native_dual_policy",124:"old_native_inventory_image",125:"old_native_inventory_container",126:"old_native_inventory_network",127:"old_native_inventory_volume",70:"old_native_owned_resource",71:"old_native_issuer_mount",72:"old_native_db_network",73:"old_native_ui_network",
}
_CHILD_HOLD_CODE=78
def _set_child_hold_checkpoint(code):
    global _CHILD_HOLD_CODE
    if type(code) is int and code in _CHILD_HOLD_CODES:_CHILD_HOLD_CODE=code
def _child_hold_label(code):
    if type(code) is int and code in _CHILD_HOLD_CODES:return _CHILD_HOLD_CODES[code]
    return "unclassified"

def _diagnostic_child_failure(code):
    # Called only following independently verified exact child reaping.
    # Never echo a raw exception, raw exit number, path or output.
    if code==0:return
    try:print("FRESH_EVIDENCE_CHILD_HOLD "+_child_hold_label(code),flush=True)
    except (OSError,ValueError):pass

_PARENT_SEND_LABELS=frozenset(("started_send","started_send_pre_peer","started_send_poll","started_send_write","started_send_post_peer"))
_PARENT_STARTED_SEND_CHECKPOINT="started_send"
_PARENT_RETIRED_SEND_LABELS=frozenset(("retired_send","retired_send_pre_peer","retired_send_poll","retired_send_write","retired_send_post_peer"))
_PARENT_RETIRED_SEND_CHECKPOINT="retired_send"
_PARENT_HOLD_LABELS=frozenset(("started_entry","started_scope","started_parent_read","started_clip","started_ack","started_recheck","retired_send","retired_ack","fresh_send","fresh_ack","fresh_ack_stage_elapsed","fresh_ack_budget_elapsed","fresh_ack_near_stage_boundary","started_ack_stage_elapsed","started_ack_budget_elapsed","started_ack_near_stage_boundary"))|_PARENT_SEND_LABELS|_PARENT_RETIRED_SEND_LABELS
def _diagnostic_parent_failure(label,budget,ack0_monotonic_ns=None,ack1_monotonic_ns=None):
    if label not in _PARENT_HOLD_LABELS:return
    try:
        remaining="unknown"
        if type(budget) is common.ObserverBudget:
            wall,mono=common._clock()
            remaining=str(max(0,min(900,(budget.wall_limit_us-wall)//1000000,(budget.mono_limit_ns-mono)//1000000000)))
        elapsed=""
        if label in (_PARENT_SEND_LABELS|{"started_ack","started_ack_stage_elapsed","started_ack_budget_elapsed","started_ack_near_stage_boundary"}) and type(ack0_monotonic_ns) is int and ack0_monotonic_ns>0:
            elapsed=" ack0_elapsed_seconds="+str(max(0,min(900,(time.monotonic_ns()-ack0_monotonic_ns)//1000000000)))
        if label in _PARENT_RETIRED_SEND_LABELS and type(ack1_monotonic_ns) is int and ack1_monotonic_ns>0:
            elapsed=" ack1_elapsed_seconds="+str(max(0,min(900,(time.monotonic_ns()-ack1_monotonic_ns)//1000000000)))
        print("FRESH_EVIDENCE_PARENT_HOLD "+label+" remaining_seconds="+remaining+elapsed,flush=True)
    except (OSError,ValueError,TypeError,AttributeError):pass

FLAGS=common.FLAGS
BOOT=b"FRESH_ONLY_BOOT\n"
WHEN=(b"FRESH_ONLY_OLD_CAPTURED\n",b"FRESH_ONLY_OBSERVE_STARTED\n",b"FRESH_ONLY_OBSERVE_RETIRED\n",b"FRESH_ONLY_OBSERVE_ISSUER\n")
ACK=(WHEN[0],b"FRESH_ONLY_STARTED_OBSERVED\n",b"FRESH_ONLY_RETIRED_OBSERVED\n",b"FRESH_ONLY_ISSUER_OBSERVED\n")
FINAL_RELEASE=b"FRESH_ONLY_FINAL_RELEASE\n"
FINAL_RECEIVED=b"FRESH_ONLY_FINAL_RECEIVED\n"
FRAMES=frozenset(WHEN+ACK+(BOOT,FINAL_RELEASE,FINAL_RECEIVED))
def exact_exchange(stage,request,ack):
    need(type(stage) is int and 1<=stage<len(WHEN) and type(request) is type(ack) is bytes and request==WHEN[stage] and ack==ACK[stage])
    return stage+1

def _expected_argv(role,fds):
    need(type(fds) is tuple and all(type(x) is int and 3<=x<=999999999 for x in fds) and len(set(fds))==len(fds))
    if role=="child":need(len(fds)==5);source=CHILD;flags=FLAGS
    elif role=="parent":need(len(fds)==2);source=PARENT;flags=FLAGS[:2]
    else:need(False)
    return tuple(os.fsencode(x) for x in (sys.executable,"-B",str(source),*(y for flag,fd in zip(flags,fds) for y in (flag,str(fd)))))

def _self_profile():
    # Actual kernel-reported command line, not caller-provided argv/role.
    root=Path("/proc/self")
    common._root_status((root/"status").read_bytes())
    first=common._proc_stat((root/"stat").read_bytes(),os.getpid())
    raw=(root/"cmdline").read_bytes()
    parts=raw.split(b"\0");need(parts[-1]==b"" and len(parts) in (8,14))
    argv=tuple(parts[:-1]);role="parent" if len(argv)==7 else "child"
    numbers=argv[4::2]
    need(all(re.fullmatch(rb"[1-9][0-9]{0,8}",n) is not None for n in numbers))
    fds=tuple(int(n) for n in numbers)
    need(argv==_expected_argv(role,fds) and common._proc_stat((root/"stat").read_bytes(),os.getpid())==first)
    return role,fds,os.getpid(),first[1]

@dataclass(frozen=True,slots=True,repr=False)
class FreshPeer:
    pid:int
    ppid:int
    startticks:int
    role:str
    fds:tuple

def _peer(pid,role,fds):
    need(type(pid) is int and pid>1 and pid!=os.getpid())
    p=Path("/proc")/str(pid);first=common._proc_stat((p/"stat").read_bytes(),pid)
    common._root_status((p/"status").read_bytes())
    need((p/"cmdline").read_bytes()==b"\0".join(_expected_argv(role,fds))+b"\0" and common._proc_stat((p/"stat").read_bytes(),pid)==first)
    return FreshPeer(pid,*first,role,fds)

def _current(peer):
    need(type(peer) is FreshPeer and _peer(peer.pid,peer.role,peer.fds)==peer)
    if peer.role=="parent":need(os.getppid()==peer.pid)
    else:need(peer.role=="child" and peer.ppid==os.getpid())

def _remote_flags(path):
    vals=[x.split()[1:] for x in (path.parent.parent/"fdinfo"/path.name).read_bytes().splitlines() if x.startswith(b"flags:")]
    need(len(vals)==1 and len(vals[0])==1 and re.fullmatch(rb"[0-7]+",vals[0][0]) is not None)
    return int(vals[0][0],8)

def _pipe(peer,fd,direction):
    _current(peer);ident=common._pipe_metadata(fd,direction);need(direction in (os.O_RDONLY,os.O_WRONLY))
    root=Path("/proc")/str(peer.pid)
    entries=tuple((root/"fd").iterdir());need(len(entries)<=1024)
    matched=[]
    expected="pipe:["+str(ident[1])+"]"
    fixed=peer.fds[3 if direction==os.O_WRONLY else 4] if peer.role=="child" else None
    def verify(path):
        need(os.readlink(path)==expected)
        a=path.stat();flags=_remote_flags(path)
        need(stat.S_ISFIFO(a.st_mode) and (a.st_dev,a.st_ino)==ident and (flags&os.O_ACCMODE)==(os.O_WRONLY if direction==os.O_RDONLY else os.O_RDONLY) and (flags&os.O_NONBLOCK)!=0)
    for path in entries:
        need(re.fullmatch(r"[0-9]{1,9}",path.name) is not None)
        link=os.readlink(path) if int(path.name)==fixed else common._unclassified_fd_link(path)
        if link!=expected:continue
        verify(path);matched.append(int(path.name))
    need(len(matched)==1)
    if peer.role=="child":need(matched[0]==peer.fds[3 if direction==os.O_WRONLY else 4])
    else:need(matched[0]>=3 and matched[0] not in peer.fds)
    _current(peer);verify(root/"fd"/str(matched[0]));need(common._pipe_metadata(fd,direction)==ident);_current(peer);return ident

def _local_child(parent,fds):
    _current(parent);need(os.geteuid()==os.getegid()==0 and parent.role=="parent" and tuple(fds[:2])==parent.fds)
    for fd in fds[:3]:
        a=os.fstat(fd);p=Path("/proc")/str(parent.pid)/"fd"/str(fd);b=p.stat()
        need((a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)==(b.st_dev,b.st_ino,b.st_mode,b.st_uid,b.st_gid) and (a.st_uid,a.st_gid)==(0,0))
        need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==(_remote_flags(p)&os.O_ACCMODE)==os.O_RDONLY)
        if fd==fds[2]:need(stat.S_ISDIR(a.st_mode) and stat.S_IMODE(a.st_mode)==0o700)
        else:need(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o400 and a.st_nlink==1)
    return common._scope_fd(fds[2])

@dataclass(frozen=True,slots=True,repr=False)
class _ChildOrigin:
    parent:FreshPeer
    fds:tuple
    pid:int
    startticks:int
    work:Path
    inode:tuple
    pipes:tuple
    budget:object
    deadline:float
    stage:int
    old_expiry_wall_us:int|None=None
    old_expiry_mono_ns:int|None=None

_CHILD_ORIGIN=None
_CHILD_ORIGIN_STATE="UNUSED"

def _reobserve_child_origin(*,stage_deadline=True):
    need(_CHILD_ORIGIN_STATE=="BOUND" and type(_CHILD_ORIGIN) is _ChildOrigin)
    origin=_CHILD_ORIGIN
    role,fds,pid,startticks=_self_profile()
    need(role=="child" and (fds,pid,startticks)==(origin.fds,origin.pid,origin.startticks))
    need(_local_child(origin.parent,origin.fds)==(origin.work,origin.inode))
    need((_pipe(origin.parent,origin.fds[3],os.O_RDONLY),_pipe(origin.parent,origin.fds[4],os.O_WRONLY))==origin.pipes)
    common._stage_check(origin.budget,origin.deadline if stage_deadline else common._stage_deadline(origin.budget))
    if origin.stage==1:
        wall,mono=common._clock()
        need(type(origin.old_expiry_wall_us) is type(origin.old_expiry_mono_ns) is int and wall<origin.old_expiry_wall_us and mono<origin.old_expiry_mono_ns)
    need(_CHILD_ORIGIN is origin and _CHILD_ORIGIN_STATE=="BOUND")
    return origin

def require_fresh_evidence_child_origin(*,stages,work_fd=None,work_path=None):
    # An actual fixed child stage and owned work descriptor are mandatory;
    # no caller-supplied observation or state can establish origin.
    gate();need(type(stages) is tuple and bool(stages) and all(type(n) is int and 0<=n<=3 for n in stages))
    origin=_reobserve_child_origin()
    need(origin.stage in stages)
    if work_fd is not None:need(type(work_fd) is int and work_fd==origin.fds[2])
    if work_path is not None:need(type(work_path) is type(Path()) and work_path==origin.work)
    return None

def _bind_child_origin(parent,fds,work,inode,budget,deadline):
    global _CHILD_ORIGIN,_CHILD_ORIGIN_STATE
    need(_CHILD_ORIGIN_STATE=="STARTING" and _CHILD_ORIGIN is None)
    role,actual,pid,startticks=_self_profile();need(role=="child" and actual==fds)
    need(_local_child(parent,fds)==(work,inode))
    pipes=(_pipe(parent,fds[3],os.O_RDONLY),_pipe(parent,fds[4],os.O_WRONLY));need(pipes[0]!=pipes[1])
    common._stage_check(budget,deadline)
    _CHILD_ORIGIN=_ChildOrigin(parent,fds,pid,startticks,work,inode,pipes,budget,deadline,0)
    _CHILD_ORIGIN_STATE="BOUND"

def _bind_historical_wait_cap(history):
    # This is locally retained public history read by this exact child,
    # never an externally supplied timeout or a new permission.
    global _CHILD_ORIGIN
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory
    origin=_reobserve_child_origin()
    need(origin.stage==0 and origin.old_expiry_wall_us is None and origin.old_expiry_mono_ns is None)
    need(type(history) is PublicHistory and history.execution_authorized is False and history.work_inode==origin.inode and
        type(history.old_public_expiry) is type(history.original_binding_expiry) is type(history.capture_time) is int and
        history.capture_time<history.old_public_expiry<=history.original_binding_expiry)
    wall,mono=common._clock();expiry=history.old_public_expiry*1000000
    common._budget_check(origin.budget,wall,mono)
    need(history.capture_time*1000000<=wall<expiry)
    # Paired wall/monotonic ceiling is fixed once at actual capture; a
    # wall rollback cannot lengthen it, and the outer budget is unchanged.
    _CHILD_ORIGIN=replace(origin,old_expiry_wall_us=min(expiry,origin.budget.wall_limit_us),
        old_expiry_mono_ns=min(origin.budget.mono_limit_ns,mono+(expiry-wall)*1000))

def _old_transfer_budget(origin):
    # A temporary transfer-only projection, never stored as the outer
    # lifecycle budget. Preserve canonical START identity fields.
    need(type(origin) is _ChildOrigin and type(origin.budget) is common.ObserverBudget)
    need(type(origin.old_expiry_wall_us) is type(origin.old_expiry_mono_ns) is int)
    return replace(origin.budget,wall_limit_us=min(origin.budget.wall_limit_us,origin.old_expiry_wall_us),
        mono_limit_ns=min(origin.budget.mono_limit_ns,origin.old_expiry_mono_ns))

def _first_old_window_deadline(origin,*,passive):
    need(type(passive) is bool and type(origin) is _ChildOrigin)
    need(type(origin.old_expiry_wall_us) is type(origin.old_expiry_mono_ns) is int)
    wall,mono=common._clock()
    remaining=min(common._budget_check(origin.budget,wall,mono),
        (origin.old_expiry_wall_us-wall)*1000,origin.old_expiry_mono_ns-mono,
        100000000000 if passive else 40000000000)
    need(remaining>0)
    return (mono+remaining)/1000000000

def _diagnostic_wait_started_clock(budget,deadline):
    # Diagnose only measured expiry; never make a refusal pass.
    try:
        wall,mono=common._clock()
        if mono>=budget.mono_limit_ns or wall>=budget.wall_limit_us:_set_child_hold_checkpoint(108)
        elif mono/1000000000>=deadline:_set_child_hold_checkpoint(107)
        elif 0<deadline-mono/1000000000<=0.002:_set_child_hold_checkpoint(110)
    except (ValueError,TypeError,AttributeError,OSError):pass

def _retired_passive_deadline(origin):
    # After exact START observation/ACK, passive retirement wait uses
    # only the already retained original phase1/intent paired ceiling.
    # It grants nothing, changes no deadline, and never starts observation.
    need(type(origin) is _ChildOrigin and origin.stage==1)
    budget=origin.budget
    need(type(budget) is common.ObserverBudget and type(budget.phase1_deadline_us) is int
        and type(budget.phase1_commitment) is str and re.fullmatch(r"[a-f0-9]{64}",budget.phase1_commitment) is not None
        and budget.wall_limit_us<=budget.phase1_deadline_us)
    wall,mono=common._clock()
    remaining=min(common._budget_check(budget,wall,mono),100000000000)
    need(remaining>0)
    return (mono+remaining)/1000000000

def _diagnostic_wait_retired_clock(budget,deadline):
    try:
        wall,mono=common._clock()
        if mono>=budget.mono_limit_ns or wall>=budget.wall_limit_us:_set_child_hold_checkpoint(66)
        elif mono/1000000000>=deadline:_set_child_hold_checkpoint(65)
        elif 0<deadline-mono/1000000000<=0.002:_set_child_hold_checkpoint(67)
    except (ValueError,TypeError,AttributeError,OSError):pass

def _fresh_passive_deadline(origin):
    # Fresh DB (45s readiness) and issuer (90s readiness) are fixed
    # preceding parent work. Passive wait cannot confer authority or
    # exceed the original paired phase1/intent, nor start observation.
    need(type(origin) is _ChildOrigin and origin.stage==2)
    budget=origin.budget
    need(type(budget) is common.ObserverBudget and type(budget.phase1_deadline_us) is int
        and type(budget.phase1_commitment) is str and re.fullmatch(r"[a-f0-9]{64}",budget.phase1_commitment) is not None
        and budget.wall_limit_us<=budget.phase1_deadline_us)
    wall,mono=common._clock()
    remaining=min(common._budget_check(budget,wall,mono),180000000000)
    need(remaining>0)
    return (mono+remaining)/1000000000

def _diagnostic_wait_fresh_clock(budget,deadline):
    try:
        wall,mono=common._clock()
        if mono>=budget.mono_limit_ns or wall>=budget.wall_limit_us:_set_child_hold_checkpoint(26)
        elif mono/1000000000>=deadline:_set_child_hold_checkpoint(25)
        elif 0<deadline-mono/1000000000<=0.002:_set_child_hold_checkpoint(27)
    except (ValueError,TypeError,AttributeError,OSError):pass

def _child_when(stage):
    global _CHILD_ORIGIN
    if type(stage) is int and stage==1:_set_child_hold_checkpoint(102)
    if type(stage) is int and stage==2:_set_child_hold_checkpoint(60)
    if type(stage) is int and stage==3:_set_child_hold_checkpoint(20)
    origin=_reobserve_child_origin(stage_deadline=False)
    need(type(stage) is int and stage==origin.stage+1 and 1<=stage<=3)
    # First passive wait is not an observation or authorization stage. It
    # may wait up to 100s for genuine START, but never beyond the original
    # paired historical expiry or outer budget. Only the second passive
    # wait is separated after START ACK, within the same phase1 ceiling.
    # Fresh issuer passive work has a bounded separate wait; actual and
    # all parent exchange windows stay unchanged.
    deadline=_first_old_window_deadline(origin,passive=True) if stage==1 else _retired_passive_deadline(origin) if stage==2 else _fresh_passive_deadline(origin)
    transfer_budget=_old_transfer_budget(origin) if stage==1 else origin.budget
    try:_exchange_frame(origin.parent,origin.fds[3],WHEN[stage],transfer_budget,deadline,False)
    except Exception:
        if stage==1:_diagnostic_wait_started_clock(origin.budget,deadline)
        if stage==2:_diagnostic_wait_retired_clock(origin.budget,deadline)
        if stage==3:_diagnostic_wait_fresh_clock(origin.budget,deadline)
        raise
    if stage==1:
        _set_child_hold_checkpoint(109)
        # Only after the actual exact WHEN1 and peer readback, start the
        # existing max40s observation window, clipped to the retained cap.
        deadline=_first_old_window_deadline(origin,passive=False)
    if stage==2:
        _set_child_hold_checkpoint(68)
        # Exact WHEN2 and the same peer/pipe have already been observed.
        # No new authority; the 40s actual observation remains clipped.
        common._stage_check(origin.budget,deadline)
        deadline=common._stage_deadline(origin.budget)
    if stage==3:
        _set_child_hold_checkpoint(28)
        common._stage_check(origin.budget,deadline)
        deadline=common._stage_deadline(origin.budget)
    need(_CHILD_ORIGIN is origin and _CHILD_ORIGIN_STATE=="BOUND")
    _CHILD_ORIGIN=replace(origin,stage=stage,deadline=deadline)
    _reobserve_child_origin()
    return deadline

def _clip_child_started(phase):
    global _CHILD_ORIGIN
    origin=_reobserve_child_origin();need(origin.stage==1)
    budget=common._clip_started(origin.budget,phase,*common._clock())
    need(budget.wall_limit_us<=origin.budget.wall_limit_us and budget.mono_limit_ns<=origin.budget.mono_limit_ns)
    _CHILD_ORIGIN=replace(origin,budget=budget);_reobserve_child_origin()
    return budget

def _read_frame(fd,frame,budget,deadline):
    need(frame in FRAMES);common._stage_check(budget,deadline)
    if frame==WHEN[1]:_set_child_hold_checkpoint(104)
    if frame==WHEN[2]:_set_child_hold_checkpoint(62)
    if frame==WHEN[3]:_set_child_hold_checkpoint(22)
    common._ready(fd,select.POLLIN,deadline,budget);common._stage_check(budget,deadline)
    if frame==WHEN[1]:_set_child_hold_checkpoint(105)
    if frame==WHEN[2]:_set_child_hold_checkpoint(63)
    if frame==WHEN[3]:_set_child_hold_checkpoint(23)
    raw=os.read(fd,max(map(len,FRAMES))+1);common._stage_check(budget,deadline);need(raw==frame)

def _write_frame(fd,frame,budget,deadline):
    global _PARENT_STARTED_SEND_CHECKPOINT,_PARENT_RETIRED_SEND_CHECKPOINT
    need(frame in FRAMES);common._stage_check(budget,deadline)
    if frame==WHEN[1]:_PARENT_STARTED_SEND_CHECKPOINT="started_send_poll"
    if frame==WHEN[2]:_PARENT_RETIRED_SEND_CHECKPOINT="retired_send_poll"
    common._ready(fd,select.POLLOUT,deadline,budget);common._stage_check(budget,deadline)
    if frame==WHEN[1]:_PARENT_STARTED_SEND_CHECKPOINT="started_send_write"
    if frame==WHEN[2]:_PARENT_RETIRED_SEND_CHECKPOINT="retired_send_write"
    n=os.write(fd,frame);common._stage_check(budget,deadline);need(n==len(frame))

def _exchange_frame(peer,fd,frame,budget,deadline,send):
    global _PARENT_STARTED_SEND_CHECKPOINT,_PARENT_RETIRED_SEND_CHECKPOINT
    gate();need(type(send) is bool);direction=os.O_WRONLY if send else os.O_RDONLY
    if type(peer) is FreshPeer and peer.role=="parent" and frame==WHEN[1] and send is False:_set_child_hold_checkpoint(103)
    if type(peer) is FreshPeer and peer.role=="parent" and frame==WHEN[2] and send is False:_set_child_hold_checkpoint(61)
    if type(peer) is FreshPeer and peer.role=="parent" and frame==WHEN[3] and send is False:_set_child_hold_checkpoint(21)
    parent_send=type(peer) is FreshPeer and peer.role=="child" and frame==WHEN[1] and send is True
    if parent_send:_PARENT_STARTED_SEND_CHECKPOINT="started_send_pre_peer"
    retired_send=type(peer) is FreshPeer and peer.role=="child" and frame==WHEN[2] and send is True
    if retired_send:_PARENT_RETIRED_SEND_CHECKPOINT="retired_send_pre_peer"
    common._stage_check(budget,deadline);before=_pipe(peer,fd,direction)
    (_write_frame if send else _read_frame)(fd,frame,budget,deadline)
    if parent_send:_PARENT_STARTED_SEND_CHECKPOINT="started_send_post_peer"
    if retired_send:_PARENT_RETIRED_SEND_CHECKPOINT="retired_send_post_peer"
    if type(peer) is FreshPeer and peer.role=="parent" and frame==WHEN[1] and send is False:_set_child_hold_checkpoint(106)
    if type(peer) is FreshPeer and peer.role=="parent" and frame==WHEN[2] and send is False:_set_child_hold_checkpoint(64)
    if type(peer) is FreshPeer and peer.role=="parent" and frame==WHEN[3] and send is False:_set_child_hold_checkpoint(24)
    need(_pipe(peer,fd,direction)==before);common._stage_check(budget,deadline)

def _child_boot(parent,fds,budget,deadline):
    local=common._pipe_metadata(fds[3],os.O_RDONLY),common._pipe_metadata(fds[4],os.O_WRONLY);need(local[0]!=local[1])
    for fd in fds:
        fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.fcntl(fd,fcntl.F_GETFD)|fcntl.FD_CLOEXEC);need((fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0)
    _current(parent);_read_frame(fds[3],BOOT,budget,deadline);_current(parent)
    need((_pipe(parent,fds[3],os.O_RDONLY),_pipe(parent,fds[4],os.O_WRONLY))==local)
    common._stage_check(budget,deadline)

def _final_eof(parent,fd,budget,deadline):
    _current(parent);common._stage_check(budget,deadline);ident=common._pipe_metadata(fd,os.O_RDONLY)
    p=select.poll();p.register(fd,select.POLLIN|select.POLLHUP);remaining=common._remaining(deadline)
    got=p.poll(max(1,int(remaining*1000)));common._stage_check(budget,deadline)
    need(got in ([(fd,select.POLLHUP)],[(fd,select.POLLIN|select.POLLHUP)]))
    common._stage_check(budget,deadline);need(os.read(fd,1)==b"")
    common._stage_check(budget,deadline);_current(parent);need(common._pipe_metadata(fd,os.O_RDONLY)==ident)

@dataclass(slots=True,repr=False)
class FreshEvidenceController:
    process:object
    peer:FreshPeer
    read_fd:int
    write_fd:int
    work_fd:int
    budget:common.ObserverBudget
    stage:int=1
    phase1:object=None
    ack0_monotonic_ns:int|None=None
    ack1_monotonic_ns:int|None=None

@dataclass(slots=True,repr=False)
class _OwnedLaunch:
    work:Path
    inode:tuple
    parent_pid:int
    parent_start:int
    state:str="NOT_ATTEMPTED"
    launched:bool=False
    fd_uncertain:bool=False
    process:object=None
    pid:int|None=None
    startticks:int|None=None
    peer:FreshPeer|None=None
    work_fd:int|None=None
    owned:dict=field(default_factory=dict)
    controller:FreshEvidenceController|None=None
    removal_verified:bool=False

# Cooperative dedicated root parent only; no restart/recovery or arbitrary
# same-process/root security assertion. A missing entry never proves absence.
_OWNED_WORK={}

@dataclass(slots=True,repr=False)
class _OwnedInstallerRoot:
    root:Path
    inode:tuple
    parent_pid:int
    parent_start:int
    work:Path|None=None

_OWNED_ROOTS={}

def _parent_identity():
    pid=os.getpid();p=Path("/proc")/str(pid)
    common._root_status((p/"status").read_bytes());return pid,common._proc_stat((p/"stat").read_bytes(),pid)[1]

def _work_identity(work):
    need(type(work) is type(Path()) and work.is_absolute())
    fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        path,inode=common._scope_fd(fd);need(path==work);return inode
    finally:os.close(fd)

def _installer_identity(root):
    need(type(root) is type(Path()) and root.is_absolute() and root.parent==Path("/tmp") and root.resolve()==root and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}-[a-z0-9_]{8}",root.name) is not None)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd);b=root.lstat()
        need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and (a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode)==(b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode))
        need(Path(os.readlink("/proc/self/fd/"+str(fd)))==root and (fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_RDONLY)
        return a.st_dev,a.st_ino
    finally:os.close(fd)

def register_fresh_evidence_installer_root(root):
    gate();inode=_installer_identity(root);pid,start=_parent_identity()
    need(root not in _OWNED_ROOTS)
    _OWNED_ROOTS[root]=_OwnedInstallerRoot(root,inode,pid,start)

def _root_entry(root):
    need(root in _OWNED_ROOTS);entry=_OWNED_ROOTS[root]
    need(type(entry) is _OwnedInstallerRoot and entry.root==root and entry.inode==_installer_identity(root) and (entry.parent_pid,entry.parent_start)==_parent_identity())
    return entry

def register_fresh_evidence_work(work):
    gate();owner=_root_entry(work.parent);need(owner.work is None and work not in _OWNED_WORK)
    # A failed registration is retained as unknown rather than permitting
    # outer Compose/root cleanup using a missing work record.
    owner.work=work
    inode=_work_identity(work);pid,start=_parent_identity();need((pid,start)==(owner.parent_pid,owner.parent_start))
    _OWNED_WORK[work]=_OwnedLaunch(work,inode,pid,start)

def _entry(work):
    need(work in _OWNED_WORK);entry=_OWNED_WORK[work]
    need(type(entry) is _OwnedLaunch and entry.work==work and entry.inode==_work_identity(work) and (entry.parent_pid,entry.parent_start)==_parent_identity())
    root=_root_entry(work.parent);need(root.work==work and (root.parent_pid,root.parent_start)==(entry.parent_pid,entry.parent_start))
    return entry

def _controller_entry(c):
    need(type(c) is FreshEvidenceController)
    entries=[x for x in _OWNED_WORK.values() if x.controller is c];need(len(entries)==1)
    entry=_entry(entries[0].work);need(entry.controller is c and entry.process is c.process and entry.peer==c.peer)
    return entry

def _fd_ident(fd):
    a=os.fstat(fd);return (a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid,fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)

def _track(entry,fd):
    need(type(fd) is int and fd>=3 and fd not in entry.owned)
    # Preserve uncertainty even if fstat itself fails.
    entry.owned[fd]=None;entry.owned[fd]=_fd_ident(fd)

def _close_tracked(entry,fd):
    need(fd in entry.owned and entry.owned[fd] is not None and _fd_ident(fd)==entry.owned[fd])
    os.close(fd)
    try:os.fstat(fd)
    except OSError as exc:need(exc.errno==errno.EBADF)
    else:need(False)
    del entry.owned[fd]
    if fd==entry.work_fd:entry.work_fd=None

def _close_tracked_many(entry,fds):
    errors=[]
    for fd in fds:
        try:_close_tracked(entry,fd)
        except BaseException:errors.append(fd)
    if errors:raise RuntimeError("fresh evidence owned FD retirement HOLD") from None

def _spawn_ticks(pid):
    return common._proc_stat((Path("/proc")/str(pid)/"stat").read_bytes(),pid)[1]

def _exact_reaped(entry):
    need(entry.launched is True and type(entry.process) is subprocess.Popen and type(entry.pid) is int and entry.pid==entry.process.pid and type(entry.startticks) is int and entry.startticks>0)
    need(entry.process.poll() is not None)
    # If PID has been recycled, never signal it. Original exact child must
    # be reaped by its retained Popen, and original startticks absent.
    path=Path("/proc")/str(entry.pid)/"stat"
    try:raw=path.read_bytes()
    except FileNotFoundError:return
    need(common._proc_stat(raw,entry.pid)[1]!=entry.startticks)

def _verify_entry_absence(entry):
    need(type(entry) is _OwnedLaunch and not entry.owned and entry.work_fd is None and entry.fd_uncertain is False)
    if entry.state in ("NOT_ATTEMPTED","CLOSED_NO_LAUNCH"):
        need(entry.launched is False and entry.process is None and entry.pid is None and entry.startticks is None and entry.peer is None and entry.controller is None)
    else:
        need(entry.state=="REAPED");_exact_reaped(entry)
        if entry.controller is not None:
            c=entry.controller;need(c.process is entry.process and c.peer==entry.peer and (c.read_fd,c.write_fd,c.work_fd)==(-1,-1,-1))

def verify_fresh_evidence_child_absent(work):
    gate();entry=_entry(work);_verify_entry_absence(entry)
    # Record actual checked removal boundary; root guard later runs after
    # inner work path is gone and must not infer absence from that fact alone.
    entry.removal_verified=True;return True

def verify_fresh_evidence_installer_absent(root):
    gate();owner=_root_entry(root)
    associated=tuple(k for k in _OWNED_WORK if k.parent==root)
    # No unknown remaining business scratch directory can be removed by
    # enclosing Compose/root finally, even if no controller was returned.
    need(not any(re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",p.name) is not None for p in root.iterdir()))
    if owner.work is None:
        need(not associated and _root_entry(root) is owner)
        return True
    need(associated==(owner.work,) and owner.work.parent==root and not os.path.lexists(owner.work))
    entry=_OWNED_WORK[owner.work]
    need(type(entry) is _OwnedLaunch and entry.work==owner.work and (entry.parent_pid,entry.parent_start)==(owner.parent_pid,owner.parent_start) and entry.removal_verified is True)
    _verify_entry_absence(entry)
    need(_root_entry(root) is owner and not os.path.lexists(owner.work))
    return True

def _retire_process(process,peer):
    need(type(process) is subprocess.Popen and type(peer) is FreshPeer and peer.role=="child" and process.pid==peer.pid)
    if process.poll() is None:
        _current(peer);process.terminate()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _current(peer);process.kill();process.wait(timeout=5)
    need(process.poll() is not None)

def _make_pipes(entry):
    gate();fds=[]
    for _ in range(2):
        pair=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK);entry.fd_uncertain=True
        # Reserve both exact returned numbers before per-FD observation.
        for fd in pair:
            need(type(fd) is int and fd>=3 and fd not in entry.owned)
            entry.owned[fd]=None;fds.append(fd)
        for fd in pair:entry.owned[fd]=_fd_ident(fd)
        entry.fd_uncertain=False
    need(len(set(fds))==4 and min(fds)>=3)
    a=common._pipe_metadata(fds[0],os.O_RDONLY);b=common._pipe_metadata(fds[2],os.O_RDONLY)
    need(a!=b and common._pipe_metadata(fds[1],os.O_WRONLY)==a and common._pipe_metadata(fds[3],os.O_WRONLY)==b)
    return tuple(fds)

def _finish_registry(entry):
    # Work descriptor can be closed only after exact reaping proof.
    _exact_reaped(entry)
    need(set(entry.owned)<=({entry.work_fd} if entry.work_fd is not None else set()))
    if entry.work_fd is not None:_close_tracked(entry,entry.work_fd)
    need(not entry.owned and entry.work_fd is None and entry.fd_uncertain is False)
    if entry.controller is not None:
        entry.controller.read_fd=entry.controller.write_fd=entry.controller.work_fd=-1
    entry.state="REAPED"

def _failed_launch(entry):
    # Retain uncertainty on any identity/close/reap failure. Never release
    # work locator while an exact launched child may still be alive.
    entry.state="HOLD"
    try:_close_tracked_many(entry,tuple(fd for fd in entry.owned if fd!=entry.work_fd))
    finally:
        if entry.launched:
            need(entry.process is not None)
            if entry.peer is None:entry.process.wait(timeout=5)
            else:_retire_process(entry.process,entry.peer)
            _finish_registry(entry)
            _diagnostic_child_failure(entry.process.poll())
        else:
            need(entry.process is None and not (set(entry.owned)-{entry.work_fd}))
            if entry.work_fd is not None:_close_tracked(entry,entry.work_fd)
            need(not entry.owned and entry.fd_uncertain is False);entry.state="CLOSED_NO_LAUNCH"

def start_fresh_evidence_child(*,work_fd,intent_fd,intent_pin_fd):
    gate();need(len({intent_fd,intent_pin_fd,work_fd})==3 and all(type(x) is int and x>=3 for x in (intent_fd,intent_pin_fd,work_fd)))
    original=common._scope_fd(work_fd);entry=_entry(original[0]);need(entry.inode==original[1] and entry.state=="NOT_ATTEMPTED")
    entry.state="STARTING"
    try:
        owned_work=os.dup(work_fd);entry.fd_uncertain=True;entry.work_fd=owned_work;_track(entry,owned_work);entry.fd_uncertain=False
        need(common._scope_fd(owned_work)==original and (fcntl.fcntl(owned_work,fcntl.F_GETFD)&fcntl.FD_CLOEXEC)!=0)
        fixed=(intent_fd,intent_pin_fd,owned_work)
        budget=_budget(read_fresh_evidence_intent_fds(intent_fd,intent_pin_fd));deadline=common._stage_deadline(budget)
        child_read,parent_write,parent_read,child_write=_make_pipes(entry)
        fds=(*fixed,child_read,child_write);need(len(set(fds))==5)
        argv=[os.fsdecode(x) for x in _expected_argv("child",fds)]
        env={"PATH":"/usr/bin:/bin","HOME":"/tmp","PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres"),"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes","SMARTON_PRODUCT_TEST_PHASE1_ONLY_DISPOSABLE_ONLY":"yes","SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY":"yes",ENV:"yes"}
        # Mark unknown before invoking Popen. A failure without a returned
        # exact child is not proof that no child was created.
        entry.launched=True;entry.state="LAUNCH_UNKNOWN"
        entry.process=subprocess.Popen(argv,pass_fds=fds,close_fds=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,env=env)
        entry.pid=entry.process.pid;entry.startticks=_spawn_ticks(entry.pid)
        for fd in (child_read,child_write):_close_tracked(entry,fd)
        peer=_peer(entry.pid,"child",fds);need(peer.startticks==entry.startticks);entry.peer=peer;_current(peer)
        need(_pipe(peer,parent_write,os.O_WRONLY)!=_pipe(peer,parent_read,os.O_RDONLY))
        _exchange_frame(peer,parent_write,BOOT,budget,deadline,True);_exchange_frame(peer,parent_read,ACK[0],budget,deadline,False)
        result=FreshEvidenceController(entry.process,peer,parent_read,parent_write,owned_work,budget,ack0_monotonic_ns=time.monotonic_ns())
        entry.controller=result;entry.state="RUNNING";return result
    except BaseException:
        _failed_launch(entry);raise

def _parent_scope(c,s):
    entry=_controller_entry(c);work,inode=common._scope_fd(c.work_fd);need(entry.state=="RUNNING" and work==s.work==entry.work and inode==entry.inode)

def _classify_started_ack_failure(budget,deadline):
    # Fixed diagnostic only: distinguish an observed window expiry from
    # transport or peer rejection. Never extend a deadline or accept an ACK.
    try:
        wall,mono=common._clock()
        if mono>=budget.mono_limit_ns or wall>=budget.wall_limit_us:return "started_ack_budget_elapsed"
        if mono/1000000000>=deadline:return "started_ack_stage_elapsed"
        if 0<deadline-mono/1000000000<=0.002:return "started_ack_near_stage_boundary"
    except (ValueError,TypeError,AttributeError,OSError):pass
    return "started_ack"

def _classify_fresh_ack_failure(budget,deadline):
    # Observation-only classification of an existing refused ACK.
    # No actual or passive window changes.
    try:
        wall,mono=common._clock()
        if mono>=budget.mono_limit_ns or wall>=budget.wall_limit_us:return "fresh_ack_budget_elapsed"
        if mono/1000000000>=deadline:return "fresh_ack_stage_elapsed"
        if 0<deadline-mono/1000000000<=0.002:return "fresh_ack_near_stage_boundary"
    except (ValueError,TypeError,AttributeError,OSError):pass
    return "fresh_ack"

def _parent_stage(c,stage):
    global _PARENT_STARTED_SEND_CHECKPOINT,_PARENT_RETIRED_SEND_CHECKPOINT
    need(type(c) is FreshEvidenceController and type(stage) is int and 1<=stage<len(WHEN) and c.stage==stage)
    need(_controller_entry(c).state=="RUNNING")
    phase={1:"started",2:"retired",3:"fresh"}[stage]
    label=phase+"_send"
    if stage==1:_PARENT_STARTED_SEND_CHECKPOINT="started_send"
    if stage==2:_PARENT_RETIRED_SEND_CHECKPOINT="retired_send"
    try:
        deadline=common._stage_deadline(c.budget)
        _exchange_frame(c.peer,c.write_fd,WHEN[stage],c.budget,deadline,True)
        label=phase+"_ack"
        _exchange_frame(c.peer,c.read_fd,ACK[stage],c.budget,deadline,False)
        c.stage=exact_exchange(stage,WHEN[stage],ACK[stage])
        if stage==1:c.ack1_monotonic_ns=time.monotonic_ns()
    except Exception:
        if label=="started_send" and _PARENT_STARTED_SEND_CHECKPOINT in _PARENT_SEND_LABELS:label=_PARENT_STARTED_SEND_CHECKPOINT
        if label=="started_ack":label=_classify_started_ack_failure(c.budget,deadline)
        if label=="fresh_ack":label=_classify_fresh_ack_failure(c.budget,deadline)
        if label=="retired_send" and _PARENT_RETIRED_SEND_CHECKPOINT in _PARENT_RETIRED_SEND_LABELS:label=_PARENT_RETIRED_SEND_CHECKPOINT
        _diagnostic_parent_failure(label,c.budget,c.ack0_monotonic_ns,c.ack1_monotonic_ns);raise

def advance_fresh_evidence_started(controller,*,s,binding,scratch,runtime):
    try:gate();need(type(controller) is FreshEvidenceController and controller.stage==1 and controller.phase1 is None)
    except Exception:
        _diagnostic_parent_failure("started_entry",controller.budget if type(controller) is FreshEvidenceController else None);raise
    from tests.deploy.current115_product_test_phase1_handoff import observe_phase1
    label="started_scope"
    try:
        _parent_scope(controller,s)
        label="started_parent_read"
        actual=observe_phase1(s=s,binding=binding,scratch=scratch,runtime=runtime);controller.phase1=actual
        label="started_clip"
        controller.budget=common._clip_started(controller.budget,actual,*common._clock())
    except Exception:
        _diagnostic_parent_failure(label,controller.budget);raise
    _parent_stage(controller,1)
    try:
        need(observe_phase1(s=s,binding=binding,scratch=scratch,runtime=runtime)==actual)
        common._same_started(controller.budget,actual,*common._clock())
    except Exception:
        _diagnostic_parent_failure("started_recheck",controller.budget);raise

def advance_fresh_evidence_retired(controller,*,s,binding,scratch,runtime,context):
    gate();need(type(controller) is FreshEvidenceController and controller.stage==2)
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import verify_evidence_retired_current
    _parent_scope(controller,s)
    actual=verify_evidence_retired_current(s,binding,scratch,runtime,context);need(actual==controller.phase1)
    common._same_started(controller.budget,actual,*common._clock());_parent_stage(controller,2)
    need(verify_evidence_retired_current(s,binding,scratch,runtime,context)==actual)
    common._same_started(controller.budget,actual,*common._clock())

def _finish(c):
    need(c.stage==len(WHEN));entry=_controller_entry(c);need(entry.state=="RUNNING")
    deadline=common._stage_deadline(c.budget)
    _exchange_frame(c.peer,c.write_fd,FINAL_RELEASE,c.budget,deadline,True)
    _exchange_frame(c.peer,c.read_fd,FINAL_RECEIVED,c.budget,deadline,False)
    common._stage_check(c.budget,deadline);entry.state="HOLD";_close_tracked(entry,c.write_fd);c.write_fd=-1
    need(c.process.wait(timeout=min(5,common._remaining(deadline)))==0)
    common._stage_check(c.budget,deadline);_exact_reaped(entry)
    _close_tracked(entry,c.read_fd);c.read_fd=-1
    _finish_registry(entry);c.stage+=1

def advance_fresh_evidence_issuer(controller,*,s,binding,scratch,runtime,context,prepared,native,expected_observation):
    gate();need(type(controller) is FreshEvidenceController and controller.stage==3)
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import verify_evidence_retired_current
    from tests.deploy.current115_product_test_phase2_fresh_issuer_only_run import observe_evidence_dual_issuer_only
    from tests.deploy.current115_product_test_phase2_dual_topology_observer import DualTopologyObservation,ISSUER_ONLY
    # Caller observation is a comparison target only, never a substitute
    # for either independently observed actual pre/post state.
    need(type(expected_observation) is DualTopologyObservation and expected_observation.stage==ISSUER_ONLY and expected_observation.execution_authorized is False)
    _parent_scope(controller,s)
    actual=verify_evidence_retired_current(s,binding,scratch,runtime,context);need(actual==controller.phase1)
    fresh=observe_evidence_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native);need(type(fresh) is DualTopologyObservation and fresh.execution_authorized is False and fresh==expected_observation)
    common._same_started(controller.budget,actual,*common._clock());_parent_stage(controller,3);_finish(controller)
    post=observe_evidence_dual_issuer_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,native=native)
    need(type(post) is DualTopologyObservation and post.execution_authorized is False and post==fresh==expected_observation and verify_evidence_retired_current(s,binding,scratch,runtime,context)==actual)
    common._same_started(controller.budget,actual,*common._clock())
    # Last actual post-child observation is bound to the initial one and
    # still immediately precedes wrapper cleanup. No authority returned.

def retire_fresh_evidence_child(controller):
    gate();entry=_controller_entry(controller)
    if entry.state=="REAPED":
        need(verify_fresh_evidence_child_absent(entry.work) is True);return
    _failed_launch(entry)
    need(verify_fresh_evidence_child_absent(entry.work) is True)

def run_fresh_evidence_child(fds):
    global _CHILD_ORIGIN_STATE,_CHILD_ORIGIN
    _set_child_hold_checkpoint(80)
    gate();need(type(fds) is tuple and len(fds)==5 and len(set(fds))==5 and _CHILD_ORIGIN_STATE=="UNUSED" and _CHILD_ORIGIN is None)
    role,actual,_,_=_self_profile();need(role=="child" and actual==fds)
    _CHILD_ORIGIN_STATE="STARTING"
    intent_fd,pin_fd,work_fd,read_fd,write_fd=fds
    try:
        from tests.deploy.current115_product_test_phase2_public_history import _capture,PublicHistory
        from tests.deploy.current115_product_test_phase2_child_runtime_locator import _resolve_work,observe_child_start_current,verify_child_retired_current,verify_child_current_again
        from tests.deploy.current115_product_test_phase2_old_native_live_observer import observe_old_native_live
        from tests.deploy.current115_product_test_phase2_fresh_issuer_only_run import observe_fresh_issuer_only_independently
        parent=_peer(os.getppid(),"parent",fds[:2]);work,inode=_local_child(parent,fds)
        budget=_budget(read_fresh_evidence_intent_fds(intent_fd,pin_fd));deadline=common._stage_deadline(budget)
        _child_boot(parent,fds,budget,deadline);_bind_child_origin(parent,fds,work,inode,budget,deadline)
        located=_resolve_work(work_fd);need(located.path==work and located.inode==inode)
        _set_child_hold_checkpoint(81)
        history=_capture(work);need(type(history) is PublicHistory and history.execution_authorized is False and history.work_inode==inode and history.capture_time<history.original_binding_expiry)
        _bind_historical_wait_cap(history)
        need(_local_child(parent,fds)==(work,inode));common._stage_check(budget,deadline);_exchange_frame(parent,write_fd,ACK[0],budget,deadline,True)
        _set_child_hold_checkpoint(82)
        deadline=_child_when(1)
        pre=observe_child_start_current(work_fd,history);need(pre.execution_authorized is False and pre.phase1.binding_sha==history.public.binding_sha)
        _set_child_hold_checkpoint(92)
        budget=_clip_child_started(pre.phase1)
        _set_child_hold_checkpoint(93)
        old_live=observe_old_native_live(work_fd,history);need(old_live.execution_authorized is False and old_live.old_secret_material_equality_proved is False)
        need(pre.native_root==Path("/tmp")/("smarton-product-native-"+history.native_locator[0]) and old_live.work_inode==pre.native_inode and old_live.resources==pre.native_resources)
        need((old_live.approval_sha,old_live.dual_policy_sha,old_live.public_map_sha,old_live.public_spki)==(history.native_public.approval_sha,history.native_public.dual_policy_sha,history.native_public.public_map_sha,history.native_public.public_spki))
        need((old_live.issuer_id,old_live.issuer_image_id,old_live.ui_network_id)==(history.native_locator[2],history.native_locator[3],history.native_locator[1]))
        _set_child_hold_checkpoint(94)
        old_transfer=_old_transfer_budget(_reobserve_child_origin())
        need(_local_child(parent,fds)==(work,inode));common._stage_check(old_transfer,deadline);_exchange_frame(parent,write_fd,ACK[1],old_transfer,min(deadline,common._stage_deadline(old_transfer)),True)
        _set_child_hold_checkpoint(95)
        deadline=_child_when(2)
        _set_child_hold_checkpoint(96)
        retired=verify_child_retired_current(work_fd,pre);need(retired.execution_authorized is False and verify_child_current_again(work_fd,retired)==retired)
        _set_child_hold_checkpoint(97)
        common._same_started(budget,retired.phase1,*common._clock());need(_local_child(parent,fds)==(work,inode));_exchange_frame(parent,write_fd,ACK[2],budget,deadline,True)
        _set_child_hold_checkpoint(98)
        deadline=_child_when(3)
        _set_child_hold_checkpoint(99)
        # The fixed independent child observer itself does exact original
        # current reads before and after the fresh issuer proof. Retain that
        # pair and the same started/peer checks here, not duplicate full reads.
        fresh=observe_fresh_issuer_only_independently(work_fd,retired,old_live);need(fresh.execution_authorized is False)
        common._same_started(budget,retired.phase1,*common._clock());need(_local_child(parent,fds)==(work,inode))
        _set_child_hold_checkpoint(100)
        _exchange_frame(parent,write_fd,ACK[3],budget,deadline,True)
        _set_child_hold_checkpoint(101)
        deadline=common._stage_deadline(budget);_exchange_frame(parent,read_fd,FINAL_RELEASE,budget,deadline,False)
        _exchange_frame(parent,write_fd,FINAL_RECEIVED,budget,deadline,True);_final_eof(parent,read_fd,budget,deadline)
    finally:
        _CHILD_ORIGIN_STATE="BURNED";_CHILD_ORIGIN=None
        common._close_exact(fds)

def _canonical_child_main():
    try:run_fresh_evidence_child(common.exact_fd_args(sys.argv))
    except Exception:
        code=_CHILD_HOLD_CODE
        raise SystemExit(code if type(code) is int and code in _CHILD_HOLD_CODES else 78) from None

if __name__=="__main__":
    # All guarded sibling modules import this canonical module, not __main__.
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import _canonical_child_main
    _canonical_child_main()
