"""Dormant independent final decision process profile.

The final observer is distinct from the preliminary signer. It must retain
its own historical observations before retirement; neither an old successful
fixture nor caller-provided evidence is authority. No process launch.
"""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import fcntl,os,re,stat,sys,time
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,need
from tests.deploy import current115_product_test_phase2_observer_process as common
from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as custody
ROOT=Path(__file__).resolve().parents[2]
PARENT=ROOT/"tests/deploy/current115_product_test_post_start_a01_final_entry.py"
CHILD=ROOT/"tests/deploy/current115_product_test_post_start_a01_final_observer.py"
FLAGS=("--final-intent-fd","--final-intent-pin-fd","--work-fd")
ENV="SMARTON_PRODUCT_TEST_POST_START_A01_FINAL_DECISION_ONLY"
REVIEWED_FINAL_RECIPE_PINS=()
RECIPE_SOURCES=frozenset((
    "tests/deploy/current115_product_test_post_start_a01.py",
    "tests/deploy/current115_product_test_post_start_a01_continuation.py",
    "tests/deploy/current115_product_test_post_start_a01_final_decision_custody.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_app.py",
    "tests/deploy/current115_product_test_post_start_a01_fresh_customer_db_witness.py",
    "tests/deploy/current115_product_test_post_start_a01_final_observer.py",
    "tests/deploy/current115_product_test_post_start_a01_final_entry.py",
))

@dataclass(frozen=True,slots=True,repr=False)
class FinalOrigin:
    pid:int
    parent_pid:int
    ticks:int
    parent_ticks:int
    fds:tuple
    work:object
    execution_authorized:bool=False

def gate():
    # Separate independent root profile and parent/child source graph not
    # activated. Do not open this with preliminary flags or caller metadata.
    need(False)

def expected_argv(role,fds):
    need(role in ("parent","child") and type(fds) is tuple and len(fds)==(2 if role=="parent" else 3))
    need(all(type(x) is int and 3<=x<=999999999 for x in fds) and len(set(fds))==len(fds))
    source=PARENT if role=="parent" else CHILD
    return tuple(os.fsencode(x) for x in (sys.executable,"-B",str(source),*(y for flag,fd in zip(FLAGS,fds) for y in (flag,str(fd)))))

def exact_args(raw,role):
    need(type(raw) is bytes and raw.endswith(b"\\0"))
    parts=tuple(raw[:-1].split(b"\\0"));need(len(parts)==(7 if role=="parent" else 9) and role in ("parent","child"))
    numbers=parts[4::2];need(all(re.fullmatch(rb"[1-9][0-9]{0,8}",n) is not None for n in numbers))
    fds=tuple(int(x) for x in numbers);need(parts==expected_argv(role,fds))
    return fds

def _proc(pid,role):
    need(type(pid) is int and pid>1)
    p=Path("/proc")/str(pid);first=common._proc_stat((p/"stat").read_bytes(),pid)
    common._root_status((p/"status").read_bytes())
    fds=exact_args((p/"cmdline").read_bytes(),role)
    need(common._proc_stat((p/"stat").read_bytes(),pid)==first)
    return first,fds

def _remote_flags(path):
    rows=[x.split()[1:] for x in (path.parent.parent/"fdinfo"/path.name).read_bytes().splitlines() if x.startswith(b"flags:")]
    need(len(rows)==1 and len(rows[0])==1 and re.fullmatch(rb"[0-7]+",rows[0][0]) is not None)
    return int(rows[0][0],8)

def _fd_identity(fd,parent_pid):
    a=os.fstat(fd);path=Path("/proc")/str(parent_pid)/"fd"/str(fd);b=path.stat()
    ident=lambda v:(v.st_dev,v.st_ino,v.st_uid,v.st_gid,v.st_mode,v.st_nlink)
    need(ident(a)==ident(b) and (a.st_uid,a.st_gid)==(0,0))
    need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==(_remote_flags(path)&os.O_ACCMODE)==os.O_RDONLY)
    return a

def observe_final_child_origin(work_fd,intent_fd,intent_pin_fd):
    gate()
    need(os.geteuid()==os.getegid()==0 and os.getenv(ENV)=="yes")
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton")
    need(os.getenv("SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY") is None and os.getenv("SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY") is None)
    pid=os.getpid();(ppid,ticks),fds=_proc(pid,"child")
    need(ppid==os.getppid() and fds==(intent_fd,intent_pin_fd,work_fd))
    (_,parent_ticks),parent_fds=_proc(ppid,"parent");need(parent_fds==fds[:2])
    for fd in fds[:2]:
        a=_fd_identity(fd,ppid);need(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o400 and a.st_nlink==1)
    a=_fd_identity(work_fd,ppid);need(stat.S_ISDIR(a.st_mode) and stat.S_IMODE(a.st_mode)==0o700)
    work,inode=common._scope_fd(work_fd);need(inode==(a.st_dev,a.st_ino))
    need(_proc(pid,"child")==((ppid,ticks),fds) and _proc(ppid,"parent")[0][1]==parent_ticks and _proc(ppid,"parent")[1]==parent_fds)
    return FinalOrigin(pid,ppid,ticks,parent_ticks,fds,custody.primitives.DirectoryIdentity(work,*inode))

def recipe_commitment(pins):
    need(type(pins) is tuple and len(pins)==len(RECIPE_SOURCES))
    need(all(type(x) is tuple and len(x)==2 and type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({x[0] for x in pins}==RECIPE_SOURCES and tuple(sorted(pins))==pins)
    return digest(canonical([list(x) for x in pins]))

def _recipe():
    gate();pins=REVIEWED_FINAL_RECIPE_PINS;result=recipe_commitment(pins)
    for name,want in pins:
        path=ROOT/name;need(path.is_file() and not path.is_symlink() and path.resolve()==path)
        raw=path.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\\0"+raw).hexdigest()==want)
    return result

def observe_final_intent(work_fd,intent_fd,intent_pin_fd):
    """Actual protected FD pair and exact root-owned work identity, no authority."""
    gate();origin=observe_final_child_origin(work_fd,intent_fd,intent_pin_fd)
    recipe=_recipe();pin=_read_fd(intent_pin_fd,65);need(re.fullmatch(rb"[a-f0-9]{64}\\n",pin) is not None)
    raw=_read_fd(intent_fd,8192)
    result=custody.validate_final_intent(raw,expected_sha=pin[:-1].decode("ascii"),expected_recipe_sha=recipe,now=int(time.time()))
    need(observe_final_child_origin(work_fd,intent_fd,intent_pin_fd)==origin)
    need(_read_fd(intent_pin_fd,65)==pin and _read_fd(intent_fd,8192)==raw and _recipe()==recipe)
    return origin,result
