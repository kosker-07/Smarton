"""Dormant exact evidence-only installer cleanup variant.
The historical installer remains unchanged. The separate fixed variant has
no TemporaryDirectory finalizer; unknown observer liveness preserves owned
scratch and Compose resources instead of reporting cleanup.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import os,re,shutil,stat,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[2]
INSTALLER_SOURCE="tests/deploy/customer_prospective115_host_compose_ci.py"
INSTALLER_BLOB="c0c939435354e711cdde74543ca5be6b4f8734bd"

def need(ok):
    if ok is not True:raise ValueError("fresh issuer evidence installer cleanup HOLD")

def _root_inode(root):
    need(type(root) is type(Path("/tmp")) and root.parent==Path("/tmp") and root.resolve()==root and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}-[a-z0-9_]{8}",root.name) is not None)
    a=root.lstat()
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    return a.st_dev,a.st_ino

def _compose_project_absent(project):
    """Fixed exact owned project inventory; no foreign target or raw output."""
    need(type(project) is str and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}",project) is not None)
    label="label=com.docker.compose.project="+project
    queries=(("container","ls","-aq","--filter",label),("volume","ls","-q","--filter",label),("network","ls","-q","--filter",label))
    for args in queries:
        result=subprocess.run(["docker",*args],capture_output=True,timeout=10)
        need(result.returncode==0 and result.stdout==b"")
    # The exact two non-external project volume slots must be absent even
    # if unexpectedly unlabeled. No raw inventory is emitted.
    for suffix in ("prospective115-business-data","prospective115-local-peer"):
        result=subprocess.run(["docker","volume","ls","-q","--filter","name="+project+"_"+suffix],capture_output=True,timeout=10)
        need(result.returncode==0 and result.stdout==b"")
    return True

@dataclass(slots=True,repr=False)
class _ComposeLifetime:
    root:Path
    root_inode:tuple
    project:str
    state:str="never-attempted"

    def begin(self):
        need(self.state=="never-attempted")
        # Burn before even checking inventory; an ambiguous collision or
        # failed probe cannot accidentally be treated as never-attempted.
        self.state="attempted"
        need(_root_inode(self.root)==self.root_inode and _compose_project_absent(self.project) is True)

    def confirm_down(self):
        # Called only after the exact pinned Compose down returned normally.
        need(self.state=="attempted" and _root_inode(self.root)==self.root_inode and _compose_project_absent(self.project) is True)
        self.state="down-confirmed"

    def verify_removable(self):
        need(_root_inode(self.root)==self.root_inode)
        if self.state=="never-attempted":return True
        need(self.state=="down-confirmed" and _compose_project_absent(self.project) is True)
        return True

def _remove_owned_root(root,inode):
    # Linux fd-relative rmtree is symlink-resistant; refuse unsupported or
    # changed roots rather than following a replacement pathname.
    need(shutil.rmtree.avoids_symlink_attacks is True and _root_inode(root)==inode)
    fd=os.open("/tmp",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.stat(root.name,dir_fd=fd,follow_symlinks=False)
        need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode) and _root_inode(root)==inode)
        shutil.rmtree(root.name,dir_fd=fd)
        need(not os.path.lexists(root))
        try:os.stat(root.name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:pass
        else:need(False)
    finally:os.close(fd)

@contextmanager
def _owned_evidence_installer_directory(project):
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import register_fresh_evidence_installer_root,verify_fresh_evidence_installer_absent
    gate();need(type(project) is str and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}",project) is not None)
    root=Path(tempfile.mkdtemp(prefix=project+"-",dir="/tmp"))
    inode=_root_inode(root)
    register_fresh_evidence_installer_root(root)
    lifetime=_ComposeLifetime(root,inode,project)
    try:yield lifetime
    finally:
        # Both independent child retirement and actual Compose lifetime
        # must be proved. In particular an exception from down must not
        # fall through to root removal; no finalizer or fallback exists.
        need(_root_inode(root)==inode and verify_fresh_evidence_installer_absent(root) is True and lifetime.verify_removable() is True and _root_inode(root)==inode)
        _remove_owned_root(root,inode)

def compile_evidence_installer():
    """Static exact three-site source compile; no installer or process execution."""
    p=ROOT/INSTALLER_SOURCE;need(p.is_file() and not p.is_symlink());raw=p.read_bytes()
    need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==INSTALLER_BLOB)
    text=raw.decode("utf-8")
    old='with tempfile.TemporaryDirectory(prefix=project+"-") as directory:'
    new='with _owned_evidence_installer_directory(project) as lifetime:\n        directory=str(lifetime.root)'
    need(text.count(old)==1);text=text.replace(old,new,1)
    old='        try:\n            cfg=json.loads(dc("--profile","*","config","--format","json"))'
    new='        lifetime.begin()\n'+old
    need(text.count(old)==1);text=text.replace(old,new,1)
    old='finally:dc("--profile","prospective115-peer-review","--profile","prospective115-operator-review","down","-v","--remove-orphans",ok=True)'
    new='finally:\n            need(verify_fresh_evidence_installer_absent(root) is True)\n            dc("--profile","prospective115-peer-review","--profile","prospective115-operator-review","down","-v","--remove-orphans",ok=True)\n            lifetime.confirm_down()'
    need(text.count(old)==1);return text.replace(old,new,1)

def _run_evidence_installer(runtime_test):
    """Fixed trusted same-root supervisor supplies only its compiled runtime hook."""
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import gate
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import verify_fresh_evidence_installer_absent
    gate()
    source=compile_evidence_installer()
    namespace={"__name__":"fresh_issuer_evidence_installer","__file__":str(ROOT/INSTALLER_SOURCE),"need":need,"_owned_evidence_installer_directory":_owned_evidence_installer_directory,"verify_fresh_evidence_installer_absent":verify_fresh_evidence_installer_absent}
    exec(compile(source,"<reviewed-fresh-issuer-evidence-installer>","exec"),namespace)
    return namespace["main"](runtime_test=runtime_test)
