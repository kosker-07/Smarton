"""Dormant strict40 preclock immutable images and exact native cleanup.

Separate from full native host execution. Original registered work owns the
prepared native resource object. No native removal while a preliminary child
can still exist; no deadline/identity/permission renewal during cleanup.
"""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import os,pwd,re,shutil,stat,subprocess
from internal.runtime.current115_product_test_native_identity import need
from tests.deploy.current115_product_test_native_scratch import ROOT,mkdir,owned,inspect_resource,cleanup_reserved
from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor
from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages
from tests.deploy.current115_product_test_phase2_dual_topology_observer import _label_inventory

REVIEWED_STRICT40_NATIVE_RESOURCE_PINS=(
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_phase2_dual_topology_observer.py","c2cc16887cf3ea87eed75b117b4748aa926af057"),
    ("tests/deploy/current115_product_test_post_start_a01_native_host.py","ec9ea3aa0483a0f68de34820a6a3c0e7bcb6495a"),
)
STRICT40_DOCKERFILE="deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Strict40.Dockerfile"
# Exact dormant package graph. A future reviewed compiler must explicitly
# regenerate this tuple for the activated non-self container profile blob;
# the outer launcher pins this resource module. No runtime fallback.
REVIEWED_STRICT40_PACKAGE_SOURCE_PINS=(
    ("deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Strict40.Dockerfile","d448ac9d1b292e5f4e25160b585a8da0993b4204"),
    ("deploy/smarton/customer-current115-product-test-phase2-reviewer-native/entry.py","a8bb90d945e5ec68bddf8157905b9a558e265998"),
    ("deploy/smarton/customer-current115-product-test-phase2-reviewer-native/requirements.txt","e038ef95051848e411dac3623efb5eb164854b10"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("internal/runtime/current115_a01_metadata_review_intent.py","abb620301bee3044e024e0dc5c61aa3b6b0605a4"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_product_test_active_scope_contract.py","bac1b09d292102a1b005691da79e749400975698"),
    ("tests/deploy/current115_product_test_intent.py","1412041f23c68feb99917da302dc5ca60dfa424e"),
    ("tests/deploy/current115_product_test_phase2_strict40_container_profile.py","dc816740162deca34a1fa1dbd0de7438dd3c2385"),
    ("tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py","467aa2a3ea0a7093598d86c3206ad2cf517e47ca"),
    ("tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py","c5d27f2f9e311890aa12209ab3d55fb2aa417f51"),
    ("tests/deploy/current115_product_test_phase2_verified_identity_only.py","13ed5de04b3c009a49a3a8a1577910bf777aef6b"),
    ("tests/deploy/current115_product_test_profile_compiler.py","51c831781446010b70c562c1ac820f3885eca264"),
)
REQUIRED_STRICT40_PACKAGE_SOURCE_PATHS=frozenset((
    "deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Strict40.Dockerfile",
    "deploy/smarton/customer-current115-product-test-phase2-reviewer-native/entry.py",
    "deploy/smarton/customer-current115-product-test-phase2-reviewer-native/requirements.txt",
    "internal/auth/oidc_identity.py",
    "internal/runtime/current115_a01_metadata_review_intent.py",
    "internal/runtime/current115_metadata_review_scope.py",
    "internal/runtime/current115_product_test_canonical_binding.py",
    "internal/runtime/current115_product_test_native_identity.py",
    "internal/runtime/current115_product_test_profile.py",
    "tests/deploy/current115_product_test_active_scope_contract.py",
    "tests/deploy/current115_product_test_intent.py",
    "tests/deploy/current115_product_test_phase2_strict40_container_profile.py",
    "tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py",
    "tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py",
    "tests/deploy/current115_product_test_phase2_verified_identity_only.py",
    "tests/deploy/current115_product_test_profile_compiler.py",
))
_OWNED_PREPARATIONS={}

@dataclass(slots=True,repr=False)
class _BrowserReservation:
    inode:tuple
    gid:int
    state:str="RESERVED"
    process:object=None

@dataclass(slots=True,repr=False)
class _Preparation:
    work:Path
    work_inode:tuple
    native_inode:tuple
    prepared:PreparedImages
    browser:_BrowserReservation|None=None

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_NATIVE_RESOURCE_PINS
    required=frozenset(["internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_product_test_profile.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_native_scratch_supervisor.py","tests/deploy/current115_product_test_phase2_dual_topology_observer.py","tests/deploy/current115_product_test_post_start_a01_native_host.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    _reviewed_leaf_sources()

def validate_package_source_pins(pins):
    """Pure exact source set; actual source readback remains mandatory."""
    need(type(pins) is tuple and len(pins)==len(REQUIRED_STRICT40_PACKAGE_SOURCE_PATHS) and all(type(x) is tuple and len(x)==2 and
        type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==REQUIRED_STRICT40_PACKAGE_SOURCE_PATHS and tuple(sorted(pins))==pins)
    return pins

def _verify_package_sources():
    """Fixed repository package inputs, including external profile blob."""
    gate();pins=validate_package_source_pins(REVIEWED_STRICT40_PACKAGE_SOURCE_PINS)
    for name,want in pins:
        p=ROOT/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    return pins

def _preclock(work):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _entry,_verify_entry_absence
    entry=_entry(work);need(entry.state=="NOT_ATTEMPTED")
    _verify_entry_absence(entry)
    return entry.inode

def _expected(n):
    """Only these fixed native names may ever be owned by this projection."""
    need(type(n) is Supervisor and type(n.token) is str and re.fullmatch(r"[a-f0-9]{12}",n.token) is not None)
    need(n.prefix=="smarton-product-native-"+n.token and n.work==Path("/tmp")/n.prefix and n.browser_dir==Path("/tmp")/(n.prefix+"-browser"))
    return frozenset({("image",n.prefix+"-issuer:review"),("image",n.prefix+"-app:review"),("network",n.prefix+"-dbnet"),
        ("network",n.prefix+"-uinet"),("volume",n.prefix+"-identity"),("container",n.prefix+"-db"),("container",n.prefix+"-issuer"),("container",n.prefix+"-reviewer")})

def _directory_inode(path,uid,gid,mode):
    a=path.lstat();need(path.resolve()==path and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(uid,gid,mode))
    return a.st_dev,a.st_ino

def _resource_scope(n,native_inode):
    gate();expected=_expected(n);reserved=set(n.reserved)
    need(len(reserved)==len(n.reserved) and reserved<=expected and _label_inventory(n.token)<=reserved)
    if n.work_created:
        need(type(native_inode) is tuple and _directory_inode(n.work,0,0,0o700)==native_inode)
    else:need(not os.path.lexists(n.work))
    return expected

def _remove_exact_tree(path,inode,uid,gid,mode):
    """Remove children only through the originally pinned directory FD."""
    gate();need(type(inode) is tuple and shutil.rmtree.avoids_symlink_attacks is True and path.parent==Path("/tmp"))
    parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fd=os.open(path.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
        try:
            def current():
                a=os.fstat(fd);b=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(uid,gid,mode,*inode) and
                    (b.st_uid,b.st_gid,b.st_mode,b.st_dev,b.st_ino)==(a.st_uid,a.st_gid,a.st_mode,a.st_dev,a.st_ino))
            current()
            for name in os.listdir(fd):
                current()
                child=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if stat.S_ISDIR(child.st_mode):shutil.rmtree(name,dir_fd=fd)
                else:os.unlink(name,dir_fd=fd)
            current();need(not os.listdir(fd))
            os.rmdir(path.name,dir_fd=parent);need(not os.path.lexists(path))
        finally:os.close(fd)
    finally:os.close(parent)

def _held(prepared,work):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _entry
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor and id(prepared) in _OWNED_PREPARATIONS)
    held=_OWNED_PREPARATIONS[id(prepared)];need(type(held) is _Preparation and held.prepared is prepared and held.work==work and held.work_inode==_entry(work).inode)
    return held

def register_browser_directory(prepared,*,work,controller):
    """Immediately after exact mkdir, before plan publication or process launch."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_signer_absent
    held=_held(prepared,work);n=prepared.resource
    need(verify_preliminary_signer_absent(controller,work) is True and held.browser is None and n.browser is None and not n.browser_created)
    _resource_scope(n,held.native_inode)
    account=pwd.getpwnam(os.environ["SUDO_USER"]);need(account.pw_uid not in (0,65534) and account.pw_gid!=0)
    held.browser=_BrowserReservation(_directory_inode(n.browser_dir,0,account.pw_gid,0o750),account.pw_gid)

def mark_browser_launch_attempt(prepared,*,work):
    """Burn before Popen; an unconfirmed launch is never cleanup absence."""
    gate();held=_held(prepared,work);b=held.browser;n=prepared.resource
    need(type(b) is _BrowserReservation and b.state=="RESERVED" and n.browser is None and not n.browser_created and
        _directory_inode(n.browser_dir,0,b.gid,0o750)==b.inode)
    b.state="ATTEMPTED"

def register_browser_process(prepared,*,work,process):
    """Immediately after actual Popen and exact resource bookkeeping."""
    gate();held=_held(prepared,work);b=held.browser;n=prepared.resource
    need(type(b) is _BrowserReservation and b.state=="ATTEMPTED" and type(process) is subprocess.Popen and n.browser is process and n.browser_created is True and
        _directory_inode(n.browser_dir,0,b.gid,0o750)==b.inode)
    b.process=process;b.state="PUBLISHED"

def _retire_exact(n,work,native_inode,browser):
    """All actual removals require exact child absence and owned inodes."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_child_absent
    need(verify_preliminary_child_absent(work) is True)
    expected=_resource_scope(n,native_inode)
    if browser is None:
        need(n.browser is None and not n.browser_created and not os.path.lexists(n.browser_dir))
    else:
        need(type(browser) is _BrowserReservation)
        if browser.state=="REMOVED":
            need(n.browser is None and not n.browser_created and not os.path.lexists(n.browser_dir))
        else:
            if browser.state=="RESERVED":need(n.browser is None and not n.browser_created)
            else:need(browser.state=="PUBLISHED" and type(browser.process) is subprocess.Popen and n.browser is browser.process and n.browser_created is True and browser.process.poll() is not None)
            need(_directory_inode(n.browser_dir,0,browser.gid,0o750)==browser.inode)
            _remove_exact_tree(n.browser_dir,browser.inode,0,browser.gid,0o750)
            browser.state="REMOVED";n.browser=None;n.browser_created=False
    need(verify_preliminary_child_absent(work) is True)
    _resource_scope(n,native_inode)
    # No broad host cleanup: exact recorded names first, then pinned root.
    order=[x for k in ("container","volume","network","image") for x in reversed(n.reserved) if x[0]==k]
    cleanup_reserved(order,n.token)
    need(not _label_inventory(n.token) and all(inspect_resource(k,p) is None for k,p in expected))
    if n.work_created:
        need(_directory_inode(n.work,0,0,0o700)==native_inode)
        _remove_exact_tree(n.work,native_inode,0,0,0o700);n.work_created=False
    n.reserved.clear()
    need(not os.path.lexists(n.work) and not os.path.lexists(n.browser_dir) and not _label_inventory(n.token))
    return True

def prepare_images_before_clock(work):
    """Exact original registered NOT_ATTEMPTED work, only immutable images."""
    gate();inode=_preclock(work);package=_verify_package_sources();n=Supervisor()
    need(not any(x.work==work for x in _OWNED_PREPARATIONS.values()))
    native_inode=None
    try:
        need(not os.path.lexists(n.work));mkdir(n.work);n.work_created=True;native_inode=_directory_inode(n.work,0,0,0o700)
        issuer=n.prefix+"-issuer:review";issuer_id=n.build(issuer,"deploy/smarton/customer-current115-product-test-native-idp/Dockerfile",ROOT/"deploy/smarton")
        reviewer=n.prefix+"-app:review";reviewer_id=n.build(reviewer,STRICT40_DOCKERFILE,ROOT)
        need(owned("image",issuer,n.token)["Id"]==issuer_id and owned("image",reviewer,n.token)["Id"]==reviewer_id and issuer_id!=reviewer_id)
        _resource_scope(n,native_inode)
        need(set(n.reserved)=={("image",issuer),("image",reviewer)} and _label_inventory(n.token)==set(n.reserved) and not any(n.work.iterdir()))
        need(_verify_package_sources()==package and _preclock(work)==inode and n.browser is None and not n.browser_created and not os.path.lexists(n.browser_dir))
        prepared=PreparedImages(n,issuer,issuer_id,reviewer,reviewer_id)
        _OWNED_PREPARATIONS[id(prepared)]=_Preparation(work,inode,native_inode,prepared)
        return prepared
    except BaseException:
        # No child may have been launched; if uncertain, preserve ownership.
        need(_preclock(work)==inode)
        _retire_exact(n,work,native_inode,None)
        raise

def retire_prepared_images(prepared,*,work):
    """Exact same preparation, child reaped/unattempted, expiry independent."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _entry,verify_preliminary_child_absent
    held=_held(prepared,work)
    need(verify_preliminary_child_absent(work) is True)
    n=prepared.resource
    need(prepared.issuer_image==n.prefix+"-issuer:review" and prepared.reviewer_image==n.prefix+"-app:review")
    # Exact repeated retirement permitted only for this same retained object
    # and actual absent names; no reactivation of a retired preparation.
    return _retire_exact(n,work,held.native_inode,held.browser)
