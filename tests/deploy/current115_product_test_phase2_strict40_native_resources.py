"""Dormant strict40 preclock immutable images and exact native cleanup.

Separate from full native host execution. Original registered work owns the
prepared native resource object. No native removal while a preliminary child
can still exist; no deadline/identity/permission renewal during cleanup.
"""
from dataclasses import dataclass
from pathlib import Path
import os,re,shutil,stat,subprocess
from internal.runtime.current115_product_test_native_identity import need
from tests.deploy.current115_product_test_native_scratch import ROOT,mkdir,owned,inspect_resource
from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor
from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages,DOCKERFILE,_retire_resource
from tests.deploy.current115_product_test_phase2_dual_topology_observer import _label_inventory

REVIEWED_STRICT40_NATIVE_RESOURCE_PINS=()
_OWNED_PREPARATIONS={}

@dataclass(frozen=True,slots=True,repr=False)
class _Preparation:
    work:Path
    work_inode:tuple
    prepared:PreparedImages

def gate():
    need(False)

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

def _resource_scope(n):
    gate();expected=_expected(n);reserved=set(n.reserved)
    need(len(reserved)==len(n.reserved) and reserved<=expected and _label_inventory(n.token)<=reserved)
    if n.work_created:
        a=n.work.lstat();need(n.work.resolve()==n.work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    else:need(not os.path.lexists(n.work))
    return expected

def _retire_exact(n,work):
    """All actual removals require the same reviewed child absence barrier."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_child_absent
    need(verify_preliminary_child_absent(work) is True)
    expected=_resource_scope(n)
    if n.browser_created:
        need(type(n.browser) is subprocess.Popen and n.browser.poll() is not None)
        a=n.browser_dir.lstat();need(n.browser_dir.resolve()==n.browser_dir and stat.S_ISDIR(a.st_mode) and a.st_uid==0 and stat.S_IMODE(a.st_mode)==0o750)
        shutil.rmtree(n.browser_dir);need(not os.path.lexists(n.browser_dir));n.browser=None;n.browser_created=False
    else:need(n.browser is None and not os.path.lexists(n.browser_dir))
    # Existing exact owned removal primitive, not its full host gate.
    need(verify_preliminary_child_absent(work) is True)
    _retire_resource(n)
    need(not n.reserved and not n.work_created and not os.path.lexists(n.work) and not os.path.lexists(n.browser_dir) and not _label_inventory(n.token))
    need(all(inspect_resource(k,p) is None for k,p in expected))
    return True

def prepare_images_before_clock(work):
    """Exact original registered NOT_ATTEMPTED work, only immutable images."""
    gate();inode=_preclock(work);n=Supervisor()
    need(not any(x.work==work for x in _OWNED_PREPARATIONS.values()))
    try:
        need(not os.path.lexists(n.work));mkdir(n.work);n.work_created=True
        issuer=n.prefix+"-issuer:review";issuer_id=n.build(issuer,"deploy/smarton/customer-current115-product-test-native-idp/Dockerfile",ROOT/"deploy/smarton")
        reviewer=n.prefix+"-app:review";reviewer_id=n.build(reviewer,DOCKERFILE,ROOT)
        need(owned("image",issuer,n.token)["Id"]==issuer_id and owned("image",reviewer,n.token)["Id"]==reviewer_id and issuer_id!=reviewer_id)
        _resource_scope(n)
        need(set(n.reserved)=={("image",issuer),("image",reviewer)} and _label_inventory(n.token)==set(n.reserved) and not any(n.work.iterdir()))
        need(_preclock(work)==inode and n.browser is None and not n.browser_created and not os.path.lexists(n.browser_dir))
        prepared=PreparedImages(n,issuer,issuer_id,reviewer,reviewer_id)
        _OWNED_PREPARATIONS[id(prepared)]=_Preparation(work,inode,prepared)
        return prepared
    except BaseException:
        # No child may have been launched; if uncertain, preserve ownership.
        need(_preclock(work)==inode)
        _retire_exact(n,work)
        raise

def retire_prepared_images(prepared,*,work):
    """Exact same preparation, child reaped/unattempted, expiry independent."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _entry,verify_preliminary_child_absent
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor and id(prepared) in _OWNED_PREPARATIONS)
    held=_OWNED_PREPARATIONS[id(prepared)];need(type(held) is _Preparation and held.prepared is prepared and held.work==work and held.work_inode==_entry(work).inode)
    need(verify_preliminary_child_absent(work) is True)
    n=prepared.resource
    need(prepared.issuer_image==n.prefix+"-issuer:review" and prepared.reviewer_image==n.prefix+"-app:review")
    # Exact repeated retirement permitted only for this same retained object
    # and actual absent names; no reactivation of a retired preparation.
    return _retire_exact(n,work)
