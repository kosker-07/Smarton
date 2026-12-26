"""Dormant strict40 guarded installer variant. No generic or evidence profile widening."""
from contextlib import contextmanager
from pathlib import Path
import re,tempfile
from tests.deploy.current115_product_test_phase2_fresh_evidence_installer import (
    _root_inode,_ComposeLifetime,_remove_owned_root,compile_evidence_installer,INSTALLER_SOURCE,ROOT,need)

@contextmanager
def _owned_preliminary_installer_directory(project):
    from tests.deploy.current115_product_test_phase2_preliminary_parent import gate
    from tests.deploy.current115_product_test_phase2_preliminary_observer import register_preliminary_installer_root,verify_preliminary_installer_absent
    gate();need(type(project) is str and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}",project) is not None)
    root=Path(tempfile.mkdtemp(prefix=project+"-",dir="/tmp"))
    inode=_root_inode(root);register_preliminary_installer_root(root)
    lifetime=_ComposeLifetime(root,inode,project)
    try:yield lifetime
    finally:
        need(_root_inode(root)==inode and verify_preliminary_installer_absent(root) is True and lifetime.verify_removable() is True and _root_inode(root)==inode)
        _remove_owned_root(root,inode)

def compile_preliminary_installer():
    # Reuse only exact checked static source and private Compose lifetime
    # primitives, never invoke strict37 operational entry or registry.
    text=compile_evidence_installer()
    for old,new in (("_owned_evidence_installer_directory","_owned_preliminary_installer_directory"),("verify_fresh_evidence_installer_absent","verify_preliminary_installer_absent")):
        need(text.count(old)==1);text=text.replace(old,new,1)
    return text

def _run_preliminary_installer(runtime_test):
    from tests.deploy.current115_product_test_phase2_preliminary_parent import gate
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_installer_absent
    gate();source=compile_preliminary_installer()
    namespace={"__name__":"preliminary_identity_only_installer","__file__":str(ROOT/INSTALLER_SOURCE),"need":need,"_owned_preliminary_installer_directory":_owned_preliminary_installer_directory,"verify_preliminary_installer_absent":verify_preliminary_installer_absent}
    exec(compile(source,"<reviewed-preliminary-identity-only-installer>","exec"),namespace)
    return namespace["main"](runtime_test=runtime_test)
