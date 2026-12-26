"""Dormant strict40 reviewer container-only source/package boundary.

Separate installed destination graph. No parent process, PG/business modules,
old full session adapter or source authority. The image compiler must pin this
profile blob externally and populate its exact non-self source pins only after
independent review. Actual entry remains hard HOLD.
"""
from hashlib import sha1
from importlib.metadata import distributions
from pathlib import Path
import os,re,stat
from internal.runtime.current115_product_test_native_identity import need

APP=Path("/app")
ENTRY=Path("/deployment/phase2-reviewer-entry.py")
PROFILE=APP/"tests/deploy/current115_product_test_phase2_strict40_container_profile.py"
SLIM_SESSION_SHA="13ed5de04b3c009a49a3a8a1577910bf777aef6b"
EXPECTED_DISTRIBUTIONS={"pyjwt":"2.15.1","cryptography":"51.0.1","cffi":"2.1.1","pycparser":"3.12"}
REQUIRED_SOURCE_PATHS=frozenset((
    "/app/internal/auth/oidc_identity.py","/app/internal/auth/session.py",
    "/app/internal/runtime/current115_product_test_profile.py","/app/internal/runtime/current115_product_test_native_identity.py",
    "/app/internal/runtime/current115_a01_metadata_review_intent.py","/app/internal/runtime/current115_product_test_canonical_binding.py",
    "/app/internal/runtime/current115_metadata_review_scope.py",
    "/app/tests/deploy/current115_product_test_active_scope_contract.py","/app/tests/deploy/current115_product_test_profile_compiler.py",
    "/app/tests/deploy/current115_product_test_intent.py","/app/tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py",
    "/app/tests/deploy/current115_product_test_reviewer_native.py","/deployment/phase2-reviewer-entry.py"))
REVIEWED_STRICT40_CONTAINER_PINS=(
    ("/app/internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("/app/internal/auth/session.py","13ed5de04b3c009a49a3a8a1577910bf777aef6b"),
    ("/app/internal/runtime/current115_a01_metadata_review_intent.py","abb620301bee3044e024e0dc5c61aa3b6b0605a4"),
    ("/app/internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("/app/internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("/app/internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("/app/internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("/app/tests/deploy/current115_product_test_active_scope_contract.py","bac1b09d292102a1b005691da79e749400975698"),
    ("/app/tests/deploy/current115_product_test_intent.py","1412041f23c68feb99917da302dc5ca60dfa424e"),
    ("/app/tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","467aa2a3ea0a7093598d86c3206ad2cf517e47ca"),
    ("/app/tests/deploy/current115_product_test_profile_compiler.py","51c831781446010b70c562c1ac820f3885eca264"),
    ("/app/tests/deploy/current115_product_test_reviewer_native.py","c5d27f2f9e311890aa12209ab3d55fb2aa417f51"),
    ("/deployment/phase2-reviewer-entry.py","a8bb90d945e5ec68bddf8157905b9a558e265998"),
)

def gate():
    # Only the exact separately reviewed disposable image recipe is eligible.
    validate_pin_metadata(REVIEWED_STRICT40_CONTAINER_PINS)

def validate_pin_metadata(pins):
    """Pure exact installed destination list; not runtime evidence."""
    need(type(pins) is tuple and len(pins)==len(REQUIRED_SOURCE_PATHS) and all(type(x) is tuple and len(x)==2 and
        type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==REQUIRED_SOURCE_PATHS and tuple(sorted(pins))==pins)
    need(dict(pins)["/app/internal/auth/session.py"]==SLIM_SESSION_SHA)
    return pins

def validate_distribution_metadata(rows):
    """Pure exact package allowlist; unknown/additional distribution HOLD."""
    need(type(rows) is tuple and len(rows)==len(EXPECTED_DISTRIBUTIONS) and all(type(x) is tuple and len(x)==2 and
        type(x[0]) is type(x[1]) is str for x in rows))
    need(len({n.lower() for n,_ in rows})==len(rows) and {n.lower():v for n,v in rows}==EXPECTED_DISTRIBUTIONS)

def _root_file(path):
    need(path.resolve()==path)
    a=path.lstat();need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,a.st_nlink)==(0,0,1) and not stat.S_IMODE(a.st_mode)&0o022)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        b=os.fstat(fd);need(0<b.st_size<=262144);raw=os.pread(fd,262145,0);c=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(ident(a)==ident(b)==ident(c)==ident(path.lstat()) and len(raw)==b.st_size)
        return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    finally:os.close(fd)

def _directory(path):
    a=path.lstat();need(path.resolve()==path and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid)==(0,0) and not stat.S_IMODE(a.st_mode)&0o022)

def _installed_paths():
    paths=set()
    for root in (APP,ENTRY.parent):
        _directory(root)
        for base,dirs,files in os.walk(root,followlinks=False):
            parent=Path(base);_directory(parent)
            for name in dirs:_directory(parent/name)
            for name in files:
                path=parent/name;_root_file(path);paths.add(str(path))
    return frozenset(paths)

def require_container_profile():
    """Fixed installed image root only. No caller path, pins or host gate."""
    gate()
    need(os.geteuid()==os.getegid()==65534 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and
        os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE")=="1")
    pins=validate_pin_metadata(REVIEWED_STRICT40_CONTAINER_PINS)
    expected=REQUIRED_SOURCE_PATHS|{str(PROFILE)}
    need(_installed_paths()==expected)
    for path,want in pins:need(_root_file(Path(path))==want)
    # Profile itself is not self-pinned; immutable image recipe pins its blob.
    need(_installed_paths()==expected)
    validate_distribution_metadata(tuple((d.metadata["Name"],d.version) for d in distributions()))
