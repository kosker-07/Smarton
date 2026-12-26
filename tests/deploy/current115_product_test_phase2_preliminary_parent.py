"""Dormant fixed preliminary identity-only parent integration. No activation."""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import os,re
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PRELIMINARY_PARENT_PINS=(
    ("tests/deploy/current115_product_test_old_public_custody.py","b12b846deb33fabc18ede9da4b705cd41314d9b9"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation.py","639daec6df9a2b85b541afb8e68fe26e3d78dd6d"),
    ("tests/deploy/current115_product_test_phase2_fresh_issuer_evidence.py","24fad50384b5562aff6dd79d0ba4f771f5c0e7db"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py","a79c108579ec9ec88a5c34c86dfc6ab8f7cf0342"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","d1a330c54c1e3586c2677ee2d856f9fe74130633"),
    ("tests/deploy/current115_product_test_phase2_preliminary_installer.py","cae58db42fb2c5c6225832f6e04fab3da4b96d15"),
)
REQUIRED_PRELIMINARY_PARENT_SOURCES=frozenset((
    "tests/deploy/current115_product_test_phase2_identity_preliminary_entry.py",
    "tests/deploy/current115_product_test_phase2_preliminary_installer.py",
    "tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py",
    "tests/deploy/current115_product_test_phase1_retired_revalidation.py",
    "tests/deploy/current115_product_test_old_public_custody.py",
    "tests/deploy/current115_product_test_phase2_fresh_issuer_evidence.py"))
_REQUIRED_HOST_ENV=(
    ("GITHUB_ACTIONS","true"),("GITHUB_REPOSITORY","kosker-07/Smarton"),
    ("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY","yes"),
    ("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY","yes"),
    ("SMARTON_PRODUCT_TEST_PHASE1_ONLY_DISPOSABLE_ONLY","yes"),
    ("SMARTON_PRODUCT_TEST_RETIRED_PHASE1_REVALIDATION_ONLY","yes"),
    ("SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY","yes"))
_FORBIDDEN_EVIDENCE_ENV="SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY"

def validate_parent_profile_inputs(environment,uid,gid,pins):
    """Pure comparison only; never process provenance or authority."""
    need(type(environment) is dict and type(uid) is type(gid) is int and uid==gid==0)
    need(all(environment.get(k)==value for k,value in _REQUIRED_HOST_ENV) and _FORBIDDEN_EVIDENCE_ENV not in environment)
    need(type(pins) is tuple and len(pins)==len(REQUIRED_PRELIMINARY_PARENT_SOURCES)
        and all(type(x) is tuple and len(x)==2 and type(x[0]) is str and type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins)
        and {path for path,_ in pins}==REQUIRED_PRELIMINARY_PARENT_SOURCES)
    return True

def need(ok):
    if ok is not True:raise ValueError("independent preliminary parent HOLD")

def gate():
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as preliminary_gate
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import require_evidence_mode
    validate_parent_profile_inputs(dict(os.environ),os.geteuid(),os.getegid(),REVIEWED_PRELIMINARY_PARENT_PINS)
    preliminary_gate();require_evidence_mode(False)
    # Outer launcher independently pins this verifier. No self or reciprocal
    # literal pin is accepted by this fixed static parent source set.
    for path,want in REVIEWED_PRELIMINARY_PARENT_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    # Exact independently reviewed, disposable-only source profile.
    return None

def require_parent_mode(enabled):
    need(type(enabled) is bool)
    if enabled:gate()
    else:need(not REVIEWED_PRELIMINARY_PARENT_PINS)

@dataclass(frozen=True,slots=True,repr=False)
class PreliminarySetupResult:
    old_setup:object
    controller:object
