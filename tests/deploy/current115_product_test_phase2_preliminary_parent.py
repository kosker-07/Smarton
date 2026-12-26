"""Dormant fixed preliminary identity-only parent integration. No activation."""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PRELIMINARY_PARENT_PINS=()

def need(ok):
    if ok is not True:raise ValueError("independent preliminary parent HOLD")

def gate():
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import gate as preliminary_gate
    from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import require_evidence_mode
    preliminary_gate();require_evidence_mode(False)
    need(bool(REVIEWED_PRELIMINARY_PARENT_PINS))
    for path,want in REVIEWED_PRELIMINARY_PARENT_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    # Independent full preliminary child and signing/native joins not reviewed.
    need(False)

def require_parent_mode(enabled):
    need(type(enabled) is bool)
    if enabled:gate()
    else:need(not REVIEWED_PRELIMINARY_PARENT_PINS)

@dataclass(frozen=True,slots=True,repr=False)
class PreliminarySetupResult:
    old_setup:object
    controller:object
