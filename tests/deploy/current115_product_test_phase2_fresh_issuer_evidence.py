"""Dormant independent fresh issuer-only evidence route. No signing or review authority."""
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import os,time
ROOT=Path(__file__).resolve().parents[2]
EVIDENCE_ENV="SMARTON_PRODUCT_TEST_PHASE2_FRESH_ISSUER_EVIDENCE_ONLY"
REVIEWED_FRESH_ISSUER_EVIDENCE_PINS=(
    ("tests/deploy/current115_product_test_phase1_retired_revalidation.py","0708aaca3ac6a69d147de9b359153bb13bd2e6cd"),
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
    ("tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","90c59ef34df4a10e1aeb5db7b20f49c645f7d128"),
    ("tests/deploy/current115_product_test_phase2_fresh_evidence_installer.py","216fdb6ed468f624f8d6779c288bfd6526c1cb21"),
)

def need(ok):
    if ok is not True:raise ValueError("independent fresh issuer evidence HOLD")

def gate():
    from tests.deploy.current115_product_test_phase1_retired_revalidation import gate as retired_gate
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import require_preliminary_mode
    retired_gate();require_preliminary_mode(False)
    need(os.getenv(EVIDENCE_ENV)=="yes" and bool(REVIEWED_FRESH_ISSUER_EVIDENCE_PINS))
    required={"tests/deploy/current115_product_test_phase1_retired_revalidation.py","tests/deploy/current115_product_test_old_public_custody.py","tests/deploy/current115_product_test_phase2_identity_preliminary_handoff.py","tests/deploy/current115_product_test_phase2_fresh_evidence_installer.py"}
    need(type(REVIEWED_FRESH_ISSUER_EVIDENCE_PINS) is tuple and len(REVIEWED_FRESH_ISSUER_EVIDENCE_PINS)==len(required) and {p for p,_ in REVIEWED_FRESH_ISSUER_EVIDENCE_PINS}==required)
    for path,want in REVIEWED_FRESH_ISSUER_EVIDENCE_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    # Outer exact launcher and separate child/native gates independently
    # verify the remaining evidence-only source graph. No authority here.

def require_evidence_mode(enabled):
    need(type(enabled) is bool)
    if enabled:gate()
    else:need(not REVIEWED_FRESH_ISSUER_EVIDENCE_PINS and os.getenv(EVIDENCE_ENV) is None)

@dataclass(frozen=True,slots=True,repr=False)
class FreshEvidenceSetupResult:
    old_setup:object
    controller:object

def verify_evidence_retired_current(s,binding,scratch,runtime,context):
    """Exact original runtime-only double read, no new admission."""
    gate()
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_historical_context
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _revalidate
    from tests.deploy.current115_product_test_old_public_custody import exact_retired_metadata,confirm_old_public_retired_revalidation
    expected=verify_historical_context(context,binding)
    need(exact_retired_metadata(context.old_public,context.facts,binding=binding,now=int(time.time()))==expected)
    first=_revalidate(s,binding,scratch,runtime,context.facts)
    need(first==expected and first.execution_authorized is False)
    need(confirm_old_public_retired_revalidation(s=s,binding=binding,scratch=scratch,runtime=runtime,old=context.old_public,facts=context.facts)==context.old_public)
    need(int(time.time())*1000000<expected.deadline_us)
    return first

def retire_identity_for_evidence(*,s,binding,scratch,runtime,customer_app,panel,host,live,native,phase1,old_key_fingerprints,old_identity_binding,old_public):
    gate()
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext,verify_historical_context
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _retire_identity_revalidate
    old_identity=native["approval"]
    facts=_retire_identity_revalidate(s=s,binding=binding,scratch=scratch,runtime=runtime,customer_app=customer_app,panel=panel,host=host,live=live,native=native,phase1=phase1,old_key_fingerprints=old_key_fingerprints,old_identity_binding=old_identity_binding,old_public=old_public)
    context=RetiredIdentityOnlyContext(phase1,facts,old_public,old_identity)
    verify_historical_context(context,binding)
    return context
