"""Dormant private same-live identity-only preliminary handoff. Hard HOLD.

No identity issuance, role, A01, final decision, callback, resume or export.
Old typed public metadata is historical only; original canonical deadline
and actual runtime-only state are independently reobserved before any future
fresh identity procedure. Separate native/custody implementation missing.
"""
from dataclasses import dataclass
from hashlib import sha1
from ipaddress import IPv4Network
from pathlib import Path
import os,re,stat,time
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_phase1_retired_revalidation import RetiredPhaseOneFacts,_revalidate,gate as retirement_gate
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,confirm_old_public_retired_revalidation,exact_retired_metadata
from tests.deploy.current115_product_test_native_scratch import LABEL,owned,inspect_resource
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS=(
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
    ("tests/deploy/current115_product_test_phase1_handoff.py","54c4eea582f7c8a3c5da72a6de5a4b26bdc1dced"),
    ("tests/deploy/current115_product_test_phase1_retired_revalidation.py","0708aaca3ac6a69d147de9b359153bb13bd2e6cd"),
)
PRELIMINARY_ENV="SMARTON_PRODUCT_TEST_PHASE2_IDENTITY_PRELIMINARY_ONLY"

def need(ok):
    if ok is not True:raise ValueError("fresh identity-only preliminary HOLD")
def gate():
    retirement_gate()
    need(os.getenv(PRELIMINARY_ENV)=="yes" and bool(REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS))
    required={"tests/deploy/current115_product_test_phase1_handoff.py","tests/deploy/current115_product_test_phase1_retired_revalidation.py","tests/deploy/current115_product_test_old_public_custody.py","internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_product_test_canonical_binding.py","internal/runtime/current115_product_test_profile.py"}
    need(type(REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS) is tuple and len(REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS)==len(required) and {p for p,_ in REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS}==required)
    for path,want in REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def require_preliminary_mode(enabled):
    need(type(enabled) is bool)
    if enabled:gate()
    else:need(not REVIEWED_IDENTITY_PRELIMINARY_HANDOFF_PINS and os.getenv(PRELIMINARY_ENV) is None)

@dataclass(frozen=True,slots=True,repr=False)
class RetiredIdentityOnlyContext:
    phase1:PhaseOneRetiredObservation
    facts:RetiredPhaseOneFacts
    old_public:OldPublicCustodyObservation
    old_identity:NativePrecursorApproval
    execution_authorized:bool=False

def verify_historical_context(context,binding):
    """Pure historical metadata equality, never old-identity authorization."""
    need(type(context) is RetiredIdentityOnlyContext and context.execution_authorized is False and type(binding) is ProductTestCanonicalBinding)
    need(type(context.phase1) is PhaseOneRetiredObservation and context.phase1.execution_authorized is False and type(context.facts) is RetiredPhaseOneFacts and context.facts.execution_authorized is False and context.facts.phase1==context.phase1)
    need(type(context.old_public) is OldPublicCustodyObservation and context.old_public.execution_authorized is False and type(context.old_identity) is NativePrecursorApproval)
    old=context.old_identity;b=binding.record();a=old.record()
    need(digest(binding.raw)==binding.digest and digest(old.raw)==old.digest==b["identity_approval_sha"] and context.phase1.phase1.binding_sha==binding.digest)
    need((a["tenant"],a["actors"],a["customer_external_sub"],a["reviewer_external_sub"])==(b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
    need((a["issuer"],a["customer_audience"],a["reviewer_audience"])==(ISSUER,CUSTOMER_AUDIENCE,AUDIENCE))
    fingerprints=context.facts.old_key_fingerprints
    need(type(fingerprints) is tuple and 1<=len(fingerprints)<=4 and len(dict(fingerprints))==len(fingerprints))
    dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":old.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[a["customer_external_sub"],a["reviewer_external_sub"]],"public":dict(fingerprints)}
    need(digest(canonical(dual))==b["native_key_policy_sha"])
    need(context.old_public.binding_sha==binding.digest and context.old_public.owner_permission_sha==context.phase1.phase1_permit_sha)
    return context.phase1.phase1

def verify_retired_identity_only_current(s,binding,scratch,runtime,context):
    """Actual same-live proof twice. No candidate authority or lock claim."""
    gate();expected=verify_historical_context(context,binding)
    need(exact_retired_metadata(context.old_public,context.facts,binding=binding,now=int(time.time()))==expected)
    first=_revalidate(s,binding,scratch,runtime,context.facts)
    need(first==expected and first.execution_authorized is False)
    need(confirm_old_public_retired_revalidation(s=s,binding=binding,scratch=scratch,runtime=runtime,old=context.old_public,facts=context.facts)==context.old_public)
    need(int(time.time())*1000000<expected.deadline_us)
    return first

def prepare_identity_images_before_clock():
    """Future reviewed native host immutable images only, before old clock."""
    gate()
    from tests.deploy.current115_product_test_post_start_a01_native_host import prepare_images
    return prepare_images()

def retire_prepared_identity_images(prepared):
    """Exact existing native cleanup; no permission/deadline predicate."""
    from tests.deploy.current115_product_test_post_start_a01_native_host import cleanup
    cleanup(prepared)

def _prepared_identity_inventory(prepared):
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages,Supervisor
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor)
    n=prepared.resource;need(re.fullmatch(r"[a-f0-9]{12}",n.token) is not None and n.prefix=="smarton-product-native-"+n.token and n.work==Path("/tmp")/n.prefix)
    need(prepared.issuer_image==n.prefix+"-issuer:review" and prepared.reviewer_image==n.prefix+"-app:review")
    return n

def verify_dual_topology(s,binding,scratch,runtime,context,prepared,native):
    """Contract: actual existing business runtime plus separate identity nets.
    Native issuer/app current observer still missing; never positive here.
    """
    gate();verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    n=_prepared_identity_inventory(prepared);need(type(native) is dict and native["prepared"] is prepared and native["ui_network"]==n.prefix+"-uinet")
    db=owned("network",n.prefix+"-dbnet",n.token);ui=owned("network",n.prefix+"-uinet",n.token)
    business=IPv4Network(scratch["private_cidr"],strict=True)
    nets=[]
    for x in (db,ui):
        need(x["Internal"] is True and x["Driver"]=="bridge" and x["Id"]!=scratch["network_id"] and type(x["IPAM"]["Config"]) is list and len(x["IPAM"]["Config"])==1)
        subnet=IPv4Network(x["IPAM"]["Config"][0]["Subnet"],strict=True);need(not subnet.overlaps(business));nets.append(subnet)
    need(not nets[0].overlaps(nets[1]) and ui["Id"]==native["ui_network_id"] and str(nets[1])==native["ui_cidr"])
    # Independent live native issuer/reviewer/custody readback not yet reviewed.
    need(False)

def verify_after_fresh_identity_retirement(s,binding,scratch,runtime,context,prepared):
    """Actual absence + original runtime-only read; not evidence of issuance."""
    gate();n=_prepared_identity_inventory(prepared)
    need(not n.reserved and not n.work_created and not os.path.lexists(n.work) and not os.path.lexists(n.browser_dir))
    names=(("image",prepared.issuer_image),("image",prepared.reviewer_image),("container",n.prefix+"-db"),("container",n.prefix+"-issuer"),("container",n.prefix+"-reviewer"),("network",n.prefix+"-dbnet"),("network",n.prefix+"-uinet"),("volume",n.prefix+"-identity"))
    need(all(inspect_resource(k,name) is None for k,name in names))
    return verify_retired_identity_only_current(s,binding,scratch,runtime,context)

def run_preliminary_identity_only(*,s,binding,scratch,runtime,context,prepared,intent_fd,intent_pin_fd,controller,check):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_parent import gate as parent_gate
    from tests.deploy.current115_product_test_phase2_preliminary_observer import PreliminaryObserverController,verify_preliminary_child_absent
    parent_gate();need(type(controller) is PreliminaryObserverController and callable(check))
    from tests.deploy.current115_product_test_post_start_a01_identity_provenance import read_reviewed_intent_fds
    need(type(intent_fd) is int and type(intent_pin_fd) is int and intent_fd>=3 and intent_pin_fd>=3 and intent_fd!=intent_pin_fd)
    need(read_reviewed_intent_fds(intent_fd,intent_pin_fd).execution_authorized is False)
    n=_prepared_identity_inventory(prepared)
    need(n.work_created is True and set(n.reserved)=={("image",prepared.issuer_image),("image",prepared.reviewer_image)} and len(n.reserved)==2)
    a=n.work.lstat();need(n.work.resolve()==n.work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and not list(n.work.iterdir()))
    need(owned("image",prepared.issuer_image,n.token)["Id"]==prepared.issuer_image_id and owned("image",prepared.reviewer_image,n.token)["Id"]==prepared.reviewer_image_id)
    verify_retired_identity_only_current(s,binding,scratch,runtime,context)
    check("actual_phase2_identity_only_original_current_before_fresh_native",True)
    from tests.deploy.current115_product_test_phase2_native_identity_only_run import run_identity_only
    need(run_identity_only(s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared,intent_fd=intent_fd,intent_pin_fd=intent_pin_fd,controller=controller,check=check) is None)
    need(verify_preliminary_child_absent(s.work) is True)
    need(verify_after_fresh_identity_retirement(s,binding,scratch,runtime,context,prepared)==context.phase1.phase1)
    check("actual_phase2_identity_only_original_runtime_current_after_cleanup",True)
