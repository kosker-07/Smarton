"""Dormant strict40-only stopped reservation and live startup projection.

Only fixed public instruction quiescence and sealed signer-absent scope
can reach the separately reviewed recipe. No actual gate, no internal
cleanup, no reviewer decision, authority, provider or role.
"""
from urllib.parse import urlsplit
import subprocess,time
from internal.runtime.current115_product_test_native_identity import need,digest
from tests.deploy.current115_product_test_native_scratch import LABEL,cmd,mkdir,write,protected_read,mount,wait
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import ROOT as MATERIAL,STATE,fixed_native_slots
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as ops
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as provenance
from tests.deploy.current115_product_test_phase2_strict40_native_observation import _owned_reviewer
from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
from tests.deploy.current115_native_reviewer_e2e_host import preauth_network_stability

REVIEWED_STRICT40_REVIEWER_STARTUP_PINS=(
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_native_reviewer_e2e_host.py","ce9ebc90b3075a9409ac936fb676cc7154e52631"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_REVIEWER_STARTUP_PINS
    required=frozenset(["internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_product_test_profile.py","tests/deploy/current115_native_reviewer_e2e_host.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    _reviewed_leaf_sources()

def reserve_stopped_reviewer(*,controller,s,binding,scratch,runtime,context,native,before,publication,public_material):
    """Fixed actual parent custody reread while child is quiescent."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_public_quiescent
    from tests.deploy.current115_product_test_post_start_a01_identity_custody_lock import hold_operation_lock,assert_current
    need(type(before) is provenance.BeforeInstructionObservation and before.execution_authorized is False and
        type(publication) is ops.PreliminaryInstructionPublication and publication.execution_authorized is False)
    a=native["approval"].record();slots=fixed_native_slots(a["db_cidr"],a["ui_cidr"])
    need(native["ui_cidr"]==a["ui_cidr"] and native["reviewer_ip"]==slots["reviewer_ip"] and a["app_ui_ip"]==slots["app_ui_ip"])
    with hold_operation_lock(s,binding,scratch,runtime) as lease:
        assert_current(lease);need(verify_preliminary_public_quiescent(controller,s.work,sealed=False) is True)
        need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)
        work=ops._work(s,runtime);owned,owner=ops._owned_from_record(work,binding,scratch);ops._matches_owner(owner,before)
        seen=ops._inventory(work,owned,before,context.old_public)
        need(seen.stage=="INSTRUCTION_ISSUED" and seen.execution_authorized is False and
            (seen.instruction_sha,seen.public_sha)==(publication.identity_instruction_sha,publication.identity_public_sha))
        with ops._dir_fd(owned) as fd:
            need(ops._names(owned,fd)==custody.INSTRUCTION_ISSUED)
            actual={"identity-public.key":ops._read_at(owned,fd,"identity-public.key",32),
                "identity-instruction.json":ops._read_at(owned,fd,"identity-instruction.json",8192),
                "identity-instruction.sig":ops._read_at(owned,fd,"identity-instruction.sig",64)}
            need(actual==public_material and digest(actual["identity-instruction.sig"])==seen.instruction_signature_sha)
            ops._verify_signature(actual["identity-public.key"],child.INSTRUCTION_DOMAIN,actual["identity-instruction.json"],actual["identity-instruction.sig"])
            need(ops._names(owned,fd)==custody.INSTRUCTION_ISSUED)
        result=_reserve_stopped_reviewer(native=native,expected_identity_public_sha=publication.identity_public_sha,
            expected_identity_instruction_sha=publication.identity_instruction_sha,public_material=actual)
        need(ops._inventory(work,owned,before,context.old_public)==seen and
            verify_preliminary_public_quiescent(controller,s.work,sealed=False) is True)
        need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)
        assert_current(lease);return result

def _reserve_stopped_reviewer(*,native,expected_identity_public_sha,expected_identity_instruction_sha,public_material):
    """Private stopped reservation after independent preliminary publication.

    The fixed identity-only coordinator must actually read issuer-owned
    public artifacts first. This helper remains hard HOLD, no start.
    """
    gate()
    from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import INSTRUCTION_DOMAIN,INSTRUCTION_FIELDS,_record
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    need(type(public_material) is dict and set(public_material)=={"identity-public.key","identity-instruction.json","identity-instruction.sig"})
    pub=public_material["identity-public.key"];instruction=public_material["identity-instruction.json"];sig=public_material["identity-instruction.sig"]
    need(type(pub) is bytes and len(pub)==32 and digest(pub)==expected_identity_public_sha and
        type(instruction) is bytes and digest(instruction)==expected_identity_instruction_sha and type(sig) is bytes and len(sig)==64)
    Ed25519PublicKey.from_public_bytes(pub).verify(sig,INSTRUCTION_DOMAIN+instruction)
    v=_record(instruction,INSTRUCTION_FIELDS);need(v["identity_only"] is True and v["execution_authorized"] is False and int(time.time())<v["expires_at"]<=native["until"])
    s=native["prepared"].resource;dir=mkdir(s.work/"phase2-reviewer",0o750,0,65534);state=mkdir(s.work/"phase2-reviewer-state",0o700,65534,65534)
    for name,raw in (("identity-approval.json",protected_read(native["approval_path"],16384)),("keys.json",protected_read(native["keys_path"],16384)),
        ("issuer-ca.pem",native["issuer_ca"].read_bytes()),("issuer-cert.pem",native["issuer_cert"].read_bytes()),
        ("reviewer-client-secret",native["reviewer_secret"].encode("ascii")),("ui-ca.pem",native["reviewer_ca"].read_bytes()),("ui-cert.pem",native["reviewer_cert"].read_bytes()),("ui-key.pem",native["reviewer_key"].read_bytes())):
        write(dir/name,raw,gid=65534,mode=0o440)
    for name in sorted(public_material):write(dir/name,public_material[name],gid=65534,mode=0o440)
    # Scope must be independently signed only after exact stopped observation;
    # no scope or private key paths here, and no start.
    app=s.prefix+"-reviewer";s.reserve("container",app)
    cmd("docker","create","--name",app,"--label",LABEL+"="+s.token,"--network",native["ui_network"],"--ip",native["reviewer_ip"],
        "--network-alias","product-review.smarton.invalid","--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0",
        "--read-only","--tmpfs","/tmp:mode=1777","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton",
        "-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE=1",
        "--mount",mount(dir,str(MATERIAL)),"--mount",mount(state,str(STATE.parent),False),native["prepared"].reviewer_image,expected_identity_public_sha,expected_identity_instruction_sha)
    item=_owned_reviewer(native,dir,state,expected_identity_public_sha,expected_identity_instruction_sha,running=False)
    return item,dir,state

def start_exact_reserved(*,controller,s,binding,scratch,runtime,context,native,dir,state,publication,expected_app_id):
    """Only after independently sealed scope and actual current revalidation."""
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import verify_preliminary_signer_absent
    from tests.deploy.current115_product_test_phase2_native_identity_only_run import _scope_metadata
    need(type(publication) is ops.PreliminaryScopePublication and publication.execution_authorized is False)
    need(verify_preliminary_signer_absent(controller,s.work) is True)
    need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)
    m,v,_=_scope_metadata(native,dir,state,publication,expected_app_id)
    item=_owned_reviewer(native,dir,state,publication.identity_public_sha,publication.identity_instruction_sha,running=False)
    need(item["Id"]==expected_app_id and not any(state.iterdir()) and int(time.time())<v["expires_at"])
    app=native["prepared"].resource.prefix+"-reviewer";need(cmd("docker","start",app).decode("ascii").strip()==app)
    def health():
        q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(native["reviewer_ca"]),"--pinnedpubkey","sha256//"+native["reviewer_pin"],
            "--resolve",urlsplit(child.REVIEW_ORIGIN).hostname+":443:"+native["reviewer_ip"],"-o","/dev/null","-w","%{http_code}",child.REVIEW_ORIGIN+"/"],capture_output=True,timeout=4)
        return q.returncode==0 and q.stdout==b"404"
    until=min(time.time()+25,v["expires_at"]);wait(health,until)
    preauth_network_stability(operator_until=v["expires_at"],preparation_until=until,health=health)
    need(verify_preliminary_signer_absent(controller,s.work) is True and verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)
    return m

