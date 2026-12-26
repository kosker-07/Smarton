"""Dormant START/round-only handoff; no phase2 or reusable authorization.

All operations are private same-process root fixture work. A future separate
launcher must pin this exact source and explicitly select main_phase1. No
caller SQL, returned credentials, persisted token, or production route.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
import json,os,re,subprocess,sys,time
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_post_start_a01 import PHASE1_SQL,PhaseOne,query_args,verify_phase1
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL,business_catalog,literal,read_only,verify_runtime_live
from tests.deploy.current115_product_test_native_scratch import no_ports
from tests.deploy.current115_product_test_live_owner_current_continuation import canonical,digest,need

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PHASE1_HANDOFF_PINS=(
    ("tests/deploy/current115_product_test_post_start_a01.py","411092bbaa872b5b695f920eb582d8bf5a002057"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
)
VERIFIER="tests/deploy/current115_product_test_post_start_a01.py"
BUSINESS="tests/deploy/current115_product_test_business_scratch.py"
ISSUER="tests/deploy/current115_product_test_continued_permit_issuer.py"
PHASE1_ENV="SMARTON_PRODUCT_TEST_PHASE1_ONLY_DISPOSABLE_ONLY"

def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and os.getenv(PHASE1_ENV)=="yes" and bool(REVIEWED_PHASE1_HANDOFF_PINS))
    need({VERIFIER,BUSINESS}.issubset({p for p,_ in REVIEWED_PHASE1_HANDOFF_PINS}))
    for path,want in REVIEWED_PHASE1_HANDOFF_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def require_mode(phase1_only):
    need(type(phase1_only) is bool)
    if phase1_only:gate()
    else:need(not REVIEWED_PHASE1_HANDOFF_PINS and os.getenv(PHASE1_ENV) is None)

def _projection_statement(binding):
    # Only the four fixed PHASE1_SQL parameters, strict existing ASCII
    # literal validation; no arbitrary statement or identifier input.
    t,s,k,actors=query_args(binding)
    need(type(actors) is list and len(actors)==5)
    parts=PHASE1_SQL.split("%s");need(len(parts)==5)
    values=(literal(t),literal(s),literal(k),"ARRAY["+",".join(literal(a) for a in actors)+"]")
    return "".join(part+value for part,value in zip(parts,values))+parts[-1]

def _observe(s,binding,scratch,runtime,expected):
    need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and digest(canonical(scratch)[:-1])==binding.record()["scratch_identity_commitment_sha"] and runtime==s.prefix+"-runtime")
    actual=s.owned("container",runtime)
    need(actual["Id"]==scratch["target_container_id"] and actual["Image"]==scratch["target_image_id"] and actual["State"]["Running"] is True and actual["Config"]["Labels"].get(BUSINESS_LABEL)==s.token)
    no_ports(actual)
    nets=actual["NetworkSettings"]["Networks"];need(set(nets)=={scratch["network_name"]} and nets[scratch["network_name"]]["IPAddress"]==scratch["db_ip"])
    need(any(x["Type"]=="volume" and x["Name"]==scratch["target_volume"] and x["Destination"]=="/var/lib/postgresql/data" for x in actual["Mounts"]))
    need(business_catalog(runtime)==(scratch["cluster_identifier"],scratch["journal_sha"],scratch["plan_sha"]))
    raw=read_only(runtime,_projection_statement(binding));need(type(raw) is str and 0<len(raw)<=16384)
    rows=json.loads(raw)
    need(type(rows) is dict and type(rows.get("run")) is list and len(rows["run"])==5 and type(rows["run"][4]) is int)
    deadline=rows["run"][4] if expected is None else expected.deadline_us
    commitment=None if expected is None else expected.commitment
    phase=verify_phase1(rows,binding=binding,now=int(time.time()),expected_deadline_us=deadline,expected_commitment=commitment)
    need(read_only(runtime,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)||'|'||(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0|0|0|0")
    return phase

def observe_phase1(*,s,binding,scratch,runtime):
    gate()
    return _observe(s,binding,scratch,runtime,None)

@dataclass(frozen=True,slots=True,repr=False)
class PhaseOneRetiredObservation:
    phase1:PhaseOne
    phase1_permit_sha:str
    retirement_sha:str
    execution_authorized:bool=False

def _retire_independent_issuer():
    from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
    # Exact independently reviewed issuer process; do not read/delete its
    # credentials in this supervisor. Issuer validates owned inventory.
    need(os.path.lexists(CUSTODY))
    result=subprocess.run([sys.executable,"-B",str(ROOT/ISSUER),"--operation","retire"],capture_output=True,timeout=15)
    need(result.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",result.stdout) is not None and not os.path.lexists(CUSTODY))

def finish_phase1_handoff(*,s,binding,scratch,runtime,customer_app,panel,host,live,browser,browser_dir,phase1_before):
    gate()
    from tests.deploy.current115_product_test_owner_current_panel import ProductTestOwnerCurrentPanel
    from tests.deploy.current115_product_test_continued_host import ProductTestContinuedHost,LiveContext
    need(type(panel) is ProductTestOwnerCurrentPanel and type(host) is ProductTestContinuedHost and type(live) is LiveContext and panel.host is host and host._l is live and live.binding==binding and live.scratch==scratch and live.runtime_name==runtime)
    need(type(phase1_before) is PhaseOne and phase1_before.binding_sha==binding.digest and phase1_before.execution_authorized is False)
    # Actual expiry-independent restoration: old role/login/connect/password
    # state, private config+peer, catalogue, relays, phase PKI, root peer denial.
    need(panel.verify_product_test_owner_current_retirement() is True and host.verify_retirement() is True)
    need(browser is not None and browser.poll() is not None and not browser_dir.exists())
    need(verify_runtime_live(scratch,s.token,customer_app) is True)
    # Retire the independent external permit before the second observation.
    # The outer launcher also verifies absence in its unconditional finally.
    _retire_independent_issuer()
    after=_observe(s,binding,scratch,runtime,phase1_before)
    need(after==phase1_before and after.execution_authorized is False)
    record=host._host.record();permit=live.owner.approval_sha
    need(record["owner_permission_sha"]==permit and re.fullmatch(r"[a-f0-9]{64}",permit) is not None)
    # In-memory commitment to independently verified restored exact baseline;
    # not a signed token, authorization, transferable capsule, or output.
    retirement=sha256(canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_PHASE1_RESTORED_OBSERVATION_V1",binding_sha=binding.digest,phase1_commitment=after.commitment,original_deadline_us=after.deadline_us,phase1_permit_sha=permit,host_approval_sha=live.host.approval_sha,initial_hashes=record["initial_hashes"],initial_ident_sha=record["socket_mount"]["initial_ident_sha"],role_baseline_sha=record["role_baseline_sha"],catalogue_sha=record["catalogue_sha"],external_custody_absent=True,execution_authorized=False))).hexdigest()
    return PhaseOneRetiredObservation(after,permit,retirement)
