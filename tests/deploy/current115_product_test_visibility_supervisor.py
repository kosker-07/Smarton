"""Source-only protected product-test visibility verification supervisor.

No installer, credential creation, reviewer role grant, product scope or
visibility registration. Actual scope and native identity adaption require
separate independent source approval. Prior reviewer-only receipts and
native precursor observations are not product request/current authority.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
import json,os,re,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy.current115_product_test_visibility_overlay import PURPOSE,POLICY_MAP_SHA,S
from tests.deploy.current115_product_test_profile_compiler import TEST_PROFILE,TEST_NATIVE_PURPOSE
from tests.deploy.current115_product_test_current_proof_compiler import _witness_query,exact,HOST_PATH,HOST_BLOB
ROOT=Path(__file__).resolve().parents[2]
POLICY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_VISIBILITY_OPERATOR_POLICY_V1"
SIGNATURE_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_VISIBILITY_SIGNATURE_V1\0"
REVIEWED_SUPERVISOR_PINS=()
REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS=()
POLICY_FIELDS=frozenset(("purpose","scope_approval_sha","intent_sha","identity_policy_sha","scratch_sha","policy_map_sha",
 "native_request_sha","manifest_sha","native_identity_profile_sha","source_tree_sha","installer_tree_sha","topology_sha",
 "operator_actor","operator_max_until","signing_public_sha"))
APPROVAL_FIELDS=frozenset(("purpose","scope_approval_sha","intent_sha","identity_policy_sha","scratch_sha","policy_map_sha",
 "operator_actor","operator_until","visibility_only","receipt_authorized","enrollment_authorized","transport_authorized"))
def need(ok):
    if ok is not True:raise ValueError("product-test visibility protected verification HOLD")
def digest(raw):return sha256(raw).hexdigest()
def hexn(v,n):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None
def label(v):
    return type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None
def pairs(items):
    result={}
    for k,v in items:need(k not in result);result[k]=v
    return result
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def parse(raw,expected_sha,fields):
    need(type(raw) is bytes and 0<len(raw)<=8192 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    value=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(value) is dict and set(value)==fields and canonical(value)==raw)
    return value

@dataclass(frozen=True,slots=True,repr=False)
class RegisteredScopeWitness:
    """Approval binding for host review only, NOT reviewer transaction proof."""
    scope_approval_sha:str
    intent_sha:str
    identity_policy_sha:str
    scratch_sha:str
    native_request_sha:str
    manifest_sha:str
    original_root_actor:str
    distinct_actors:tuple
    scope_until:int

@dataclass(frozen=True,slots=True,repr=False)
class VerifiedVisibilityCandidate:
    digest:str
    canonical_record:bytes
    state:str="HOLD_INDEPENDENT_VISIBILITY_ACTIVATION_REQUIRED"
    receipt_authorized:bool=False
    execution_authorized:bool=False

def verify_signature_contract(*,policy_raw,expected_policy_sha,approval_raw,expected_approval_sha,signature,public,
                              expected_public_sha,witness,expected_identity_profile_sha,expected_source_tree_sha,
                              expected_installer_tree_sha,expected_topology_sha,now):
    """Pure exact-binding + signature check; supplied witness never proves current."""
    need(type(witness) is RegisteredScopeWitness and type(now) is int)
    p=parse(policy_raw,expected_policy_sha,POLICY_FIELDS);a=parse(approval_raw,expected_approval_sha,APPROVAL_FIELDS)
    need(p["purpose"]==POLICY_PURPOSE and a["purpose"]==PURPOSE)
    need(all(hexn(p[k],64) for k in ("scope_approval_sha","intent_sha","identity_policy_sha","scratch_sha","policy_map_sha","native_request_sha","manifest_sha","native_identity_profile_sha","topology_sha","signing_public_sha")))
    need(hexn(p["source_tree_sha"],40) and hexn(p["installer_tree_sha"],40))
    need((p["native_identity_profile_sha"],p["source_tree_sha"],p["installer_tree_sha"],p["topology_sha"])==
         (expected_identity_profile_sha,expected_source_tree_sha,expected_installer_tree_sha,expected_topology_sha))
    common=("scope_approval_sha","intent_sha","identity_policy_sha","scratch_sha")
    need(tuple(p[k] for k in common)==tuple(a[k] for k in common)==(witness.scope_approval_sha,witness.intent_sha,witness.identity_policy_sha,witness.scratch_sha))
    need((p["native_request_sha"],p["manifest_sha"])==(witness.native_request_sha,witness.manifest_sha))
    need(p["policy_map_sha"]==a["policy_map_sha"]==POLICY_MAP_SHA)
    need(label(p["operator_actor"]) and p["operator_actor"]==a["operator_actor"] and p["operator_actor"] not in witness.distinct_actors+(witness.original_root_actor,))
    need(type(p["operator_max_until"]) is int and type(a["operator_until"]) is int and type(witness.scope_until) is int and now<a["operator_until"]<=p["operator_max_until"]<=witness.scope_until)
    need(a["visibility_only"] is True and a["receipt_authorized"] is False and a["enrollment_authorized"] is False and a["transport_authorized"] is False)
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64 and hexn(expected_public_sha,64)
         and digest(public)==p["signing_public_sha"]==expected_public_sha)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,SIGNATURE_DOMAIN+approval_raw)
    except Exception:raise ValueError("product-test visibility protected verification HOLD") from None
    return VerifiedVisibilityCandidate(expected_approval_sha,approval_raw)

def protected_candidate_from_fds(*,policy_fd,approval_fd,signature_fd,public_fd,**expected):
    """Exact protected root 0400 FDs; no signing, registration or grant."""
    return verify_signature_contract(policy_raw=_read_fd(policy_fd,8192),approval_raw=_read_fd(approval_fd,8192),
        signature=_read_fd(signature_fd,64),public=_read_fd(public_fd,32),**expected)

def require_reviewed_supervisor():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
         and os.getenv("SMARTON_PRODUCT_TEST_VISIBILITY_SCOPE_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_SUPERVISOR_PINS) and bool(REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS))
    for path,want in REVIEWED_SUPERVISOR_PINS+REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS:
        raw=(ROOT/path).read_bytes()
        need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def read_actual_registered_scope(panel):
    """Independent actual root-peer binding witness. Not current proof.

    Future reviewed host must also independently prove scratch containment,
    exact native identity config and original request from genuine precursor.
    No app supplied scope dict can replace actual rows. Locks are rolled back.
    """
    require_reviewed_supervisor()
    query=_witness_query(exact(ROOT,HOST_PATH,HOST_BLOB))
    query=query.replace(") INTO actual\n      FROM",")\n      FROM").replace("(t,s,k,j,'A01','A01')","(%s,%s,%s,%s,'A01','A01')")
    with panel.admin_connect("smarton") as c:
        need(c.execute("SELECT current_database(),current_user,session_user,inet_client_addr() IS NULL").fetchone()==("smarton","smarton_admin","smarton_admin",True))
        rows=c.execute("SELECT b.approval_sha,b.intent_sha,b.identity_policy_sha,b.scratch_sha,b.root_operator_actor,b.operator_approval_until,b.intent FROM "+S+".approved_scope b WHERE b.slot AND NOT EXISTS(SELECT FROM "+S+".revoked) AND "+S+".active_scope() IS NOT NULL FOR SHARE").fetchall()
        need(len(rows)==1)
        approval,intent_sha,policy_sha,scratch_sha,root_actor,until,v=rows[0]
        need(type(v) is dict and v["review_profile"]==TEST_PROFILE and v["native_approval_purpose"]==TEST_NATIVE_PURPOSE and v["fixture_only"] is True)
        need((v["product_environment_sha"],v["product_identity_policy_sha"])==(scratch_sha,policy_sha))
        proof=c.execute(query,(v["tenant_id"],v["subject"],v["request_key"],v["job_id"])).fetchall()
        need(len(proof)==1 and type(proof[0][0]) is dict and all(v.get(k)==x for k,x in proof[0][0].items()))
        actors=tuple(v[k] for k in ("subject","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor"))
        need(len(set(actors))==len(actors) and int(time.time())<until)
        witness=RegisteredScopeWitness(approval,intent_sha,policy_sha,scratch_sha,v["native_request_sha"],v["manifest_sha"],root_actor,actors,until)
        c.rollback()
    return witness

def fixed_policy_inventory(panel):
    """Bounded catalogue-only inventory, no business rows.

    Host must compare actual normalized definition hashes to independently
    measured exact reviewed dormant install witness, before/after retirement.
    """
    require_reviewed_supervisor()
    return tuple(panel.admin("""
      SELECT n.nspname,c.relname,p.polname,p.polcmd,p.polpermissive,p.polroles::text,
       encode(sha256(convert_to(coalesce(pg_get_expr(p.polqual,p.polrelid),''),'UTF8')),'hex'),
       encode(sha256(convert_to(coalesce(pg_get_expr(p.polwithcheck,p.polrelid),''),'UTF8')),'hex')
      FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE p.polname IN ('product_test_current_read','product_test_current_lock_only')
      ORDER BY n.nspname,c.relname,p.polname"""))

def observe_exact_current(connection,*,expected_server,client_dn,issuer_dn):
    """Only fixed no-arg existing reviewed observer through genuine service DB.

    Source-only until separate exact native identity/host approval. No root
    witness as current proof, no receipt, no direct raw source access.
    """
    require_reviewed_supervisor()
    from internal.runtime.current115_metadata_application_repository import _review_identity
    need(_review_identity(connection,expected_server,client_dn,issuer_dn))
    row=connection.execute("SELECT "+S+".observe_current()").fetchone()
    need(row in ((True,),(False,)))
    return row[0] is True

def execute_visibility_test(*args,**kwargs):
    """No operational grant/claim/activation path.

    Future exact reviewed supervisor must bind genuine fresh test customer
    request + native independent reviewer identity, independently signed
    visibility approval, actual registered scope and measured policy inventory,
    then exercise fixed observer, NOWAIT row lock, concurrent revoke and
    retirement in separate disposable lanes. No synthetic precursor receipt
    or prior root witness is current proof.
    """
    require_reviewed_supervisor()
    raise ValueError("actual protected visibility fixture not independently reviewed")
