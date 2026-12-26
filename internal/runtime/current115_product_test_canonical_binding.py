"""Fresh canonical product-test business binding; source-only/default HOLD.

Not a prior precursor or reviewer-only approval. Independent root operator
must verify actual fresh business scratch cluster/archive/journal/network,
fresh native issuer policy and distinct actual actors before authorizing
exactly one explicit customer request. No owner/START/claim/receipt/provider.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
import fcntl,json,os,re,stat,time
from internal.runtime.current115_product_test_profile import PURPOSE,PROFILE,ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,ROLE_FIELDS,INSTALLER,INSTALLER_TREE
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,need,canonical,digest,hex64,actor,external,private_net,private_ip
from internal.runtime.current115_a01_metadata_review_intent import SCOPE,PLAN
ROOT=Path(__file__).resolve().parents[2]
BIND_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CANONICAL_CUSTOMER_BINDING_V1"
DB_HOST="business.product-test.smarton.invalid"
ROLES=frozenset(("oidc_challenge_runtime","session_issuer","session_resolver","session_revoker","customer_strategy_requester"))
REVIEWED_CANONICAL_CUSTOMER_PINS=(("internal/runtime/current115_product_test_business_roles.py","59eb0895a81aa6e2f86ef9af6ad3fae873df216b"),
    ("internal/runtime/current115_product_test_canonical_customer.py","8e1bbea9461465469d68349fb89096001b51583c"),
    ("internal/runtime/current115_a01_metadata_review_intent.py","abb620301bee3044e024e0dc5c61aa3b6b0605a4"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("internal/auth/oidc_callback.py","4af75a78553654c50c4b11d95b148ca29dfc3660"),
    ("internal/auth/oidc_challenge.py","a78904b954b074e003d07fa2e1fc3798f63793cc"),
    ("internal/auth/session.py","b53c9eb44eaa599cbaa09bb0bee10a950baf2958"),
    ("internal/runtime/customer_strategy_request.py","86682b087fca45e2db0e5a7747a1faf06de63cd6"),
    ("internal/runtime/railway_mtls_customer.py","3d3c85d5947449f2e08ce7bd7d33113d4e4d2357"),
    ("internal/runtime/railway_customer_db_params.py","723e7117d069556be83e9c6bc099ac763894cc61"),
    ("internal/contracts/service.py","08cce87e8f005abb21d04cae9fb2b81cf8b1b02b"),)
def gate():
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_CANONICAL_CUSTOMER_PINS))
    for p,want in REVIEWED_CANONICAL_CUSTOMER_PINS:
        raw=(ROOT/p).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def request_sha(key):return sha256(key.encode("ascii")).hexdigest()
def hex48(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{48}",v) is not None
def cluster(v):return type(v) is str and re.fullmatch(r"[0-9]{19,20}",v) is not None
@dataclass(frozen=True,slots=True,repr=False)
class ProductTestNativeApproval:
    digest:str
    cluster:str
    journal_sha:str
    cidr:str
    request_sha:str
    expires_at:int
def parse_native(raw,*,expected_sha,now):
    need(type(raw) is bytes and hex64(expected_sha) and digest(raw)==expected_sha)
    scope,sysid,journal,plan,cidr,request,expiry,purpose=raw.decode("ascii").splitlines()
    need(raw==("\n".join((scope,sysid,journal,plan,cidr,request,expiry,purpose))+"\n").encode("ascii"))
    need((scope,plan,purpose)==(SCOPE,PLAN,PURPOSE) and cluster(sysid) and hex64(journal) and hex64(request) and re.fullmatch(r"[0-9]{10}",expiry) is not None)
    private_net(cidr);until=int(expiry);need(type(now) is int and now<until<=now+600)
    return ProductTestNativeApproval(expected_sha,sysid,journal,cidr,request,until)
FIELDS=frozenset(("purpose","native_purpose","profile","issuer","customer_origin","review_origin","customer_audience","reviewer_audience","installer_commit","installer_tree","native_approval_sha","native_request_sha","identity_approval_sha","native_key_policy_sha","product_identity_policy_sha","business_cluster","profile_scope","profile_plan_sha","profile_journal_sha","business_cidr","business_db_host","business_db_ip","customer_business_ip","customer_ui_ip","reviewer_ui_ip","customer_ui_ca_sha","customer_ui_cert_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha","source_archive_sha","scratch_identity_commitment_sha","product_environment_sha","tenant","actors","customer_external_sub","reviewer_external_sub","request_key","expires_at","fixture_only","provider_transport","product_receipt_authorized"))
@dataclass(frozen=True,slots=True,repr=False)
class ProductTestCanonicalBinding:
    raw:bytes
    digest:str
    native:ProductTestNativeApproval
    def record(self):return json.loads(self.raw)
def parse_binding(raw,*,expected_sha,native,identity,expected_native_policy_sha,expected_reviewer_policy_sha,expected_scratch_sha,now):
    """Pure exact cross-scope binding; no constructed shape authorizes anything."""
    need(type(raw) is bytes and 0<len(raw)<=16384 and hex64(expected_sha) and digest(raw)==expected_sha and type(native) is ProductTestNativeApproval and type(identity) is NativePrecursorApproval)
    def unique(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need((v["purpose"],v["native_purpose"],v["profile"],v["issuer"],v["customer_origin"],v["review_origin"],v["customer_audience"],v["reviewer_audience"],v["installer_commit"],v["installer_tree"],v["profile_scope"],v["profile_plan_sha"],v["business_db_host"])==(BIND_PURPOSE,PURPOSE,PROFILE,ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CUSTOMER_AUDIENCE,AUDIENCE,INSTALLER,INSTALLER_TREE,SCOPE,PLAN,DB_HOST))
    need(v["fixture_only"] is True and v["provider_transport"] is v["product_receipt_authorized"] is False)
    i=identity.record()
    need((v["native_approval_sha"],v["native_request_sha"],v["business_cluster"],v["profile_journal_sha"],v["business_cidr"],v["identity_approval_sha"])==(native.digest,native.request_sha,native.cluster,native.journal_sha,native.cidr,identity.digest))
    need(native.cluster!=i["identity_db_cluster"])
    n=private_net(native.cidr);need(not n.overlaps(private_net(i["db_cidr"])) and not n.overlaps(private_net(i["ui_cidr"])))
    need(private_ip(v["business_db_ip"],n)!=private_ip(v["customer_business_ip"],n))
    ui=private_net(i["ui_cidr"]);need(v["customer_ui_ip"]==i["app_ui_ip"] and private_ip(v["reviewer_ui_ip"],ui) not in (private_ip(v["customer_ui_ip"],ui),private_ip(i["issuer_ui_ip"],ui)))
    need(all(hex64(v[k]) for k in ("customer_ui_ca_sha","customer_ui_cert_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha")) and v["customer_ui_ca_sha"]!=v["reviewer_ui_ca_sha"] and v["customer_ui_cert_sha"]!=v["reviewer_ui_cert_sha"])
    need(all(hex64(x) for x in (expected_native_policy_sha,expected_reviewer_policy_sha,expected_scratch_sha,v["source_archive_sha"])))
    need(v["native_key_policy_sha"]==expected_native_policy_sha and v["product_identity_policy_sha"]==expected_reviewer_policy_sha and v["scratch_identity_commitment_sha"]==v["product_environment_sha"]==expected_scratch_sha)
    need((v["tenant"],v["actors"],v["customer_external_sub"],v["reviewer_external_sub"])==(i["tenant"],i["actors"],i["customer_external_sub"],i["reviewer_external_sub"]))
    need(hex48(v["request_key"]) and request_sha(v["request_key"])==native.request_sha and type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=min(native.expires_at,i["expires_at"]))
    return ProductTestCanonicalBinding(raw,expected_sha,native)
def root_readonly(fd):
    need(os.geteuid()==0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=16384)
    raw=os.pread(fd,16385,0);b=os.fstat(fd)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(len(raw)==a.st_size and ident(a)==ident(b));return raw
def binding_from_fds(native_fd,binding_fd,*,native_sha,binding_sha,identity,expected_native_policy_sha,expected_reviewer_policy_sha,expected_scratch_sha,now):
    gate();native=parse_native(root_readonly(native_fd),expected_sha=native_sha,now=now)
    return parse_binding(root_readonly(binding_fd),expected_sha=binding_sha,native=native,identity=identity,expected_native_policy_sha=expected_native_policy_sha,expected_reviewer_policy_sha=expected_reviewer_policy_sha,expected_scratch_sha=expected_scratch_sha,now=now)

def reviewer_policy_inputs(binding,*,public_spki):
    """Exact shared root reviewer policy input mapping, not policy authority.
    Separate shared reviewed product_test_reviewer_policy_commitment computes
    the digest; the protected root operator must compare it independently.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(public_spki) is dict and 1<=len(public_spki)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and hex64(v) for k,v in public_spki.items()))
    v=binding.record();a=v["actors"]
    return dict(native_identity_approval_sha=v["identity_approval_sha"],native_key_policy_sha=v["native_key_policy_sha"],business_native_approval_sha=v["native_approval_sha"],scratch_sha=v["scratch_identity_commitment_sha"],request_sha=v["native_request_sha"],reviewer_external_sub=v["reviewer_external_sub"],tenant_id=v["tenant"],actors={"subject":a["customer_subject"],"owner_actor":a["owner_actor"],"operator_actor":a["operator_actor"],"worker_actor":a["worker_actor"],"launch_reviewer_actor":a["launch_reviewer_actor"],"configuration_reviewer_actor":a["configuration_reviewer_actor"],"proposed_metadata_reviewer_actor":a["metadata_reviewer_actor"],"proposed_broker_actor":a["broker_actor"]},public_spki=dict(public_spki))
