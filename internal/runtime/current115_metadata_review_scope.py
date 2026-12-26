"""Review-only scratch scope descriptor, no grants/DB/activation.

Two distinct protected root-owned descriptors and independently measured
actual current scope are mandatory. This is not evidence by itself or a
metadata owner/reviewer decision. No prior positive/launch-only approval reuse.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network
import fcntl,json,os,re,stat
from internal.runtime.current115_a01_metadata_review_intent import (
    prepare_review_intent,NATIVE_PURPOSE,SCOPE,PLAN,
)

PURPOSE="SMARTON_CURRENT115_METADATA_REVIEW_SCOPE_ONLY_V1"
FIELDS=frozenset(("purpose","intent_text","intent_sha","identity_policy_sha","nonce_sha",
 "root_operator_actor","operator_approval_until","scratch","scratch_sha","reviewer_decision_only","enrollment_authorized","transport_authorized"))
SCRATCH_FIELDS=frozenset(("container_id","image_id","volume_name","network_id","private_ip","private_cidr",
 "source_container_id","source_image_id","source_volume_name","source_archive_sha","source_stopped","approval_mount_sha"))
PROPOSED=frozenset(("proposed_metadata_reviewer_actor","proposed_broker_actor","native_approval_sha",
 "native_approval_purpose","native_approval_until","scratch_identity_commitment_sha","requested_review_until","review_profile"))
def _sha(raw):return sha256(raw).hexdigest()
def _hex(v):return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None
def _need(v):
    if v is not True:raise ValueError("native115 metadata review-only scope HOLD")
def _canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def _pairs(items):
    d={}
    for k,v in items:_need(k not in d);d[k]=v
    return d
def _read_fd(fd,limit):
    _need(type(fd) is int and fd>=0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd);_need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,a.st_nlink,stat.S_IMODE(a.st_mode))==(0,0,1,0o400) and 0<a.st_size<=limit)
    raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    _need(ident(a)==ident(b) and len(raw)==a.st_size);return raw

@dataclass(frozen=True,slots=True,repr=False)
class MetadataNativeApproval:
    digest:str
    cluster_identifier:str
    journal_sha:str
    cidr:IPv4Network
    native_request_sha:str
    expires_at:int
@dataclass(frozen=True,slots=True,repr=False)
class ReviewScopeCandidate:
    digest:str
    canonical_record:bytes
    state:str="INDEPENDENT_SCOPE_REVIEW_REQUIRED"
    enrollment_authorized:bool=False
    transport_authorized:bool=False

def parse_native(raw,*,expected_sha,expected_request_sha,now):
    try:
        _need(type(raw) is bytes and 0<len(raw)<=1024 and _hex(expected_sha) and _sha(raw)==expected_sha and _hex(expected_request_sha))
        scope,cluster,journal,plan,cidr,request,expiry,purpose=raw.decode("ascii").splitlines()
        _need(raw==("\n".join((scope,cluster,journal,plan,cidr,request,expiry,purpose))+"\n").encode("ascii"))
        _need(scope==SCOPE and plan==PLAN and purpose==NATIVE_PURPOSE and request==expected_request_sha and _hex(journal))
        _need(re.fullmatch("[0-9]{19,20}",cluster) is not None and re.fullmatch("[1-9][0-9]{0,11}",expiry) is not None and type(now) is int and now<int(expiry)<=now+1200)
        net=IPv4Network(cidr,strict=True)
        _need(str(net)==cidr and 16<=net.prefixlen<=30 and any(net.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
        return MetadataNativeApproval(expected_sha,cluster,journal,net,request,int(expiry))
    except Exception:raise ValueError("native115 metadata review-only scope HOLD") from None

def native_from_fd(fd,**kw):return parse_native(_read_fd(fd,1024),**kw)

def parse_scope(raw,*,expected_sha,native,observed_context,observed_scratch,expected_policy_sha,expected_nonce_sha,expected_root_actor,now):
    """Compare independent actual locked root witness, not browser DTOs."""
    try:
        _need(type(raw) is bytes and 0<len(raw)<=16384 and _hex(expected_sha) and _sha(raw)==expected_sha and type(native) is MetadataNativeApproval)
        doc=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
        _need(type(doc) is dict and set(doc)==FIELDS and raw==_canonical(doc)+b"\n")
        _need(doc["purpose"]==PURPOSE and doc["reviewer_decision_only"] is True and doc["enrollment_authorized"] is False and doc["transport_authorized"] is False)
        _need(_hex(expected_policy_sha) and _hex(expected_nonce_sha) and (doc["identity_policy_sha"],doc["nonce_sha"],doc["root_operator_actor"])==(expected_policy_sha,expected_nonce_sha,expected_root_actor))
        _need(type(expected_root_actor) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,95}",expected_root_actor) is not None)
        _need(type(doc["intent_text"]) is str and _hex(doc["intent_sha"]))
        raw_intent=doc["intent_text"].encode("ascii")
        intent=json.loads(doc["intent_text"],object_pairs_hook=_pairs)
        _need(type(intent) is dict and set(intent)=={"purpose","intent"})
        v=intent["intent"];actual=prepare_review_intent(v,now=now)
        _need(actual.canonical_record==raw_intent and actual.commitment_sha256==doc["intent_sha"])
        _need((v["profile_cluster_identifier"],v["profile_journal_sha"],v["native_request_sha"],v["native_approval_sha"],v["native_approval_until"])==
            (native.cluster_identifier,native.journal_sha,native.native_request_sha,native.digest,native.expires_at))
        actors=("subject","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor")
        _need(expected_root_actor not in (v[k] for k in actors))
        _need(type(doc["operator_approval_until"]) is int and now<v["requested_review_until"]<=doc["operator_approval_until"]<=min(v["lease_until"],v["launch_review_until"],v["hold_until"],v["owner_review_until"],native.expires_at))
        keys=set(v)-PROPOSED
        _need(type(observed_context) is dict and set(observed_context)==keys and all(type(observed_context[k]) is type(v[k]) and observed_context[k]==v[k] for k in keys))
        scratch=doc["scratch"]
        _need(type(scratch) is dict and set(scratch)==SCRATCH_FIELDS and type(observed_scratch) is dict and set(observed_scratch)==SCRATCH_FIELDS)
        _need(all(type(scratch[k]) is type(observed_scratch[k]) and scratch[k]==observed_scratch[k] for k in SCRATCH_FIELDS))
        _need(all(_hex(scratch[k]) for k in ("container_id","network_id","source_container_id","source_archive_sha","approval_mount_sha")))
        _need(all(type(scratch[k]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",scratch[k]) is not None for k in ("image_id","source_image_id")))
        _need(all(type(scratch[k]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",scratch[k]) is not None for k in ("volume_name","source_volume_name")))
        _need(scratch["container_id"]!=scratch["source_container_id"] and scratch["volume_name"]!=scratch["source_volume_name"] and scratch["source_stopped"] is True)
        ip=IPv4Address(scratch["private_ip"])
        _need(str(native.cidr)==scratch["private_cidr"] and str(ip)==scratch["private_ip"] and ip in native.cidr and ip not in (native.cidr.network_address,native.cidr.broadcast_address) and not ip.is_loopback)
        _need(scratch["approval_mount_sha"]==native.digest and _sha(_canonical(scratch))==doc["scratch_sha"]==v["scratch_identity_commitment_sha"])
        return ReviewScopeCandidate(expected_sha,raw)
    except Exception:raise ValueError("native115 metadata review-only scope HOLD") from None

def scope_from_fd(fd,**kw):return parse_scope(_read_fd(fd,16384),**kw)
