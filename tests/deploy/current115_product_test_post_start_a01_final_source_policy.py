"""Dormant independently signed exact synthetic A01 source policy witness.

The resident observer's protected intent pre-pins a distinct source-policy
signer. This does not fetch public sites, call Google or create a DB grant.
The exact approved normalized pair is fixture-only; actual source import
still consumes the matching canonical A01 plan and role RPCs under separate
reviewed host gates.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import canonical,digest
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_envelope import ArtifactInput,RoleJob,Handoff
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,need,hexn,job_key,STAGES
from tests.deploy.current115_product_test_post_start_a01_final_decision_custody import FinalIntent
from tests.deploy import current115_product_test_post_start_a01_source_import as source
from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_INDEPENDENT_A01_SOURCE_POLICY_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_INDEPENDENT_A01_SOURCE_POLICY_SIGNATURE_V1\0"
ACTOR="product-test-source-policy-authorizer"
FIELDS=frozenset(("purpose","binding_sha","phase1_commitment","authorizer_actor","tenant","subject","job_id","worker_actor","scope_id","scope_generation","provider","issued_at","expires_at","inputs","handoffs","documents","policy_sha","fixture_only","execution_authorized","provider_authorized","production_authorized"))
NAMES=("final-source-policy.json","final-source-policy.sig","final-source-policy-public.key")

@dataclass(frozen=True,slots=True,repr=False)
class ObservedSourcePolicy:
    policy_sha:str
    signed_sha:str
    public_sha:str
    expires_at:int
    scope_id:str
    job_sha:str
    receipt_digests:tuple
    execution_authorized:bool=False

def _pairs(items):
    d={}
    for k,v in items:need(k not in d);d[k]=v
    return d

def _never_connect():
    raise ValueError("pure source-policy comparison has no database connection")

def _material(v,binding,phase1,now):
    b=binding.record();a=b["actors"]
    need((v["tenant"],v["subject"],v["job_id"],v["worker_actor"])==(b["tenant"],a["customer_subject"],phase1.a01_job,a["worker_actor"]))
    need(v["authorizer_actor"]==ACTOR and ACTOR not in a.values() and v["provider"]=="openai" and type(v["scope_generation"]) is int and v["scope_generation"]==1)
    need(type(v["scope_id"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v["scope_id"]) is not None)
    rows=v["inputs"];docs=v["documents"];handoffs=v["handoffs"]
    need(type(rows) is type(docs) is type(handoffs) is list and len(rows)==len(docs)==2 and len(handoffs)<=4)
    refs=[];documents=[];next_tasks=[]
    for r,d in zip(rows,docs):
        need(type(r) is type(d) is dict and set(r)=={"id","kind","digest"} and set(d)=={"kind","source_url","captured_at_utc_epoch","observation","channel"})
        need(type(r["id"]) is str and re.fullmatch(r"a01-[a-f0-9]{32}",r["id"]) is not None)
        document=PublicSnapshot(**d);need((r["kind"],r["digest"])==(document.kind,document.digest))
        refs.append(ArtifactInput(r["id"],b["tenant"],r["kind"],r["digest"],"PUBLIC_EVIDENCE",None,True));documents.append(document)
    for h in handoffs:
        need(type(h) is dict and set(h)=={"id","role"} and h["role"] in STAGES[1:] and h["id"]==job_key(b["request_key"],h["role"]))
        next_tasks.append(Handoff(**h))
    need(len({h.id for h in next_tasks})==len({h.role for h in next_tasks})==len(next_tasks))
    k=ExecutionKey(b["tenant"],a["customer_subject"],phase1.a01_job,a["worker_actor"],1)
    job=RoleJob(k.tenant,tuple(refs),tuple(next_tasks),k.worker_actor)
    plan=A01SourcePlan(key=k,job=job,scope_id=v["scope_id"],scope_generation=1,planned_connections=_never_connect,running_connections=_never_connect,expected_database="smarton",provider="openai")
    operations=source._arguments(plan,tuple(documents),v["expires_at"],now)
    need(source._policy_sha(binding.digest,phase1.commitment,operations)==v["policy_sha"])
    return plan,tuple(references.digest for references in refs)

def verify_signed_source_policy(raw,signature,public,*,binding,phase1,intent,history,old_tls,until_cap,now):
    """Pure exact signature+content comparison; not an actual file/role witness."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and type(intent) is FinalIntent and phase1.binding_sha==binding.digest and phase1.execution_authorized is intent.execution_authorized is False)
    need(type(raw) is bytes and 0<len(raw)<=8192 and type(signature) is bytes and len(signature)==64 and type(public) is bytes and len(public)==32)
    need(digest(public)==intent.fresh_source_policy_public_sha and intent.fresh_source_policy_public_sha!=intent.fresh_auth_host_public_sha)
    host._host_signer_disjoint(history,old_tls,public)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("source policy signature HOLD") from None
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
    need(type(v) is dict and set(v)==FIELDS and raw==canonical(v) and v["purpose"]==PURPOSE)
    need(v["fixture_only"] is True and v["execution_authorized"] is v["provider_authorized"] is v["production_authorized"] is False)
    need((v["binding_sha"],v["phase1_commitment"])==(binding.digest,phase1.commitment) and hexn(v["policy_sha"],64))
    need(type(now) is type(until_cap) is type(v["issued_at"]) is type(v["expires_at"]) is int)
    need(now-120<=v["issued_at"]<=now<v["expires_at"]<=min(until_cap,intent.expires_at,phase1.deadline_us//1000000,now+120))
    plan,receipt_digests=_material(v,binding,phase1,now)
    return ObservedSourcePolicy(v["policy_sha"],digest(raw),digest(public),v["expires_at"],plan.scope_id,plan.job_sha,receipt_digests)

def gate():
    # Actual independently prepared source-policy signer and exact source
    # projection publisher remain unreviewed. No host or DB reads.
    need(False)

def read_final_source_policy(*,work_fd,binding,phase1,intent,history,old_tls,until_cap):
    """Future fixed resident stage5/6 read; never accepts a caller file path."""
    gate()
    from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
    from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
    from internal.runtime.current115_metadata_review_scope import _read_fd
    origin=require_final_history_origin((5,6),work_fd=work_fd)
    work=profile.common._scope_fd(work_fd);fds=[]
    def identities():
        return tuple((os.fstat(fd).st_dev,os.fstat(fd).st_ino,os.fstat(fd).st_mode,os.fstat(fd).st_uid,os.fstat(fd).st_gid,os.fstat(fd).st_nlink,os.fstat(fd).st_size,os.fstat(fd).st_mtime_ns,os.fstat(fd).st_ctime_ns) for fd in fds)
    try:
        for name in NAMES:fds.append(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd))
        original=identities();need(len({x[:2] for x in original})==3)
        def unchanged():
            need(identities()==original and profile.common._scope_fd(work_fd)==work)
            for name,w in zip(NAMES,original):
                a=os.stat(name,dir_fd=work_fd,follow_symlinks=False);need((a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==w)
        unchanged();data=tuple(_read_fd(fd,limit) for fd,limit in zip(fds,(8192,64,32)));unchanged()
        result=verify_signed_source_policy(*data,binding=binding,phase1=phase1,intent=intent,history=history,old_tls=old_tls,until_cap=until_cap,now=int(time.time()))
        unchanged();need(tuple(_read_fd(fd,limit) for fd,limit in zip(fds,(8192,64,32)))==data and require_final_history_origin((5,6),work_fd=work_fd)==origin)
        return result
    finally:
        for fd in fds:os.close(fd)
