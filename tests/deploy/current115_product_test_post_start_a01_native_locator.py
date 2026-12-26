"""Dormant independent native resource locator and actual local reader.

The fixed locator is public nonauthorizing linkage only, never a serialized
Supervisor/PreparedImages/native dict, private key, token, or credential.
Actual independent child current-state route and activation remain HOLD.
"""
from dataclasses import dataclass
from pathlib import Path
import json,os,re,stat,time
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,need,canonical,digest,ISSUER,AUDIENCE
from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import protected_read,write
from tests.deploy.current115_product_test_native_scratch_operator import read_policy
from tests.deploy import current115_product_test_post_start_a01_native_observer as obs
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_post_start_a01_identity_custody_operations as ops

LOCATOR_NAME="phase2-native-public-locator.json"
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_PHASE2_NATIVE_RESOURCE_LOCATOR_V1"
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","phase1_commitment","retirement_sha","original_deadline_us",
    "native_token","native_work_dev","native_work_ino","operator_policy_sha","approval_sha","native_key_policy_sha",
    "reviewer_ui_ca_sha","reviewer_ui_cert_sha","execution_authorized"))
REVIEWED_NATIVE_PUBLIC_LOCATOR_PINS=()

@dataclass(frozen=True,slots=True,repr=False)
class LocatorMetadata:
    raw:bytes
    commitment:str
    execution_authorized:bool=False
    def record(self):return json.loads(self.raw)

def gate():
    # Missing reviewed independent child lifecycle/process gate, no positive
    # mode. Source-only metadata tests cannot establish actual currentness.
    need(False)

def _pairs(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out

def parse_metadata(raw,*,binding_sha,scratch_sha,phase1_commitment,retirement_sha,original_deadline_us,now):
    """Pure canonical linkage only; comparison inputs are not actual proof."""
    need(type(raw) is bytes and 0<len(raw)<=8192 and type(now) is int and type(original_deadline_us) is int and now*1000000<original_deadline_us)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
    need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw and v["purpose"]==PURPOSE and v["execution_authorized"] is False)
    need((v["binding_sha"],v["scratch_sha"],v["phase1_commitment"],v["retirement_sha"],v["original_deadline_us"])==
        (binding_sha,scratch_sha,phase1_commitment,retirement_sha,original_deadline_us) and type(v["original_deadline_us"]) is int)
    need(all(type(v[k]) is str and re.fullmatch(r"[a-f0-9]{64}",v[k]) is not None for k in ("binding_sha","scratch_sha","phase1_commitment","retirement_sha",
        "operator_policy_sha","approval_sha","native_key_policy_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha")))
    need(type(v["native_token"]) is str and re.fullmatch(r"[a-f0-9]{12}",v["native_token"]) is not None and
        type(v["native_work_dev"]) is int and v["native_work_dev"]>=0 and type(v["native_work_ino"]) is int and v["native_work_ino"]>0 and v["reviewer_ui_ca_sha"]!=v["reviewer_ui_cert_sha"])
    return LocatorMetadata(raw,digest(raw))

def _read_relative(work_fd,work_path,name,limit=8192):
    """Fixed original root-owned directory FD, never arbitrary locator path."""
    gate()
    need(type(work_path) is Path or isinstance(work_path,Path))
    need(work_path.is_absolute() and work_path.resolve()==work_path and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work_path.name) is not None)
    a=work_path.lstat();b=os.fstat(work_fd)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and ident(a)==ident(b))
    need(name in (LOCATOR_NAME,ops.OWNER_RECORD))
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=work_fd)
    try:
        f=os.fstat(fd);need(stat.S_ISREG(f.st_mode) and (f.st_uid,f.st_gid,stat.S_IMODE(f.st_mode),f.st_nlink)==(0,0,0o400,1) and 0<f.st_size<=limit)
        raw=os.pread(fd,limit+1,0);g=os.fstat(fd);need(len(raw)==f.st_size and ident(f)==ident(g))
        need((a.st_dev,a.st_ino)==(work_path.lstat().st_dev,work_path.lstat().st_ino)==(os.fstat(work_fd).st_dev,os.fstat(work_fd).st_ino))
        return raw
    finally:os.close(fd)

def _child_current(work_fd,retired):
    gate()
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import ChildRetirementObservation,verify_child_current_again
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False)
    current=verify_child_current_again(work_fd,retired)
    need(type(current) is ChildRetirementObservation and current.execution_authorized is False and
        (current.binding_sha,current.scratch_sha,current.retirement_sha,current.phase1,current.work.path)==
        (retired.binding_sha,retired.scratch_sha,retired.retirement_sha,retired.phase1,retired.work.path))
    return current

def _read_locator(work_fd,current):
    gate()
    raw=_read_relative(work_fd,current.work.path,LOCATOR_NAME)
    return parse_metadata(raw,binding_sha=current.binding_sha,scratch_sha=current.scratch_sha,phase1_commitment=current.phase1.commitment,
        retirement_sha=current.retirement_sha,original_deadline_us=current.phase1.deadline_us,now=int(time.time()))

def publish_native_public_locator(*,s,binding,scratch,runtime,retired,native,observed):
    """Fixed supervisor-side publication of actual fresh nonsecret metadata."""
    gate()
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import verify_retired_identity_only_current
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages
    phase=verify_retired_identity_only_current(s,binding,scratch,runtime,retired)
    need(type(observed) is obs.NativeIssuerObservation and observed.execution_authorized is False and obs.observe_preliminary_issuer(native)==observed)
    need(type(native["prepared"]) is PreparedImages)
    n=native["prepared"].resource;work=Path("/tmp")/("smarton-product-native-"+n.token);a=work.lstat()
    need(n.work==work and work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700))
    meta=dict(purpose=PURPOSE,binding_sha=binding.digest,scratch_sha=binding.record()["scratch_identity_commitment_sha"],phase1_commitment=phase.commitment,
        retirement_sha=retired.phase1.retirement_sha,original_deadline_us=phase.deadline_us,native_token=n.token,native_work_dev=a.st_dev,native_work_ino=a.st_ino,
        operator_policy_sha=observed.operator_policy_sha,approval_sha=observed.approval.digest,native_key_policy_sha=observed.native_key_policy_sha,
        reviewer_ui_ca_sha=observed.reviewer_ui_ca_sha,reviewer_ui_cert_sha=observed.reviewer_ui_cert_sha,execution_authorized=False)
    raw=canonical(meta);parse_metadata(raw,binding_sha=binding.digest,scratch_sha=meta["scratch_sha"],phase1_commitment=phase.commitment,
        retirement_sha=meta["retirement_sha"],original_deadline_us=phase.deadline_us,now=int(time.time()))
    need(verify_retired_identity_only_current(s,binding,scratch,runtime,retired)==phase)
    write(s.work/LOCATOR_NAME,raw) # fixed O_EXCL root0400 public evidence only
    need(protected_read(s.work/LOCATOR_NAME,8192)==raw)

def _native_work(locator):
    gate();need(type(locator) is LocatorMetadata and locator.execution_authorized is False)
    v=locator.record();work=Path("/tmp")/("smarton-product-native-"+v["native_token"]);a=work.lstat()
    need(work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,v["native_work_dev"],v["native_work_ino"]))
    return work

def _actual_issuer(locator,*,live):
    gate();v=locator.record();work=_native_work(locator)
    result=obs._observe_issuer_public(token=v["native_token"],work_dev=v["native_work_dev"],work_ino=v["native_work_ino"],policy_sha=v["operator_policy_sha"],
        approval_sha=v["approval_sha"],key_policy_sha=v["native_key_policy_sha"],reviewer_ui_ca_sha=v["reviewer_ui_ca_sha"],reviewer_ui_cert_sha=v["reviewer_ui_cert_sha"],live_reviewer=live)
    need(type(result) is obs.NativeIssuerObservation and result.execution_authorized is False and result.expires_at*1000000<=v["original_deadline_us"] and _native_work(locator)==work)
    return result

def observe_independent_issuer(work_fd,retired):
    """Independent child on actual release observation, no caller native dict."""
    gate();first=_child_current(work_fd,retired);loc=_read_locator(work_fd,first)
    issuer=_actual_issuer(loc,live=False)
    after=_child_current(work_fd,retired);need(_read_locator(work_fd,after)==loc)
    return issuer

def _public_custody(work_fd,current,locator,issuer,*,sealed):
    """Public fixed custody files only; no signing-private file read.

    Independent custody operations still must prove actual issuance lineage,
    one-shot and process exclusion; this is local observed equality.
    """
    gate();need(type(sealed) is bool)
    raw=_read_relative(work_fd,current.work.path,ops.OWNER_RECORD)
    v=json.loads(raw,object_pairs_hook=_pairs);need(type(v) is dict and set(v)==ops.OWNER_FIELDS and canonical(v)==raw and v["purpose"]==ops.OWNER_PURPOSE)
    w=os.fstat(work_fd);need((v["binding_sha"],v["scratch_sha"],v["work_dev"],v["work_ino"])==(current.binding_sha,current.scratch_sha,w.st_dev,w.st_ino))
    p=custody.CUSTODY;directory=p.lstat();need(p.resolve()==p and stat.S_ISDIR(directory.st_mode) and (directory.st_uid,directory.st_gid,stat.S_IMODE(directory.st_mode),directory.st_dev,directory.st_ino)==(0,0,0o700,v["custody_dev"],v["custody_ino"]))
    expected=custody.SCOPE_SEALED if sealed else custody.INSTRUCTION_ISSUED
    need(frozenset(os.listdir(p))==expected)
    if sealed:need(not os.path.lexists(p/ops.PRIVATE))
    names=("identity-public.key","identity-instruction.json","identity-instruction.sig")+ (("scope.json","scope.sig") if sealed else ())
    out={name:protected_read(p/name,32 if name=="identity-public.key" else 64 if name.endswith(".sig") else 8192) for name in names}
    pub=out["identity-public.key"];raw=out["identity-instruction.json"];sig=out["identity-instruction.sig"];need(len(pub)==32 and len(sig)==64)
    public_key=Ed25519PublicKey.from_public_bytes(pub);public_key.verify(sig,child.INSTRUCTION_DOMAIN+raw)
    instruction=child._record(raw,child.INSTRUCTION_FIELDS);loc=locator.record();a=issuer.approval.record()
    need((instruction["purpose"],instruction["action"],instruction["public_sha"],instruction["binding_sha"],instruction["scratch_sha"],
        instruction["phase1_commitment"],instruction["retirement_sha"],instruction["original_deadline_us"],instruction["a01_job"],instruction["generation"],
        instruction["tenant"],instruction["actor_map"],instruction["reviewer_actor"],instruction["external_sub"],instruction["fresh_identity_approval_sha"],
        instruction["fresh_native_key_policy_sha"])==(child.INSTRUCTION_PURPOSE,child.INSTRUCTION_ACTION,digest(pub),current.binding_sha,current.scratch_sha,
        current.phase1.commitment,current.retirement_sha,current.phase1.deadline_us,current.phase1.a01_job,0,a["tenant"],a["actors"],a["actors"]["metadata_reviewer_actor"],
        a["reviewer_external_sub"],issuer.approval.digest,issuer.native_key_policy_sha))
    policy=dict(purpose=child.IDENTITY_PURPOSE,binding_sha=current.binding_sha,phase1_commitment=current.phase1.commitment,original_deadline_us=current.phase1.deadline_us,
        a01_job=current.phase1.a01_job,generation=0,approval_sha=issuer.approval.digest,issuer=ISSUER,audience=AUDIENCE,tenant=a["tenant"],reviewer_actor=a["actors"]["metadata_reviewer_actor"],
        external_sub=a["reviewer_external_sub"],public=dict(issuer.public_spki),expires_at=issuer.expires_at,identity_only=True,consent=False)
    need((instruction["issuer"],instruction["audience"])==(ISSUER,AUDIENCE))
    need(digest(canonical(policy))==instruction["fresh_reviewer_policy_sha"] and custody.scope_reference_sha(instruction)==v["scope_commitment_sha"])
    need(instruction["fixture_only"] is True and instruction["identity_only"] is True and type(instruction["generation"]) is int and
        all(instruction[k] is False for k in ("reviewer_consent","product_owner_authenticated","request_resubmission","start_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized"))
        and type(instruction["expires_at"]) is int and int(time.time())<instruction["expires_at"]<=issuer.expires_at and
        instruction["expires_at"]*1000000<=current.phase1.deadline_us and instruction["independent_authorizer_actor"]==custody.OPERATOR)
    if sealed:
        need(len(out["scope.sig"])==64);public_key.verify(out["scope.sig"],child.DOMAIN+out["scope.json"])
    b=p.lstat();need(p.resolve()==p and stat.S_ISDIR(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino)==(0,0,0o700,directory.st_dev,directory.st_ino) and frozenset(os.listdir(p))==expected and _read_relative(work_fd,current.work.path,ops.OWNER_RECORD)==canonical(v))
    return out

def _material_equality(work,issuer,material):
    """Local, fresh synthetic exact comparisons. No secret returned/exported."""
    gate()
    realm=protected_read(work/"realm.json");need(digest(realm)==issuer.approval.record()["realm_sha"])
    r=json.loads(realm,object_pairs_hook=_pairs);need(canonical(r)==realm)
    clients=[q for q in r["clients"] if q["clientId"]==AUDIENCE]
    need(len(clients)==1 and type(clients[0]["secret"]) is str)
    expected={"identity-approval.json":issuer.approval.raw,"keys.json":canonical(dict(issuer.public_keys)),
        "issuer-ca.pem":protected_read(work/"pki/issuer/ca.pem"),"issuer-cert.pem":protected_read(work/"pki/issuer/server.pem"),
        "reviewer-client-secret":clients[0]["secret"].encode("ascii"),"ui-ca.pem":protected_read(work/"pki/reviewer/ca.pem"),
        "ui-cert.pem":protected_read(work/"pki/reviewer/server.pem"),"ui-key.pem":protected_read(work/"pki/reviewer/server.key")}
    need(set(expected)==obs.BASE_MATERIAL and all(material[k]==v for k,v in expected.items()))
    del expected,clients,r,realm

def _app_dirs(work):
    gate();dir=work/"phase2-reviewer";state=work/"phase2-reviewer-state";a=dir.lstat();b=state.lstat()
    need(dir.resolve()==dir and state.resolve()==state and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,65534,0o750)
        and stat.S_ISDIR(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode))==(65534,65534,0o700))
    return dir,state,(a.st_dev,a.st_ino),(b.st_dev,b.st_ino)

def _observe_reviewer(work_fd,retired,*,live):
    gate();need(type(live) is bool)
    first=_child_current(work_fd,retired);locator=_read_locator(work_fd,first);v=locator.record();work=_native_work(locator)
    issuer=_actual_issuer(locator,live=live);public=_public_custody(work_fd,first,locator,issuer,sealed=live)
    public_sha=digest(public["identity-public.key"]);instruction_sha=digest(public["identity-instruction.json"])
    policy,root=read_policy(work/"operator-policy.json",v["operator_policy_sha"]);need(root==work)
    dir,state,di,si=_app_dirs(work)
    from tests.deploy.current115_product_test_post_start_a01_native_host import _owned_reviewer_public
    item=_owned_reviewer_public(token=v["native_token"],policy=policy,dir=dir,state=state,identity_public_sha=public_sha,identity_instruction_sha=instruction_sha,running=live)
    material=obs._material(dir,child.MOUNTS if live else obs.STOPPED_MATERIAL);_material_equality(work,issuer,material)
    need(all(material[k]==x for k,x in public.items()))
    if live:
        scope=child.verify_child_metadata(material,expected_identity_public_sha=public_sha,expected_identity_instruction_sha=instruction_sha,now=int(time.time()))
        rec=json.loads(scope.scope)
        need(scope.execution_authorized is False and (rec["reviewer_app_id"],rec["reviewer_image_id"],rec["ui_network_id"],rec["reviewer_ip"],rec["reviewer_ui_ca_sha"],rec["reviewer_ui_cert_sha"])==
            (item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha))
        obs._tls_leaf(issuer.reviewer_ip,urlsplit(REVIEW_ORIGIN).hostname,material["ui-ca.pem"],material["ui-cert.pem"])
    else:
        need(not any(state.iterdir()))
    del material
    after=_child_current(work_fd,retired);need(_read_locator(work_fd,after)==locator and _actual_issuer(locator,live=live)==issuer)
    need(_public_custody(work_fd,after,locator,issuer,sealed=live)==public and _app_dirs(work)==(dir,state,di,si)
        and read_policy(work/"operator-policy.json",v["operator_policy_sha"])==(policy,root)
        and _owned_reviewer_public(token=v["native_token"],policy=policy,dir=dir,state=state,identity_public_sha=public_sha,identity_instruction_sha=instruction_sha,running=live)["Id"]==item["Id"])
    if live:return obs.LiveReviewerTransportObservation(issuer,item["Id"],item["Image"],scope.scope_sha,public_sha,instruction_sha,di,si)
    need(not any(state.iterdir()))
    return obs.StoppedReviewerObservation(issuer,item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,
        issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha,public_sha,instruction_sha,di,si)

def observe_independent_stopped_reviewer(work_fd,retired):
    gate();return _observe_reviewer(work_fd,retired,live=False)

def observe_independent_live_reviewer_transport(work_fd,retired):
    gate();return _observe_reviewer(work_fd,retired,live=True)
