"""Dormant independent public-history seam; no old authorizing object or session.
Only actual fixed protected public records may be read by a future independently
reviewed child. No active child, current topology adapter, IPC or issuance.
"""
from dataclasses import dataclass
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
import base64,json,os,re,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,parse_native,parse_binding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,parse_approval
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
from tests.deploy import current115_product_test_continued_permit_issuer as issuer
from tests.deploy import current115_product_test_continued_authorizer as policy_module
from tests.deploy import current115_product_test_live_owner_current_continuation as owner_module
from tests.deploy.current115_product_test_owner_current_signer import AUTH_PURPOSE,AUTH_DOMAIN,FIELDS,need,digest,canonical,hexn,parse,_group_file,OWNER_PURPOSE
from tests.deploy.current115_product_test_business_scratch import SCRATCH_FIELDS,sha_scratch
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
from tests.deploy.current115_product_test_native_scratch import protected_read
from tests.deploy.current115_product_test_continued_phase_host import verify_host_approval
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,public_fingerprints,_issued_inventory,_validate_observation,NAMES

def gate():
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin
    require_fresh_evidence_child_origin(stages=(0,))

def _historical_actor(*,raw,expected_sha,expected_public_sha,expected_signer_public_sha,binding,scratch,now):
    """Historical signed-record shape only; no session proof or authority."""
    need(type(binding) is ProductTestCanonicalBinding)
    v=parse(raw,expected_sha,FIELDS);b=binding.record()
    need(type(scratch) is dict and set(scratch)==SCRATCH_FIELDS)
    need(v["purpose"]==AUTH_PURPOSE and v["owner_current_only"] is True and all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    need((v["binding_sha"],v["scratch_sha"],v["native_approval_sha"],v["identity_policy_sha"],v["request_key"],v["actor_map"])==
        (binding.digest,b["scratch_identity_commitment_sha"],b["native_approval_sha"],b["product_identity_policy_sha"],b["request_key"],b["actors"]))
    need(sha_scratch(scratch)==v["scratch_sha"] and scratch["approval_mount_sha"]==v["native_approval_sha"])
    need(hexn(expected_public_sha,64) and expected_public_sha==v["approval_public_sha"])
    need(hexn(expected_signer_public_sha,64) and v["signer_public_sha"]==expected_signer_public_sha!=expected_public_sha)
    actor=v["independent_authorizer_actor"];need(type(actor) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,96}",actor) is not None and actor not in b["actors"].values())
    need(type(now) is int and hexn(v["business_entitlement_sha"],64) and type(v["business_entitlement_until"]) is int and b["expires_at"]<v["business_entitlement_until"]<=now+600 and now+300<v["business_entitlement_until"])
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=b["expires_at"] and type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000)
    need(v["start_roles"]==sorted(START_ROLES) and v["a01_roles"]==sorted(A01_ROLES))
    client=v["client_policy"];need(type(client) is dict and set(client)=={"start_client_ip","a01_client_ip","server_ca_sha","start_client_ca_sha","a01_client_ca_sha"})
    net=IPv4Network(scratch["private_cidr"],strict=True);ips=[IPv4Address(client[k]) for k in ("start_client_ip","a01_client_ip")]
    unavailable={IPv4Address(scratch[k]) for k in ("db_ip","customer_business_ip","reviewer_business_ip")}|{net.network_address,net.broadcast_address,net.network_address+1}
    need(len(set(ips))==2 and all(x in net and x not in unavailable for x in ips))
    hashes=[client[k] for k in ("server_ca_sha","start_client_ca_sha","a01_client_ca_sha")];need(len(set(hashes))==3 and all(hexn(x,64) for x in hashes))
    need(all(hexn(v[k],64) for k in ("customer_only_packet_sha","customer_only_public_sha","customer_container_id","customer_material_sha","reviewer_container_id","reviewer_browser_witness_sha","reviewer_session_sha","reviewer_nonce_sha")))
    need(v["customer_container_id"]!=v["reviewer_container_id"] and v["customer_image_id"]!=v["reviewer_image_id"] and all(type(v[k]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v[k]) is not None for k in ("customer_image_id","reviewer_image_id")))
    need(type(v["relay_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["relay_image_id"]) is not None)
    need(hexn(v["native_identity_token"],12) and hexn(v["native_ui_network_id"],64) and hexn(v["native_issuer_container_id"],64) and type(v["native_issuer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["native_issuer_image_id"]) is not None)
    need(len({v["approval_public_sha"],v["signer_public_sha"],v["customer_only_public_sha"]})==3)
    need(type(v["reviewer_state_dev"]) is int and v["reviewer_state_dev"]>=0 and type(v["reviewer_state_ino"]) is int and v["reviewer_state_ino"]>0)
    need(hexn(v["session_commitment_sha"],64));return v
def _historical_binding(work,a,now):
    # Root-owned actual scratch files; no earlier retired receipt/authority.
    need(work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    ws=work.lstat();need(stat.S_ISDIR(ws.st_mode) and (ws.st_uid,ws.st_gid,stat.S_IMODE(ws.st_mode))==(0,0,0o700))
    native_raw=protected_read(work/"native-approval.txt",4096)
    native=parse_native(native_raw,expected_sha=a["native_approval_sha"],now=now)
    braw=protected_read(work/"binding.json",16384);b0=json.loads(braw)
    identity_raw=_group_file(work/"reviewer"/"identity-approval.json")
    identity=parse_approval(identity_raw,expected_sha=b0["identity_approval_sha"],now=now)
    scratch=json.loads(protected_read(work/"scratch.json",16384));need(type(scratch) is dict and set(scratch)==SCRATCH_FIELDS)
    binding=parse_binding(braw,expected_sha=a["binding_sha"],native=native,identity=identity,
        expected_native_policy_sha=b0["native_key_policy_sha"],expected_reviewer_policy_sha=a["identity_policy_sha"],expected_scratch_sha=a["scratch_sha"],now=now)
    return binding,scratch,identity
def _historical_owner_bytes(a):
    return canonical(dict(purpose=OWNER_PURPOSE,binding_sha=a["binding_sha"],scratch_sha=a["scratch_sha"],native_approval_sha=a["native_approval_sha"],
       identity_policy_sha=a["identity_policy_sha"],request_key=a["request_key"],session_commitment_sha=a["session_commitment_sha"],owner_actor=a["actor_map"]["owner_actor"],
       operator_actor=a["actor_map"]["operator_actor"],independent_authorizer_actor=a["independent_authorizer_actor"],public_sha=a["signer_public_sha"],
       expires_at=a["expires_at"],owner_cap_micro=a["owner_cap_micro"],client_policy=a["client_policy"],start_roles=a["start_roles"],a01_roles=a["a01_roles"],
       owner_current_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False))

def _verify_signature(raw,signature,public,domain):
    need(type(public) is bytes and len(public)==32 and type(signature) is bytes and len(signature)==64)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,domain+raw)
    except Exception:raise ValueError("historical signed-record HOLD") from None

def _historical_policy(raw,signature,public,a,binding,now):
    v=parse(raw,digest(raw),policy_module.FIELDS);b=binding.record()
    need(v["purpose"]==policy_module.POLICY_PURPOSE and v["action"]==policy_module.APPROVE and v["fixture_only"] is True and v["owner_current_only"] is True)
    need(all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized")))
    same=("binding_sha","scratch_sha","identity_policy_sha","actor_map","independent_authorizer_actor","approval_public_sha","signer_public_sha","business_entitlement_sha","business_entitlement_until","relay_image_id","client_policy","start_roles","a01_roles","owner_cap_micro")
    need(all(v[k]==a[k] for k in same) and v["native_request_sha"]==b["native_request_sha"])
    need(type(v["expires_at"]) is int and now<a["expires_at"]<=v["expires_at"]<=b["expires_at"])
    need(digest(public) not in (a["approval_public_sha"],a["signer_public_sha"],a["customer_only_public_sha"]))
    _verify_signature(raw,signature,public,policy_module.POLICY_DOMAIN)
    return v

@dataclass(frozen=True,slots=True,repr=False)
class NativePublicHistory:
    approval_sha:str
    dual_policy_sha:str
    public_map_sha:str
    public_spki:tuple
    work_inode:tuple
    execution_authorized:bool=False

def _public_map_fingerprints(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384)
    def unique(items):
        result={}
        for k,v in items:need(k not in result);result[k]=v
        return result
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(type(v) is dict and 1<=len(v)<=4 and raw==canonical(v))
    result=[]
    for kid,value in sorted(v.items()):
        need(type(kid) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",kid) is not None and type(value) is str)
        der=base64.b64decode(value,validate=True)
        need(base64.b64encode(der).decode("ascii")==value)
        key=load_der_public_key(der)
        need(isinstance(key,RSAPublicKey) and key.key_size>=2048 and key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)==der)
        result.append((kid,digest(der)))
    need(len({d for _,d in result})==len(result))
    return tuple(result)

def _dual_native_policy(identity,binding,fingerprints):
    need(type(identity) is NativePrecursorApproval and type(binding) is ProductTestCanonicalBinding)
    a=identity.record();b=binding.record()
    need(digest(identity.raw)==identity.digest==b["identity_approval_sha"] and digest(binding.raw)==binding.digest)
    need((a["tenant"],a["actors"],a["customer_external_sub"],a["reviewer_external_sub"])==(b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
    need((a["issuer"],a["customer_audience"],a["reviewer_audience"])==(b["issuer"],b["customer_audience"],b["reviewer_audience"])==(ISSUER,CUSTOMER_AUDIENCE,AUDIENCE))
    dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[a["customer_external_sub"],a["reviewer_external_sub"]],"public":dict(fingerprints)}
    sha=digest(canonical(dual));need(sha==b["native_key_policy_sha"]);return sha

def _old_native_public_history(actor,binding,identity,now,*,_final=False):
    # Fixed path from independently signature-verified old actor, not a
    # passed locator/metadata. Public historical evidence only; no live claim.
    if _final is True:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(0)
    else:need(_final is False);gate()
    token=actor["native_identity_token"];need(hexn(token,12))
    work=Path("/tmp")/("smarton-product-native-"+token)
    need(work.resolve()==work)
    before=work.lstat();need(stat.S_ISDIR(before.st_mode) and (before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode))==(0,0,0o700))
    approval=protected_read(work/"approved-precursor.json",16384)
    need(approval==identity.raw)
    current=parse_approval(approval,expected_sha=binding.record()["identity_approval_sha"],now=now)
    need(current==identity and actor["actor_map"]==binding.record()["actors"])
    raw=protected_read(work/"approved-public-keys.json",16384)
    public_spki=_public_map_fingerprints(raw)
    dual=_dual_native_policy(current,binding,public_spki)
    need(protected_read(work/"approved-public-keys.json",16384)==raw and protected_read(work/"approved-precursor.json",16384)==approval)
    after=work.lstat();need(work.resolve()==work and (after.st_dev,after.st_ino,after.st_uid,after.st_gid,after.st_mode)==(before.st_dev,before.st_ino,before.st_uid,before.st_gid,before.st_mode))
    end=int(time.time());need(now<=end<min(current.record()["expires_at"],binding.record()["expires_at"],actor["expires_at"]))
    return NativePublicHistory(current.digest,dual,digest(raw),public_spki,(before.st_dev,before.st_ino))

@dataclass(frozen=True,slots=True,repr=False)
class PublicHistory:
    public:OldPublicCustodyObservation
    capture_time:int
    original_binding_expiry:int
    work_inode:tuple
    native_locator:tuple
    native_public:NativePublicHistory
    execution_authorized:bool=False
    old_public_expiry:int=0

def _capture(work):
    return _capture_for(work,_final=False)

def _capture_for(work,*,_final):
    if _final is True:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(0,work_path=work)
    else:
        need(_final is False);gate()
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin
        require_fresh_evidence_child_origin(stages=(0,),work_path=work)
    need(type(work) is type(Path()) and work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    ws=work.lstat();need(stat.S_ISDIR(ws.st_mode) and (ws.st_uid,ws.st_gid,stat.S_IMODE(ws.st_mode))==(0,0,0o700))
    custody=_issued_inventory();instruction,kp=issuer.read_prepared_key_policy(allow_issued=True)
    publics={n:issuer._read(n+"-public.key",32) for n in NAMES};fingerprints=public_fingerprints(publics,kp)
    raw=protected_read(work/"independent-owner-current-decision.json",16384);sha=digest(raw)
    need(protected_read(work/"independent-owner-current-candidate.json",16384)==raw and issuer._read("policy-issue-once",64)==sha.encode("ascii"))
    for name in ("independent-owner-current-authorize-once","owner-current-sign-once","owner-current-host-sign-once"):
        need(protected_read(work/name,64)==sha.encode("ascii"))
    need(protected_read(work/"independent-owner-current-authorizer-public.key",32)==publics["authorizer"])
    now=int(time.time());a0=parse(raw,sha,FIELDS)
    binding,scratch,identity=_historical_binding(work,a0,now)
    a=_historical_actor(raw=raw,expected_sha=sha,expected_public_sha=kp["authorizer_public_sha"],expected_signer_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,now=now)
    _verify_signature(raw,protected_read(work/"independent-owner-current-decision.sig",64),publics["authorizer"],AUTH_DOMAIN)
    policy_raw=issuer._read("policy.json",16384);policy_sha=digest(policy_raw)
    need(protected_read(work/"independent-external-policy-used",64)==policy_sha.encode("ascii"))
    policy=_historical_policy(policy_raw,issuer._read("policy.sig",64),publics["policy"],a,binding,now)
    need(instruction["operator_actor"]==policy["independent_authorizer_actor"]==a["independent_authorizer_actor"])
    # Exact owner record including session commitment equality only. No raw
    # session digest, no permission object, no current identity inference.
    owner=protected_read(work/"owner-current-approval.json",16384);owner_sha=digest(owner)
    need(owner==_historical_owner_bytes(a) and protected_read(work/"owner-current-public.key",32)==publics["signer"])
    _verify_signature(owner,protected_read(work/"owner-current-approval.sig",64),publics["signer"],owner_module.DOMAIN)
    host=protected_read(work/"continued-host-approval.json",16384);host_sha=digest(host)
    h=verify_host_approval(raw=host,expected_sha=host_sha,signature=protected_read(work/"continued-host-approval.sig",64),public=publics["signer"],expected_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,expected_permission_sha=owner_sha,expected_authorizer=a["independent_authorizer_actor"],client_policy=a["client_policy"],now=now).record()
    need(h["peers"]["customer"]["container_id"]==a["customer_container_id"] and h["peers"]["customer"]["image_id"]==a["customer_image_id"])
    need(h["scratch_token"]==work.name.rsplit("-",1)[1])
    native_public=_old_native_public_history(a,binding,identity,now,_final=_final)
    need(_issued_inventory()==custody and issuer.read_prepared_key_policy(allow_issued=True)==(instruction,kp))
    # Earliest actual signed public expiry is a nonauthorizing bound only.
    # Owner bytes equal the signed actor-derived record and contain the
    # same expiry. Do not extend or derive fresh authority from this field.
    owner_expiry=json.loads(owner.decode("ascii"))["expires_at"]
    old_public_expiry=min(binding.record()["expires_at"],identity.record()["expires_at"],a["expires_at"],owner_expiry,h["expires_at"],policy["expires_at"],instruction["expires_at"])
    end=int(time.time());need(now<=end<old_public_expiry)
    final=work.lstat();need((final.st_dev,final.st_ino,final.st_uid,final.st_gid,final.st_mode)==(ws.st_dev,ws.st_ino,ws.st_uid,ws.st_gid,ws.st_mode))
    public=OldPublicCustodyObservation(binding.digest,sha_scratch(scratch),kp["instruction_sha"],policy_sha,sha,owner_sha,host_sha,fingerprints);_validate_observation(public)
    return PublicHistory(public,end,binding.record()["expires_at"],(ws.st_dev,ws.st_ino),
        (a["native_identity_token"],a["native_ui_network_id"],a["native_issuer_container_id"],a["native_issuer_image_id"]),native_public,old_public_expiry=old_public_expiry)

# Fixed WHEN only, never evidence or an instruction to sign.
WHEN=(b"OLD_CAPTURED\n",b"OBSERVE_STARTED\n",b"OBSERVE_RETIRED\n",b"OBSERVE_FRESH_ISSUER\n",b"OBSERVE_STOPPED\n")
def next_when(stage,frame):
    need(type(stage) is int and 0<=stage<len(WHEN) and type(frame) is bytes and frame==WHEN[stage])
    return stage+1

def capture_public_history_from_child(*,intent_fd,intent_pin_fd,locator_fd,read_barrier_fd,write_barrier_fd):
    # Missing independently verified fixed protected locator, peer PID/UID/
    # startticks and pipe origin, process lifetime/exclusion, current read,
    # retirement and fresh native/stopped adapters. No arbitrary path/JSON.
    gate();need(False)
