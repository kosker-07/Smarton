"""Dormant phase2 native reviewer identity-only adapter (no actual admission).

Pure envelope matching is NOT an actual host, issuer, browser or retirement
observation. The separately reviewed live root/key/issuer/app/browser adapter
and one-shot issuer custody do not exist yet. Every operational entry is HOLD.
No phase1 secret/session/approval may serve as current authorization.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
from types import MappingProxyType
import base64,json,os,re,stat,time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key
from urllib.parse import urlsplit
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval,ISSUER,AUDIENCE,CUSTOMER_AUDIENCE
from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
from tests.deploy.current115_product_test_live_owner_current_continuation import need,canonical,pairs,hexn
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy.current115_product_test_post_start_a01_identity import verify_instruction,RootInstructionMetadata,DOMAIN as INSTRUCTION_DOMAIN
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,InitialReviewerStore,ReviewerExchange,ReviewerInitialApp

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_REVIEWER_IDENTITY_SCOPE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_REVIEWER_IDENTITY_SCOPE_SIGNATURE_V1\0"
ROOT=Path("/run/smarton-product-test-post-start-a01-reviewer")
STATE=Path("/run/smarton-product-test-post-start-a01-reviewer-state/initial.sqlite")
MOUNTS=frozenset(("scope.json","scope.sig","instruction.json","instruction.sig","root-public.key",
    "identity-approval.json","keys.json","issuer-ca.pem","issuer-cert.pem","reviewer-client-secret",
    "ui-ca.pem","ui-cert.pem","ui-key.pem"))
REVIEWED_PHASE2_NATIVE_REVIEWER_PINS=()
FIELDS=frozenset(("purpose","root_instruction_sha","public_sha","binding_sha","scratch_sha","phase1_commitment",
    "retirement_sha","phase1_permit_sha","original_deadline_us","a01_job","generation","tenant","actor_map",
    "reviewer_actor","external_sub","fresh_identity_approval_sha","fresh_native_key_policy_sha",
    "fresh_reviewer_policy_sha","issuer","audience","ui_network_id","ui_cidr","reviewer_ip","reviewer_app_id",
    "reviewer_image_id","reviewer_ui_ca_sha","reviewer_ui_cert_sha","expires_at","fixture_only","identity_only",
    "reviewer_consent","product_owner_authenticated","request_resubmission","start_authorized","provider_authorized",
    "receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized"))
def h(raw):return sha256(raw).hexdigest()

@dataclass(frozen=True,slots=True,repr=False)
class NativeReviewerScopeMetadata:
    raw:bytes
    commitment:str
    execution_authorized:bool=False
    def record(self):return json.loads(self.raw)

def _public_map(keys):
    need(type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k)
        and isinstance(p,RSAPublicKey) and p.key_size>=2048 for k,p in keys.items()))
    return {k:h(p.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,p in keys.items()}

def _native_key_policy(approval,keys):
    need(type(approval) is NativePrecursorApproval)
    v=approval.record()
    dual=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1",approval_sha=approval.digest,
        issuer=ISSUER,audiences=[CUSTOMER_AUDIENCE,AUDIENCE],subjects=[v["customer_external_sub"],v["reviewer_external_sub"]],public=_public_map(keys))
    return h(canonical(dual))

def verify_scope_metadata(*,raw,signature,retired,instruction_inputs,now):
    """Pure signed metadata validation only. No input constitutes a live observation.

    The independently measured same-live retired phase, current canonical rows,
    fresh issuer/app/key custody and browser evidence must be resolved by the
    missing operational adapters, not supplied as trusted caller flags/hashes.
    """
    need(type(retired) is PhaseOneRetiredObservation and retired.execution_authorized is False
        and type(retired.phase1) is PhaseOne and type(now) is int and type(instruction_inputs) is dict)
    need(instruction_inputs.get("now")==now and instruction_inputs.get("phase1")==retired.phase1
        and instruction_inputs.get("retired_phase1_permit_sha")==retired.phase1_permit_sha)
    instruction=verify_instruction(**instruction_inputs)
    need(type(instruction) is RootInstructionMetadata and instruction.execution_authorized is False)
    binding=instruction_inputs["binding"];phase=retired.phase1
    need(type(binding) is ProductTestCanonicalBinding and phase.binding_sha==binding.digest and hexn(retired.retirement_sha,64))
    b=binding.record();root=json.loads(instruction_inputs["raw"].decode("ascii"),object_pairs_hook=pairs)
    fresh=parse_approval(instruction_inputs["new_identity_raw"],expected_sha=instruction_inputs["expected_new_identity_sha"],now=now)
    v=fresh.record();pub=instruction_inputs["public"]
    need(type(raw) is bytes and 0<len(raw)<=8192 and type(signature) is bytes and len(signature)==64
        and type(pub) is bytes and len(pub)==32 and h(pub)==instruction_inputs["expected_public_sha"])
    record=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(record) is dict and set(record)==FIELDS and canonical(record)==raw and record["purpose"]==PURPOSE)
    need((record["root_instruction_sha"],record["public_sha"],record["binding_sha"],record["scratch_sha"],
        record["phase1_commitment"],record["retirement_sha"],record["phase1_permit_sha"],record["original_deadline_us"],
        record["a01_job"],record["tenant"],record["actor_map"],record["reviewer_actor"],record["external_sub"],
        record["fresh_identity_approval_sha"],record["fresh_native_key_policy_sha"],record["fresh_reviewer_policy_sha"],
        record["issuer"],record["audience"])==(
        instruction.commitment,h(pub),binding.digest,b["scratch_identity_commitment_sha"],phase.commitment,
        retired.retirement_sha,retired.phase1_permit_sha,phase.deadline_us,phase.a01_job,b["tenant"],b["actors"],
        instruction.policy.reviewer_actor,instruction.policy.external_sub,fresh.digest,
        _native_key_policy(fresh,instruction_inputs["keys"]),instruction.policy.commitment,ISSUER,AUDIENCE))
    need(type(record["generation"]) is int and record["generation"]==0 and type(record["original_deadline_us"]) is int
        and type(record["expires_at"]) is int and now<record["expires_at"]<=min(now+120,root["expires_at"],instruction.policy.expires_at)
        and record["expires_at"]*1000000<=phase.deadline_us)
    need(record["fixture_only"] is True and record["identity_only"] is True and all(record[x] is False for x in
        ("reviewer_consent","product_owner_authenticated","request_resubmission","start_authorized","provider_authorized",
        "receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized")))
    # These signed claims still require direct actual owned Docker readbacks.
    need(all(type(record[k]) is str and hexn(record[k],64) for k in ("ui_network_id","reviewer_app_id","reviewer_ui_ca_sha","reviewer_ui_cert_sha"))
        and record["reviewer_app_id"]!=record["ui_network_id"] and record["reviewer_ui_ca_sha"]!=record["reviewer_ui_cert_sha"]
        and type(record["reviewer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",record["reviewer_image_id"]) is not None)
    net=IPv4Network(record["ui_cidr"]);ip=IPv4Address(record["reviewer_ip"])
    need(str(net)==record["ui_cidr"]==v["ui_cidr"] and str(ip)==record["reviewer_ip"]
        and ip in net and ip not in (net.network_address,net.network_address+1,net.broadcast_address)
        and record["reviewer_ip"] not in (v["issuer_ui_ip"],v["app_ui_ip"]))
    try:Ed25519PublicKey.from_public_bytes(pub).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("phase2 native reviewer scope HOLD") from None
    return NativeReviewerScopeMetadata(raw,h(raw))

def operational_gate():
    # No operational path may rely on these pure checks. Missing actual
    # independent root key/issuer custody, live owned reviewer app/browser
    # evidence, and new one-shot issuance: deliberately unconditionally HOLD.
    need(False)

def _reobserve_retired_current(*,s,binding,scratch,runtime,retired):
    operational_gate()
    from tests.deploy.current115_product_test_phase1_handoff import _observe
    from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
    need(os.geteuid()==0 and type(retired) is PhaseOneRetiredObservation and retired.execution_authorized is False
        and not os.path.lexists(CUSTODY))
    actual=_observe(s,binding,scratch,runtime,retired.phase1)
    need(actual==retired.phase1 and actual.execution_authorized is False)
    return actual

def _read_protected_material():
    """Future nonroot fixed read-only mount, never old phase1 material.

    Actual independently pinned key and scope provenance still missing.
    """
    operational_gate()
    need(os.geteuid()!=0);matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(ROOT):matches.append(f[5].split(","))
    need(len(matches)==1 and matches[0].count("ro")==1 and "rw" not in matches[0])
    directory=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.fstat(directory);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,os.getegid(),0o750))
        need(set(os.listdir(directory))==MOUNTS)
        out={}
        limits={"scope.json":8192,"scope.sig":64,"instruction.json":8192,"instruction.sig":64,"root-public.key":32,
            "identity-approval.json":16384,"keys.json":16384,"reviewer-client-secret":120}
        for name in sorted(MOUNTS):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=directory)
            try:
                a=os.fstat(fd);limit=limits.get(name,65536)
                need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(b));out[name]=raw
            finally:os.close(fd)
        return out
    finally:os.close(directory)

def _keys(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and canonical(v)==raw and 1<=len(v)<=4)
    keys={}
    for kid,encoded in v.items():
        der=base64.b64decode(encoded,validate=True);need(base64.b64encode(der).decode("ascii")==encoded)
        keys[kid]=load_der_public_key(der)
    _public_map(keys);return keys

def _reviewer_ui(scope,ca_pem,cert_pem):
    v=scope.record();need(h(ca_pem)==v["reviewer_ui_ca_sha"] and h(cert_pem)==v["reviewer_ui_cert_sha"])
    ca=x509.load_pem_x509_certificate(ca_pem);cert=x509.load_pem_x509_certificate(cert_pem)
    names=list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    need(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and
        not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and cert.issuer==ca.subject and
        len(names)==1 and type(names[0]) is x509.DNSName and names[0].value==urlsplit(REVIEW_ORIGIN).hostname)
    ca.public_key().verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),cert.signature_hash_algorithm)

def _compose_native_reviewer(scope,material):
    """Reuse existing strict initial-only login after missing host verification.

    Not a public constructor: no actual app/issuer/nonce or login yet.
    """
    operational_gate()
    need(type(scope) is NativeReviewerScopeMetadata and scope.execution_authorized is False and type(material) is dict and set(material)==MOUNTS)
    v=scope.record();now=int(time.time());need(now<v["expires_at"] and v["expires_at"]*1000000<=v["original_deadline_us"])
    need(material["scope.json"]==scope.raw and h(scope.raw)==scope.commitment and h(material["root-public.key"])==v["public_sha"]
        and h(material["instruction.json"])==v["root_instruction_sha"])
    public=Ed25519PublicKey.from_public_bytes(material["root-public.key"])
    public.verify(material["scope.sig"],DOMAIN+scope.raw)
    public.verify(material["instruction.sig"],INSTRUCTION_DOMAIN+material["instruction.json"])
    approval=parse_approval(material["identity-approval.json"],expected_sha=v["fresh_identity_approval_sha"],now=now)
    keys=_keys(material["keys.json"]);need(_native_key_policy(approval,keys)==v["fresh_native_key_policy_sha"])
    need((approval.record()["tenant"],approval.record()["actors"],approval.record()["reviewer_external_sub"])==(v["tenant"],v["actor_map"],v["external_sub"])
        and v["expires_at"]<=approval.record()["expires_at"])
    _reviewer_ui(scope,material["ui-ca.pem"],material["ui-cert.pem"])
    # Same exact native verifier, new scope digest and independently verified
    # fresh policy. No phase1 from_binding, expired tokens, or caller identity.
    policy=ReviewerPolicy(scope.commitment,v["fresh_reviewer_policy_sha"],v["tenant"],v["reviewer_actor"],v["external_sub"],
        v["expires_at"],MappingProxyType(dict(keys)))
    need(not os.path.lexists(STATE))
    exchange=ReviewerExchange(approval,ca_pem=material["issuer-ca.pem"],cert_pem=material["issuer-cert.pem"],client_secret=material["reviewer-client-secret"].decode("ascii"))
    store=InitialReviewerStore(STATE,policy)
    return ReviewerInitialApp(store,exchange),policy

def load_protected_native_reviewer():
    operational_gate()
    # No caller-selected paths or trusted pin arguments. Independent current
    # signed scope/key provenance and actual host readbacks still absent.
    need(False)

def observe_protected_native_reviewer():
    operational_gate()
    # Missing exact owned app/image/mount/network and genuine nonroot live
    # browser PID/UID/start-ticks/plan/event + state inode observations.
    # Only after those are independently re-observed use unchanged
    # observe_initial_identity with the exact new ReviewerPolicy; identity
    # alone is never consent, actual owner approval or execution authority.
    need(False)
