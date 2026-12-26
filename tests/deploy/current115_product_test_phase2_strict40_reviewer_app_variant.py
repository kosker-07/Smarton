"""Reviewer-only post-START synthetic child: default HOLD.

No host business/PG modules, old binding, customer role or request action.
This child accepts only the distinct preliminary identity-only instruction;
the older general A01 metadata verifier stays dormant and is not imported.
Signed metadata checks are not actual independent custody or identity.
"""
from dataclasses import dataclass
from hashlib import sha256
from datetime import datetime,timezone
from ipaddress import IPv4Network
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit
import base64,json,os,re,stat,ssl,time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey,RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key,load_pem_private_key
from cryptography.x509.oid import ExtendedKeyUsageOID
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval,need,canonical,ISSUER,AUDIENCE,CUSTOMER_AUDIENCE
from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,InitialReviewerStore,ReviewerExchange,ReviewerInitialApp,AUTH,INITIAL_PAGE

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_REVIEWER_SCOPE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_REVIEWER_SCOPE_SIGNATURE_V1\0"
ROOT=Path("/run/smarton-product-test-post-start-a01-reviewer")
STATE=Path("/run/smarton-product-test-post-start-a01-reviewer-state/initial.sqlite")
MOUNTS=frozenset(("scope.json","scope.sig","identity-instruction.json","identity-instruction.sig","identity-public.key",
    "identity-approval.json","keys.json","issuer-ca.pem","issuer-cert.pem","reviewer-client-secret",
    "ui-ca.pem","ui-cert.pem","ui-key.pem"))
REVIEWED_PHASE2_NATIVE_CHILD_PINS=()
FIELDS=frozenset(("purpose","identity_instruction_sha","public_sha","binding_sha","scratch_sha","phase1_commitment",
    "retirement_sha","phase1_permit_sha","original_deadline_us","a01_job","generation","tenant","actor_map",
    "reviewer_actor","external_sub","fresh_identity_approval_sha","fresh_native_key_policy_sha",
    "fresh_reviewer_policy_sha","issuer","audience","independent_authorizer_actor","ui_network_id","ui_cidr","reviewer_ip","reviewer_app_id",
    "reviewer_image_id","reviewer_ui_ca_sha","reviewer_ui_cert_sha","expires_at","fixture_only","identity_only",
    "reviewer_consent","product_owner_authenticated","request_resubmission","start_authorized","provider_authorized",
    "receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized"))

INSTRUCTION_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_INSTRUCTION_V1"
INSTRUCTION_ACTION="OPEN_ONE_NATIVE_REVIEWER_IDENTITY_ONLY"
INSTRUCTION_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_POST_START_A01_IDENTITY_ONLY_INSTRUCTION_SIGNATURE_V1\0"
IDENTITY_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_FRESH_REVIEWER_POLICY_V1"
# Preliminary identity-only instruction has no role inventory, budget, cap,
# funding, claim or decision. Final A01 instruction is a distinct post-MFA
# contract with different custody/domain and is not accepted by this child.
INSTRUCTION_FIELDS=frozenset(("purpose","action","public_sha","binding_sha","scratch_sha","phase1_commitment",
    "retirement_sha","phase1_permit_sha","original_deadline_us","a01_job","generation","tenant","actor_map",
    "reviewer_actor","external_sub","fresh_identity_approval_sha","fresh_native_key_policy_sha",
    "fresh_reviewer_policy_sha","issuer","audience","independent_authorizer_actor","expires_at","fixture_only","identity_only",
    "reviewer_consent","product_owner_authenticated","request_resubmission","execution_authorized","start_authorized",
    "provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
def h(raw):return sha256(raw).hexdigest()
def hexn(v,n):return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+r"}",v) is not None
def pairs(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out
def _record(raw,fields):
    need(type(raw) is bytes and 0<len(raw)<=8192)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==fields and canonical(v)==raw)
    return v
def _public(keys):
    need(type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k)
        and isinstance(v,RSAPublicKey) and v.key_size>=2048 for k,v in keys.items()))
    return {k:h(v.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,v in keys.items()}
def _keys(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and canonical(v)==raw and 1<=len(v)<=4)
    keys={}
    for k,e in v.items():
        der=base64.b64decode(e,validate=True);need(base64.b64encode(der).decode("ascii")==e);keys[k]=load_der_public_key(der)
    _public(keys);return keys
def fixed_native_slots(db_cidr,ui_cidr):
    """Fresh native-only exact slots; +11 UI is reserved and never used."""
    db=IPv4Network(db_cidr,strict=True);ui=IPv4Network(ui_cidr,strict=True)
    private=tuple(IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    need(str(db)==db_cidr and str(ui)==ui_cidr and all(24<=n.prefixlen<=28 and any(n.subnet_of(p) for p in private) for n in (db,ui)) and not db.overlaps(ui))
    return dict(db_ip=str(db.network_address+10),issuer_db_ip=str(db.network_address+11),
        issuer_ui_ip=str(ui.network_address+10),app_ui_ip=str(ui.network_address+11),reviewer_ip=str(ui.network_address+12))

def reviewer_slot(approval,reviewer_ip):
    need(type(approval) is NativePrecursorApproval);v=approval.record()
    slots=fixed_native_slots(v["db_cidr"],v["ui_cidr"])
    need(all(v[k]==slots[k] for k in ("db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip")) and reviewer_ip==slots["reviewer_ip"])
    return reviewer_ip

def native_key_policy(approval,keys):
    need(type(approval) is NativePrecursorApproval);v=approval.record()
    return h(canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1",approval_sha=approval.digest,
        issuer=ISSUER,audiences=[CUSTOMER_AUDIENCE,AUDIENCE],subjects=[v["customer_external_sub"],v["reviewer_external_sub"]],public=_public(keys))))

def tls_material(ca_pem,leaf_pem,key_pem,hostname,now,until):
    """Pure exact certificate chain, complete SAN, current lifetime and key pairing."""
    need(type(now) is int and type(until) is int and now<until and hostname in (urlsplit(ISSUER).hostname,urlsplit(REVIEW_ORIGIN).hostname))
    ca=x509.load_pem_x509_certificate(ca_pem);leaf=x509.load_pem_x509_certificate(leaf_pem);key=load_pem_private_key(key_pem,password=None)
    need(isinstance(key,RSAPrivateKey) and key.key_size>=2048 and isinstance(ca.public_key(),RSAPublicKey) and ca.public_key().key_size>=2048)
    start=datetime.fromtimestamp(now,timezone.utc);stop=datetime.fromtimestamp(until,timezone.utc)
    need(ca.not_valid_before_utc<=start<stop<=ca.not_valid_after_utc and leaf.not_valid_before_utc<=start<stop<=leaf.not_valid_after_utc
        and ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and
        leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False and leaf.issuer==ca.subject)
    names=list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    need(len(names)==1 and type(names[0]) is x509.DNSName and names[0].value==hostname
        and list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.SERVER_AUTH])
    ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
    pub=lambda k:k.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    need(pub(key.public_key())==pub(leaf.public_key()))
    return base64.b64encode(sha256(pub(leaf.public_key())).digest()).decode("ascii")

@dataclass(frozen=True,slots=True,repr=False)
class ChildMetadata:
    scope:bytes
    scope_sha:str
    execution_authorized:bool=False

def verify_child_metadata(material,*,expected_identity_public_sha,expected_identity_instruction_sha,now):
    """Only metadata matching; expected independent pins are not live proof."""
    need(type(material) is dict and set(material)==MOUNTS and all(type(x) is bytes for x in material.values()) and
        hexn(expected_identity_public_sha,64) and hexn(expected_identity_instruction_sha,64) and type(now) is int)
    pub=material["identity-public.key"];instruction_raw=material["identity-instruction.json"];scope_raw=material["scope.json"]
    need(len(pub)==32 and h(pub)==expected_identity_public_sha and h(instruction_raw)==expected_identity_instruction_sha and
        len(material["identity-instruction.sig"])==64 and len(material["scope.sig"])==64)
    root=Ed25519PublicKey.from_public_bytes(pub)
    root.verify(material["identity-instruction.sig"],INSTRUCTION_DOMAIN+instruction_raw);root.verify(material["scope.sig"],DOMAIN+scope_raw)
    ins=_record(instruction_raw,INSTRUCTION_FIELDS);v=_record(scope_raw,FIELDS)
    need((ins["purpose"],ins["action"],v["purpose"],v["identity_instruction_sha"],v["public_sha"],ins["public_sha"])==
        (INSTRUCTION_PURPOSE,INSTRUCTION_ACTION,PURPOSE,expected_identity_instruction_sha,expected_identity_public_sha,expected_identity_public_sha))
    common=("binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha","a01_job","generation","original_deadline_us",
        "tenant","actor_map","reviewer_actor","external_sub","fresh_identity_approval_sha","fresh_native_key_policy_sha",
        "fresh_reviewer_policy_sha","issuer","audience","independent_authorizer_actor")
    need(all(v[k]==ins[k] for k in common) and type(v["actor_map"]) is dict and type(v["independent_authorizer_actor"]) is str
        and bool(v["independent_authorizer_actor"]) and v["independent_authorizer_actor"] not in set(v["actor_map"].values())|{v["tenant"]})
    need(all(hexn(v[k],64) for k in ("binding_sha","scratch_sha","phase1_commitment","retirement_sha","phase1_permit_sha",
        "fresh_identity_approval_sha","fresh_native_key_policy_sha","fresh_reviewer_policy_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha",
        "ui_network_id","reviewer_app_id")) and type(v["generation"]) is int and type(ins["generation"]) is int and v["generation"]==0 and
        type(v["a01_job"]) is str and bool(v["a01_job"]) and type(v["original_deadline_us"]) is int and type(ins["original_deadline_us"]) is int and
        type(v["reviewer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["reviewer_image_id"]) is not None)
    need(type(v["expires_at"]) is int and type(ins["expires_at"]) is int and now<v["expires_at"]<=min(now+120,ins["expires_at"]) and
        v["expires_at"]*1000000<=v["original_deadline_us"] and ins["expires_at"]*1000000<=v["original_deadline_us"])
    need(all(x["fixture_only"] is True and x["identity_only"] is True and
        all(x[k] is False for k in ("reviewer_consent","product_owner_authenticated","request_resubmission","start_authorized",
            "provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","execution_authorized"))
        for x in (v,ins)))
    identity=parse_approval(material["identity-approval.json"],expected_sha=v["fresh_identity_approval_sha"],now=now)
    rec=identity.record();keys=_keys(material["keys.json"]);public=_public(keys)
    need((rec["tenant"],rec["actors"],rec["reviewer_external_sub"])==(v["tenant"],v["actor_map"],v["external_sub"]) and
        v["reviewer_actor"]==rec["actors"]["metadata_reviewer_actor"] and (v["issuer"],v["audience"])==(ISSUER,AUDIENCE) and
        v["expires_at"]<=rec["expires_at"]<=now+120 and rec["expires_at"]*1000000<=v["original_deadline_us"] and
        native_key_policy(identity,keys)==v["fresh_native_key_policy_sha"])
    policy=dict(purpose=IDENTITY_PURPOSE,binding_sha=v["binding_sha"],phase1_commitment=v["phase1_commitment"],
        original_deadline_us=v["original_deadline_us"],a01_job=v["a01_job"],generation=0,approval_sha=identity.digest,issuer=ISSUER,audience=AUDIENCE,
        tenant=v["tenant"],reviewer_actor=v["reviewer_actor"],external_sub=v["external_sub"],public=public,expires_at=rec["expires_at"],identity_only=True,consent=False)
    need(h(canonical(policy))==v["fresh_reviewer_policy_sha"] and ins["expires_at"]<=rec["expires_at"])
    need(v["ui_cidr"]==rec["ui_cidr"] and reviewer_slot(identity,v["reviewer_ip"])==v["reviewer_ip"])
    need(h(material["issuer-ca.pem"])==rec["issuer_ca_sha"] and h(material["issuer-cert.pem"])==rec["issuer_cert_sha"] and
        h(material["ui-ca.pem"])==v["reviewer_ui_ca_sha"] and h(material["ui-cert.pem"])==v["reviewer_ui_cert_sha"] and
        v["reviewer_ui_ca_sha"]!=rec["issuer_ca_sha"] and v["reviewer_ui_cert_sha"]!=rec["issuer_cert_sha"])
    tls_material(material["ui-ca.pem"],material["ui-cert.pem"],material["ui-key.pem"],urlsplit(REVIEW_ORIGIN).hostname,now,v["expires_at"])
    need(43<=len(material["reviewer-client-secret"])<=120 and re.fullmatch(rb"[A-Za-z0-9_-]+",material["reviewer-client-secret"]) is not None)
    return ChildMetadata(scope_raw,h(scope_raw))

def gate():
    from tests.deploy.current115_product_test_phase2_strict40_container_profile import require_container_profile
    require_container_profile()

def _read_material():
    gate();need(os.geteuid()!=0);matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(ROOT):matches.append(f[5].split(","))
    need(len(matches)==1 and matches[0].count("ro")==1 and "rw" not in matches[0])
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.fstat(d);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,os.getegid(),0o750) and set(os.listdir(d))==MOUNTS)
        out={};limits={"scope.json":8192,"scope.sig":64,"identity-instruction.json":8192,"identity-instruction.sig":64,"identity-public.key":32,"identity-approval.json":16384,"keys.json":16384,"reviewer-client-secret":120}
        for name in sorted(MOUNTS):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
            try:
                a=os.fstat(fd);limit=limits.get(name,65536)
                need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(b));out[name]=raw
            finally:os.close(fd)
        return out
    finally:os.close(d)

def load_reviewer(*,expected_identity_public_sha,expected_identity_instruction_sha):
    gate()
    material=_read_material();now=int(time.time())
    scope=verify_child_metadata(material,expected_identity_public_sha=expected_identity_public_sha,expected_identity_instruction_sha=expected_identity_instruction_sha,now=now)
    need(type(scope) is ChildMetadata and scope.execution_authorized is False)
    v=json.loads(scope.scope);approval=parse_approval(material["identity-approval.json"],expected_sha=v["fresh_identity_approval_sha"],now=now)
    keys=_keys(material["keys.json"]);policy=ReviewerPolicy(scope.scope_sha,v["fresh_reviewer_policy_sha"],v["tenant"],v["reviewer_actor"],v["external_sub"],v["expires_at"],MappingProxyType(keys))
    need(not os.path.lexists(STATE))
    exchange=ReviewerExchange(approval,ca_pem=material["issuer-ca.pem"],cert_pem=material["issuer-cert.pem"],client_secret=material["reviewer-client-secret"].decode("ascii"))
    store=InitialReviewerStore(STATE,policy)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(ROOT/"ui-cert.pem",ROOT/"ui-key.pem")
    return ReviewerInitialApp(store,exchange),ctx,v["reviewer_ip"]

def serve_private(*,expected_identity_public_sha,expected_identity_instruction_sha):
    gate()
    from http.server import BaseHTTPRequestHandler,HTTPServer
    app,ctx,ip=load_reviewer(expected_identity_public_sha=expected_identity_public_sha,expected_identity_instruction_sha=expected_identity_instruction_sha)
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def setup(self):self.request.settimeout(8);super().setup()
        def log_message(self,*args):pass
        def log_request(self,*args):pass
        def log_error(self,*args):pass
        def single(self,n):
            v=self.headers.get_all(n,[]);need(len(v)<=1);return v[0] if v else None
        def dispatch(self):
            try:
                need(self.command=="GET" and not self.single("Transfer-Encoding") and self.single("Content-Length") in (None,"0") and not any(x.lower().startswith("x-forwarded-") or x.lower() in ("forwarded","authorization","x-reviewer-actor","x-smarton-request-key") for x in self.headers))
                reply=app.handle(host=self.single("Host"),scheme="https",method=self.command,target=self.path,cookie_header=self.single("Cookie") or "")
                raw=reply.body.encode("utf-8");self.send_response(reply.status)
                for k,v in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(raw))),("Cache-Control","no-store"),("Referrer-Policy","same-origin"),("X-Content-Type-Options","nosniff"),("Content-Security-Policy","default-src 'none'; form-action 'self' "+AUTH+"; frame-ancestors 'none'"),("X-SMARTON-PRODUCT-TEST-STATE",reply.marker),("Connection","close")):self.send_header(k,v)
                if reply.location:
                    need(reply.location==INITIAL_PAGE or reply.location.startswith(AUTH+"?"));self.send_header("Location",reply.location)
                for v in reply.cookies:self.send_header("Set-Cookie",v)
                self.end_headers();self.wfile.write(raw)
            except Exception:pass
            self.close_connection=True
        do_GET=dispatch
    server=HTTPServer((ip,443),Handler);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    try:server.serve_forever(poll_interval=.1)
    finally:server.server_close()
