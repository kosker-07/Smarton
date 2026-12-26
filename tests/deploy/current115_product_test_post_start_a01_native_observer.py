"""Dormant root-only observations of fresh phase2 native identity resources.

Read-only actual owned-resource/TLS/JWKS observations; no new issuer policy,
key generation, network mutation, reviewer start, login, business/role/claim
or final authority. The actual same-live retired business observer is separate.
No caller metadata or observation object grants authority. Default HARD HOLD.
"""
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from hashlib import sha256
import base64,json,os,re,socket,ssl,stat,time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,SyntheticUser,parse_approval,need,canonical,digest,ISSUER
from internal.runtime.current115_product_test_profile import REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import owned,no_ports,exact_network,protected_read
from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation,issuer_doc
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import (
    INSTRUCTION_FIELDS,INSTRUCTION_PURPOSE,INSTRUCTION_ACTION,INSTRUCTION_DOMAIN,MOUNTS,reviewer_slot,
    native_key_policy,tls_material,verify_child_metadata)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REVIEWED_PHASE2_NATIVE_OBSERVER_PINS=()
BASE_MATERIAL=MOUNTS-frozenset(("scope.json","scope.sig","identity-instruction.json","identity-instruction.sig","identity-public.key"))
STOPPED_MATERIAL=MOUNTS-frozenset(("scope.json","scope.sig"))
def gate():
    # Actual new independent same-live release/custody and reviewer browser
    # witness still absent. This is not an identity or operation grant.
    need(False)

def _pairs(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out

def normalized_jwks(document):
    """Exact existing independent native RS256 public-key selection; no writes."""
    need(type(document) is dict and type(document.get("keys")) is list)
    keys={}
    for item in document["keys"]:
        need(type(item) is dict)
        if item.get("kty")!="RSA" or item.get("alg")!="RS256" or item.get("use")!="sig":continue
        kid=item["kid"];need(type(kid) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",kid) is not None and kid not in keys)
        def number(x):
            need(type(x) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,1024}",x) is not None)
            return int.from_bytes(base64.urlsafe_b64decode(x+"="*((-len(x))%4)),"big")
        key=rsa.RSAPublicNumbers(number(item["e"]),number(item["n"])).public_key();need(key.key_size>=2048)
        keys[kid]=key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    need(1<=len(keys)<=4)
    return tuple((k,base64.b64encode(v).decode("ascii")) for k,v in sorted(keys.items()))

def exact_approved_jwks(approval,approved,document,expected_key_policy_sha):
    """Pure actual-document comparison; source tests may supply metadata only."""
    need(type(approval) is NativePrecursorApproval and type(approved) is bytes and 0<len(approved)<=16384 and
        type(expected_key_policy_sha) is str and re.fullmatch(r"[a-f0-9]{64}",expected_key_policy_sha) is not None)
    pub=normalized_jwks(document)
    v=json.loads(approved.decode("ascii"),object_pairs_hook=_pairs)
    need(type(v) is dict and canonical(v)==approved and tuple(sorted(v.items()))==pub)
    keys={k:load_der_public_key(base64.b64decode(der,validate=True)) for k,der in pub}
    need(native_key_policy(approval,keys)==expected_key_policy_sha)
    spki=tuple((k,sha256(base64.b64decode(der,validate=True)).hexdigest()) for k,der in pub)
    return pub,spki

def _read_fixed_group_file(path,gid,limit):
    need(path.is_absolute() and path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,gid,0o440,1) and 0<a.st_size<=limit)
        raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(len(raw)==a.st_size and ident(a)==ident(b));return raw
    finally:os.close(fd)

def _tls_leaf(ip,hostname,ca_pem,leaf_pem):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cadata=ca_pem.decode("ascii"))
    need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
    with socket.create_connection((ip,443),timeout=5) as connection:
        with ctx.wrap_socket(connection,server_hostname=hostname) as tls:
            need(tls.getpeercert(binary_form=True)==x509.load_pem_x509_certificate(leaf_pem).public_bytes(Encoding.DER))

@dataclass(frozen=True,slots=True,repr=False)
class NativeIssuerObservation:
    approval:NativePrecursorApproval
    operator_policy_sha:str
    native_key_policy_sha:str
    public_keys:tuple
    public_spki:tuple
    issuer_id:str
    issuer_image_id:str
    ui_network_id:str
    ui_cidr:str
    issuer_ip:str
    reviewer_ip:str
    reviewer_ui_ca_sha:str
    reviewer_ui_cert_sha:str
    expires_at:int
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class StoppedReviewerObservation:
    issuer:NativeIssuerObservation
    app_id:str
    app_image_id:str
    ui_network_id:str
    reviewer_ip:str
    reviewer_ui_ca_sha:str
    reviewer_ui_cert_sha:str
    identity_public_sha:str
    identity_instruction_sha:str
    material_inode:tuple
    state_inode:tuple
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class LiveReviewerTransportObservation:
    issuer:NativeIssuerObservation
    app_id:str
    app_image_id:str
    scope_sha:str
    identity_public_sha:str
    identity_instruction_sha:str
    material_inode:tuple
    state_inode:tuple
    execution_authorized:bool=False

def _observe_issuer(native,*,live_reviewer):
    gate();need(os.geteuid()==0 and type(live_reviewer) is bool)
    from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages
    from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor
    need(type(native) is dict and type(native["prepared"]) is PreparedImages and type(native["prepared"].resource) is Supervisor)
    prepared=native["prepared"];s=prepared.resource;work=s.work
    policy_path=work/"operator-policy.json";pin=native["operator_policy_sha"];v,root=read_policy(policy_path,pin)
    need(root==work and v["token"]==s.token and v["issuer_image"]==prepared.issuer_image and v["issuer_image_id"]==prepared.issuer_image_id
        and v["app_image"]==prepared.reviewer_image and v["app_image_id"]==prepared.reviewer_image_id and v["expires_at"]==native["until"])
    approval_path=work/"approved-precursor.json";keys_path=work/"approved-public-keys.json"
    need(native["approval_path"]==approval_path and native["keys_path"]==keys_path)
    raw=protected_read(approval_path,16384);approval=parse_approval(raw,expected_sha=native["approval"].digest,now=int(time.time()));a=approval.record()
    need(type(native["approval"]) is NativePrecursorApproval and approval==native["approval"] and db_observation(v)==a["identity_db_cluster"])
    need(all(a[k]==v[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")))
    need(reviewer_slot(approval,native["reviewer_ip"])==native["reviewer_ip"] and native["issuer_ip"]==a["issuer_ui_ip"] and
        native["ui_cidr"]==a["ui_cidr"] and native["ui_network"]==v["ui_network"] and native["ui_network_id"]==v["ui_network_id"])
    # Actual rooted fresh realm commitment, exact same approved issuer material.
    realm=protected_read(work/"realm.json");users=json.loads(realm)["users"]
    need(digest(realm)==a["realm_sha"] and type(users) is list and len(users)==2 and {u["id"] for u in users}=={a["customer_external_sub"],a["reviewer_external_sub"]})
    reviewer=native["reviewer"];need(type(reviewer) is SyntheticUser and reviewer.external_sub==a["reviewer_external_sub"] and
        any((u["id"],u["username"])==(reviewer.external_sub,reviewer.username) for u in users))
    need(_read_fixed_group_file(work/"active-realm.json",0,65536)==realm)
    issuer_name=s.prefix+"-issuer";item=owned("container",issuer_name,s.token);no_ports(item)
    need(item["State"]["Running"] is True and item["Image"]==prepared.issuer_image_id and
        set(item["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    mounts=item["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and
        {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(work/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(work/"active-realm.json")})
    exact_network(v["db_network"],v["db_network_id"],s.token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    expected={issuer_name:v["issuer_ui_ip"]}
    if live_reviewer:expected[s.prefix+"-reviewer"]=native["reviewer_ip"]
    exact_network(v["ui_network"],v["ui_network_id"],s.token,v["ui_cidr"],expected)
    ca=protected_read(work/"pki/issuer/ca.pem");cert=protected_read(work/"pki/issuer/server.pem");key=protected_read(work/"pki/issuer/server.key")
    rca=protected_read(work/"pki/reviewer/ca.pem");rcert=protected_read(work/"pki/reviewer/server.pem");rkey=protected_read(work/"pki/reviewer/server.key")
    need((native["issuer_ca"],native["issuer_cert"],native["reviewer_ca"],native["reviewer_cert"],native["reviewer_key"])==
        (work/"pki/issuer/ca.pem",work/"pki/issuer/server.pem",work/"pki/reviewer/ca.pem",work/"pki/reviewer/server.pem",work/"pki/reviewer/server.key"))
    need(digest(ca)==a["issuer_ca_sha"] and digest(cert)==a["issuer_cert_sha"] and digest(rca)!=digest(ca) and digest(rcert)!=digest(cert))
    now=int(time.time());need(tls_material(ca,cert,key,urlsplit(ISSUER).hostname,now,a["expires_at"])==native["issuer_pin"] and
        tls_material(rca,rcert,rkey,urlsplit(REVIEW_ORIGIN).hostname,now,a["expires_at"])==native["reviewer_pin"])
    from internal.runtime.current115_product_test_native_identity import issuer_projection
    issuer_dir=work/"issuer";d=issuer_dir.lstat();need(issuer_dir.resolve()==issuer_dir and stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,0,0o750))
    need(set(x.name for x in issuer_dir.iterdir())=={"identity-db-ca.pem","identity-db-password","issuer-ca.pem","issuer-tls-cert.pem","issuer-tls-key.pem","projection.txt"})
    need(_read_fixed_group_file(issuer_dir/"issuer-ca.pem",0,65536)==ca and _read_fixed_group_file(issuer_dir/"issuer-tls-cert.pem",0,65536)==cert and
        _read_fixed_group_file(issuer_dir/"issuer-tls-key.pem",0,65536)==key and _read_fixed_group_file(issuer_dir/"projection.txt",0,16384)==issuer_projection(approval,realm) and
        _read_fixed_group_file(issuer_dir/"identity-db-ca.pem",0,65536)==protected_read(work/"pki/db/ca.pem") and
        _read_fixed_group_file(issuer_dir/"identity-db-password",0,120)==_read_fixed_group_file(work/"identity-db/identity-role-password",70,120))
    del key,rkey
    before=protected_read(keys_path,16384)
    _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
    document=issuer_doc(v,root,"/.well-known/openid-configuration")
    need((document["issuer"],document["authorization_endpoint"],document["token_endpoint"],document["jwks_uri"])==
        (ISSUER,ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
    pub,spki=exact_approved_jwks(approval,before,issuer_doc(v,root,"/protocol/openid-connect/certs"),native["key_sha"])
    _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
    exact_network(v["db_network"],v["db_network_id"],s.token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    exact_network(v["ui_network"],v["ui_network_id"],s.token,v["ui_cidr"],expected)
    again=owned("container",issuer_name,s.token);no_ports(again)
    need(protected_read(keys_path,16384)==before and protected_read(approval_path,16384)==raw and
        read_policy(policy_path,pin)==(v,root) and (again["Id"],again["Image"],again["State"]["Running"],again["Mounts"])==(item["Id"],item["Image"],True,item["Mounts"])
        and db_observation(v)==a["identity_db_cluster"] and int(time.time())<a["expires_at"])
    return NativeIssuerObservation(approval,pin,native["key_sha"],pub,spki,item["Id"],item["Image"],v["ui_network_id"],
        a["ui_cidr"],a["issuer_ui_ip"],native["reviewer_ip"],digest(rca),digest(rcert),a["expires_at"])

def observe_preliminary_issuer(native):
    """Issuer-only actual topology; independent retired runtime observer separate."""
    gate();return _observe_issuer(native,live_reviewer=False)

def _dirs(native,dir,state):
    work=native["prepared"].resource.work;need(dir==work/"phase2-reviewer" and state==work/"phase2-reviewer-state" and dir.resolve()==dir and state.resolve()==state)
    a=dir.lstat();b=state.lstat();need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,65534,0o750)
        and stat.S_ISDIR(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode))==(65534,65534,0o700))
    return (a.st_dev,a.st_ino),(b.st_dev,b.st_ino)

def _material(dir,expected):
    fd=os.open(dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        d=os.fstat(fd);need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,65534,0o750) and set(os.listdir(fd))==expected)
        out={}
        limits={"scope.json":8192,"scope.sig":64,"identity-instruction.json":8192,"identity-instruction.sig":64,"identity-public.key":32,
            "identity-approval.json":16384,"keys.json":16384,"reviewer-client-secret":120}
        for name in sorted(expected):
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
            try:
                a=os.fstat(f);limit=limits.get(name,65536);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,65534,0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(f,limit+1,0);b=os.fstat(f)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(b));out[name]=raw
            finally:os.close(f)
        need(set(os.listdir(fd))==expected)
        return out
    finally:os.close(fd)

def _compare_native_material(native,issuer,material):
    expected={"identity-approval.json":issuer.approval.raw,"keys.json":canonical(dict(issuer.public_keys)),
        "issuer-ca.pem":protected_read(native["issuer_ca"]),"issuer-cert.pem":protected_read(native["issuer_cert"]),
        "reviewer-client-secret":native["reviewer_secret"].encode("ascii"),"ui-ca.pem":protected_read(native["reviewer_ca"]),
        "ui-cert.pem":protected_read(native["reviewer_cert"]),"ui-key.pem":protected_read(native["reviewer_key"])}
    need(set(expected)==BASE_MATERIAL and all(material[k]==v for k,v in expected.items()))

def observe_stopped_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha):
    """Actual separately signed preliminary instruction, stopped app only."""
    gate()
    from tests.deploy.current115_product_test_post_start_a01_native_host import _owned_reviewer
    issuer=_observe_issuer(native,live_reviewer=False);di,si=_dirs(native,dir,state);need(not any(state.iterdir()))
    item=_owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=False)
    material=_material(dir,STOPPED_MATERIAL);_compare_native_material(native,issuer,material)
    pub=material["identity-public.key"];raw=material["identity-instruction.json"];sig=material["identity-instruction.sig"]
    need(len(pub)==32 and digest(pub)==identity_public_sha and digest(raw)==identity_instruction_sha and len(sig)==64)
    Ed25519PublicKey.from_public_bytes(pub).verify(sig,INSTRUCTION_DOMAIN+raw)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs);need(type(v) is dict and set(v)==INSTRUCTION_FIELDS and canonical(v)==raw)
    a=issuer.approval.record()
    need((v["purpose"],v["action"],v["public_sha"],v["tenant"],v["actor_map"],v["reviewer_actor"],v["external_sub"],
        v["fresh_identity_approval_sha"],v["fresh_native_key_policy_sha"])==(INSTRUCTION_PURPOSE,INSTRUCTION_ACTION,identity_public_sha,
        a["tenant"],a["actors"],a["actors"]["metadata_reviewer_actor"],a["reviewer_external_sub"],issuer.approval.digest,issuer.native_key_policy_sha))
    need(v["fixture_only"] is True and v["identity_only"] is True and all(v[k] is False for k in ("reviewer_consent","product_owner_authenticated",
        "request_resubmission","execution_authorized","start_authorized","provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized"))
        and type(v["generation"]) is int and v["generation"]==0 and type(v["expires_at"]) is int and type(v["original_deadline_us"]) is int
        and int(time.time())<v["expires_at"]<=issuer.expires_at and v["expires_at"]*1000000<=v["original_deadline_us"]
        and type(v["independent_authorizer_actor"]) is str and bool(v["independent_authorizer_actor"]) and v["independent_authorizer_actor"] not in set(a["actors"].values())|{a["tenant"]})
    need(_dirs(native,dir,state)==(di,si) and not any(state.iterdir()) and
        _owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=False)["Id"]==item["Id"])
    # Custody still independently verifies exact phase1/current retirement,
    # instruction one-shot and root-key provenance; not proved by this check.
    return StoppedReviewerObservation(issuer,item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,
        issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha,identity_public_sha,identity_instruction_sha,di,si)

def observe_live_reviewer_transport(native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id):
    """Actual transport/issuer/app metadata only, not browser or MFA proof."""
    gate()
    from tests.deploy.current115_product_test_post_start_a01_native_host import _owned_reviewer
    issuer=_observe_issuer(native,live_reviewer=True);di,si=_dirs(native,dir,state)
    item=_owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=True);need(item["Id"]==expected_app_id)
    material=_material(dir,MOUNTS);_compare_native_material(native,issuer,material)
    scope=verify_child_metadata(material,expected_identity_public_sha=identity_public_sha,expected_identity_instruction_sha=identity_instruction_sha,now=int(time.time()))
    r=json.loads(scope.scope);need(scope.execution_authorized is False and
        (r["reviewer_app_id"],r["reviewer_image_id"],r["ui_network_id"],r["reviewer_ip"],r["reviewer_ui_ca_sha"],r["reviewer_ui_cert_sha"])==
        (item["Id"],item["Image"],issuer.ui_network_id,issuer.reviewer_ip,issuer.reviewer_ui_ca_sha,issuer.reviewer_ui_cert_sha))
    _tls_leaf(issuer.reviewer_ip,urlsplit(REVIEW_ORIGIN).hostname,material["ui-ca.pem"],material["ui-cert.pem"])
    need(_dirs(native,dir,state)==(di,si) and _owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=True)["Id"]==item["Id"])
    # No resume, login, nonce, actual actor or consent evidence returned.
    return LiveReviewerTransportObservation(issuer,item["Id"],item["Image"],scope.scope_sha,identity_public_sha,identity_instruction_sha,di,si)
