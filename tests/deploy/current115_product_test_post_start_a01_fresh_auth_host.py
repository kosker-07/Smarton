"""Dormant fresh-customer auth-only host projection; synthetic fixture only.

No role grants, credential issuance, host writes, reloads, container launch or
session access. Independent actual host/retirement observations and a distinct
protected fixture approval are required before any future installation.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network
import json,re,os,stat,time
from pathlib import Path
from datetime import datetime,timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_pem_private_key
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,DB_HOST
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne
from tests.deploy.current115_product_test_phase1_retired_revalidation import RetiredPhaseOneFacts
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation
from tests.deploy.current115_product_test_continued_runtime_profile import root_client_ca,_server_ca
from tests.deploy.current115_product_test_continued_phase_host import INITIAL_IDENT
from tests.deploy.current115_product_test_business_scratch import sha_scratch
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import AUTH_ROLES,parse_auth_material

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_AUTH_HOST_FIXTURE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_AUTH_HOST_FIXTURE_SIGNATURE_V1\0"
CLIENT_CN="product-test-post-start-fresh-auth-client-ca"
FIELDS=frozenset(("purpose","binding_sha","scratch_sha","phase1_commitment","original_deadline_us","fresh_identity_sha","native_policy_sha","material_sha","app_material_sha","peer_ip","peer_image_id","server_ca_sha","client_ca_sha","client_crl_sha","old_client_spki","root_public_sha","initial_hashes","initial_ident_sha","role_baseline_sha","catalogue_sha","expires_at","fixture_only","auth_only","execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized"))
CONFIG_NAMES=frozenset(("pg_hba.conf","client-ca.pem","client-crl.pem"))
REVIEWED_FRESH_AUTH_HOST_PINS=()

def need(ok):
    if ok is not True:raise ValueError("fresh customer auth-only host HOLD")
def digest(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def _unique(items):
    result={}
    for k,v in items:need(k not in result);result[k]=v
    return result
def gate():
    raise ValueError("fresh auth host actual gate HOLD")

def _render_hba(peer_ip):
    # Fixed archived role names; no requester or business/agent role.
    need(type(peer_ip) is str and str(IPv4Address(peer_ip))==peer_ip)
    need(AUTH_ROLES==frozenset(("oidc_challenge_runtime","session_issuer","session_resolver","session_revoker")))
    lines=("local smarton smarton_admin peer map=product_test_business_local","local all all reject",
           "hostssl smarton "+",".join(sorted(AUTH_ROLES))+" "+peer_ip+"/32 scram-sha-256 clientcert=verify-full",
           "host all all 0.0.0.0/0 reject","host all all ::0/0 reject")
    return ("\n".join(lines)+"\n").encode("ascii")

@dataclass(frozen=True,slots=True,repr=False)
class AuthOnlyProjection:
    binding_sha:str
    phase1_commitment:str
    fresh_identity_sha:str
    native_policy_sha:str
    material_sha:str
    app_material_sha:str
    peer_ip:str
    peer_image_id:str
    initial_hashes:tuple
    initial_ident_sha:str
    role_baseline_sha:str
    catalogue_sha:str
    hba:bytes
    client_ca:bytes
    client_crl:bytes
    expires_at:int
    old_client_spki:str
    server_ca_sha:str
    roles:frozenset=AUTH_ROLES
    execution_authorized:bool=False

def verify_signed_projection(*,raw,signature,public,expected_sha,expected_public_sha,binding,scratch,phase1,facts,identity,native_policy_sha,material_raw,app_material_raw,server_ca,client_ca,client_crl,now):
    """Pure exact signature/material/retirement comparison; not live authority."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.execution_authorized is False and type(facts) is RetiredPhaseOneFacts and facts.execution_authorized is False and type(facts.phase1) is PhaseOneRetiredObservation and facts.phase1.execution_authorized is False and facts.phase1.phase1==phase1)
    need(type(identity) is NativePrecursorApproval and type(now) is int and type(raw) is bytes and 0<len(raw)<=16384)
    need(hex64(expected_sha) and digest(raw)==expected_sha and type(public) is bytes and len(public)==32 and digest(public)==expected_public_sha and type(signature) is bytes and len(signature)==64)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_unique);need(type(v) is dict and set(v)==FIELDS and canonical(v)==raw)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("fresh auth host signature HOLD") from None
    b=binding.record();need(phase1.binding_sha==binding.digest and b["scratch_identity_commitment_sha"]==sha_scratch(scratch))
    need((v["purpose"],v["binding_sha"],v["scratch_sha"],v["phase1_commitment"],v["original_deadline_us"],v["fresh_identity_sha"],v["native_policy_sha"],v["root_public_sha"])==(PURPOSE,binding.digest,sha_scratch(scratch),phase1.commitment,phase1.deadline_us,identity.digest,native_policy_sha,expected_public_sha))
    need(all(v[k] is True for k in ("fixture_only","auth_only")) and all(v[k] is False for k in ("execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized")))
    until=v["expires_at"];need(type(until) is int and now<until<=min(now+120,phase1.deadline_us//1_000_000,identity.record()["expires_at"]))
    need(b["business_db_host"]==DB_HOST and (b["business_db_ip"],b["customer_business_ip"],b["business_cidr"])==(scratch["db_ip"],scratch["customer_business_ip"],scratch["private_cidr"]))
    fresh=identity.record()
    need(identity.digest!=b["identity_approval_sha"] and (fresh["tenant"],fresh["actors"])==(b["tenant"],b["actors"]))
    need(fresh["customer_external_sub"]!=fresh["reviewer_external_sub"] and not {fresh["customer_external_sub"],fresh["reviewer_external_sub"]}&{b["customer_external_sub"],b["reviewer_external_sub"]})
    need(fresh["identity_db_cluster"]!=scratch["cluster_identifier"])
    network=IPv4Network(scratch["private_cidr"],strict=True);peer=v["peer_ip"]
    fresh_db=IPv4Network(fresh["db_cidr"],strict=True);fresh_ui=IPv4Network(fresh["ui_cidr"],strict=True)
    need(not network.overlaps(fresh_db) and not network.overlaps(fresh_ui) and not fresh_db.overlaps(fresh_ui))
    need(peer==b["customer_business_ip"] and type(peer) is str and str(IPv4Address(peer))==peer and IPv4Address(peer) in network and peer not in (scratch["db_ip"],scratch["reviewer_business_ip"]))
    need(type(v["peer_image_id"]) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",v["peer_image_id"]) is not None)
    need(v["initial_hashes"]==dict(facts.initial_hashes) and set(v["initial_hashes"])==CONFIG_NAMES and all(hex64(x) for x in v["initial_hashes"].values()))
    need((v["initial_ident_sha"],v["role_baseline_sha"],v["catalogue_sha"])==(facts.initial_ident_sha,facts.role_baseline_sha,facts.catalogue_sha) and digest(INITIAL_IDENT)==facts.initial_ident_sha)
    need(all(hex64(v[k]) for k in ("server_ca_sha","client_ca_sha","client_crl_sha","old_client_spki","material_sha","app_material_sha","native_policy_sha")))
    need(v["client_ca_sha"]!=v["initial_hashes"]["client-ca.pem"] and v["client_crl_sha"]!=v["initial_hashes"]["client-crl.pem"] and digest(client_crl)==v["client_crl_sha"])
    server_spki=_server_ca(server_ca,v["server_ca_sha"],now)
    fresh_spki=root_client_ca(client_ca,client_crl,expected_sha=v["client_ca_sha"],expected_cn=CLIENT_CN,now=now)
    need(len({server_spki,fresh_spki,v["old_client_spki"]})==3)
    need(type(app_material_raw) is bytes and 0<len(app_material_raw)<=16384 and digest(app_material_raw)==v["app_material_sha"] and v["app_material_sha"]!=v["material_sha"])
    material=parse_auth_material(material_raw,expected_sha=v["material_sha"],binding=binding,phase1=phase1,identity=identity,native_policy_sha=native_policy_sha,expires_at=until)
    need(material["db_ca_sha"]==v["server_ca_sha"] and material["client_issuer_dn"]=="/CN="+CLIENT_CN and set(material["roles"])==AUTH_ROLES)
    return AuthOnlyProjection(binding.digest,phase1.commitment,identity.digest,native_policy_sha,v["material_sha"],v["app_material_sha"],peer,v["peer_image_id"],tuple(sorted(v["initial_hashes"].items())),v["initial_ident_sha"],v["role_baseline_sha"],v["catalogue_sha"],_render_hba(peer),client_ca,client_crl,until,v["old_client_spki"],v["server_ca_sha"])

def verify_restored_projection(projection,*,actual_config,actual_ident,actual_role_baseline_sha,actual_catalogue_sha,actual_password_count,actual_network_client_count,actual_fresh_peer_absent):
    """Pure comparison only; host must independently read all actual values."""
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False)
    need(type(actual_config) is dict and set(actual_config)==CONFIG_NAMES and all(type(v) is bytes for v in actual_config.values()))
    need({k:digest(v) for k,v in actual_config.items()}==dict(projection.initial_hashes))
    need(actual_ident==INITIAL_IDENT and digest(actual_ident)==projection.initial_ident_sha)
    need((actual_role_baseline_sha,actual_catalogue_sha)==(projection.role_baseline_sha,projection.catalogue_sha))
    need(type(actual_password_count) is int and actual_password_count==19 and type(actual_network_client_count) is int and actual_network_client_count==0 and actual_fresh_peer_absent is True)
    return True

def _file_identity(x):
    return (x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)

def _stable_material_file(fd,name,limit,uid,gid,mode):
    pre=os.stat(name,dir_fd=fd,follow_symlinks=False)
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
    try:
        a=os.fstat(f);need(_file_identity(pre)==_file_identity(a) and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(uid,gid,mode,1) and 0<a.st_size<=limit)
        raw=os.pread(f,limit+1,0);b=os.fstat(f);post=os.stat(name,dir_fd=fd,follow_symlinks=False)
        need(len(raw)==a.st_size and _file_identity(a)==_file_identity(b)==_file_identity(post));return raw
    finally:os.close(f)

def _directory_identity(fd,path,uid,gid,mode):
    need(type(path) is type(Path()) and path.is_absolute() and path.resolve()==path)
    a=os.fstat(fd);b=path.lstat()
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(uid,gid,mode) and _file_identity(a)==_file_identity(b))
    return _file_identity(a)

def _protected_dir(path,uid,gid,mode):
    need(type(path) is type(Path()) and path.is_absolute() and path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:_directory_identity(fd,path,uid,gid,mode);return fd
    except BaseException:os.close(fd);raise

def _inventory(fd,path,uid,gid,mode,names):
    d=_directory_identity(fd,path,uid,gid,mode)
    need(set(os.listdir(fd))==names)
    files=tuple((name,_file_identity(os.stat(name,dir_fd=fd,follow_symlinks=False))) for name in sorted(names))
    need(set(os.listdir(fd))==names and _directory_identity(fd,path,uid,gid,mode)==d)
    return d,files

def _actual_initial_config(*,s,binding,scratch,runtime,facts):
    from tests.deploy.current115_product_test_phase1_retired_revalidation import _revalidate
    gate();need(os.geteuid()==0 and type(facts) is RetiredPhaseOneFacts and facts.execution_authorized is False)
    phase1=_revalidate(s,binding,scratch,runtime,facts)
    need(phase1==facts.phase1.phase1 and phase1.execution_authorized is False)
    return _read_initial_public_config(work=s.work,scratch=scratch,runtime=runtime,facts=facts)

def _read_initial_public_config(*,work,scratch,runtime,facts,final_work_fd=None):
    # Caller has independently reobserved exact retired original PG.
    if final_work_fd is None:gate()
    else:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(3,work_fd=final_work_fd,work_path=work)
    from tests.deploy.current115_product_test_continued_phase_host import _read_config_frames
    from tests.deploy.current115_product_test_continued_runtime_profile import CUSTOMER_CN
    from tests.deploy.current115_product_test_native_scratch import inspect_resource
    target=scratch["target_container_id"]
    initial=_read_config_frames(target,"peer")
    ident=initial.pop("pg_ident.conf")
    need(ident==INITIAL_IDENT and digest(ident)==facts.initial_ident_sha and set(initial)==CONFIG_NAMES and {k:digest(v) for k,v in initial.items()}==dict(facts.initial_hashes))
    old_spki=root_client_ca(initial["client-ca.pem"],initial["client-crl.pem"],expected_sha=dict(facts.initial_hashes)["client-ca.pem"],expected_cn=CUSTOMER_CN,now=int(time.time()))
    # Immutable original runtime seed mount survives old private pki deletion.
    item=inspect_resource("container",runtime);need(item is not None and item["Id"]==target and item["Image"]==scratch["target_image_id"] and item["State"]["Running"] is True)
    mounts=[x for x in item["Mounts"] if x["Destination"]=="/run/smarton-product-test-business-runtime"]
    p=work/"runtime"
    need(len(mounts)==1 and mounts[0]["Type"]=="bind" and mounts[0]["Source"]==str(p) and mounts[0]["RW"] is False)
    fd=_protected_dir(p,0,0,0o700)
    try:
        d=_directory_identity(fd,p,0,0,0o700);server_ca=_stable_material_file(fd,"server-ca.pem",65536,0,0,0o400)
        need(_directory_identity(fd,p,0,0,0o700)==d)
    finally:os.close(fd)
    return initial,old_spki,server_ca

def _verify_auth_leaf(*,role,cert_raw,key_raw,client_ca,now):
    need(role in AUTH_ROLES and type(now) is int)
    cert=x509.load_pem_x509_certificate(cert_raw);ca=x509.load_pem_x509_certificate(client_ca);key=load_pem_private_key(key_raw,password=None)
    name=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME);at=datetime.fromtimestamp(now,timezone.utc)
    need(len(cert.subject)==len(name)==1 and name[0].value==role and cert.issuer==ca.subject and cert.not_valid_before_utc<=at<cert.not_valid_after_utc)
    need(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False and set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)=={ExtendedKeyUsageOID.CLIENT_AUTH})
    pub=cert.public_key();issuer=ca.public_key();need(isinstance(pub,RSAPublicKey) and pub.key_size>=2048 and isinstance(issuer,RSAPublicKey))
    spki=lambda x:x.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    need(spki(key.public_key())==spki(pub) and spki(pub)!=spki(issuer))
    issuer.verify(cert.signature,cert.tbs_certificate_bytes,PKCS1v15(),cert.signature_hash_algorithm)
    return cert.serial_number,digest(spki(pub))

APP_MATERIAL_FILES=frozenset(("historical-native.txt","historical-binding.json","historical-identity.json","phase1.json","fresh-identity.json","fresh-keys.json","issuer-ca.pem","issuer-cert.pem","customer-ui-ca.pem","customer-ui-cert.pem","customer-ui-key.pem","customer-client-secret","cookie-key","old-key-fingerprints.json","old-tls-fingerprints.json","fresh-tls-fingerprints.json"))
APP_SCOPE_FILES=frozenset(("auth-scope.json","auth-scope.sig","auth-scope-public.key"))
APP_INVENTORY=APP_MATERIAL_FILES|APP_SCOPE_FILES|{"app-material.json"}

@dataclass(frozen=True,slots=True,repr=False)
class OldNativeTlsCapture:
    binding_sha:str
    phase1_commitment:str
    old_identity_sha:str
    native_inode:tuple
    history_capture_time:int
    observed_at:int
    fingerprints:tuple
    execution_authorized:bool=False

def _typed_pre_history(pre,history,binding):
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import PreRetirementObservation,OwnedWork
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory
    need(type(pre) is PreRetirementObservation and pre.execution_authorized is False and type(pre.work) is OwnedWork and type(history) is PublicHistory and history.execution_authorized is False and pre.history==history)
    need(type(history.native_public) is NativePublicHistory and history.native_public.execution_authorized is False)
    need(type(pre.phase1) is PhaseOne and pre.phase1.execution_authorized is False and pre.phase1.binding_sha==binding.digest)
    need(pre.work.inode==history.work_inode and pre.native_inode==history.native_public.work_inode and pre.native_inode!=pre.work.inode)
    token=history.native_locator[0];need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    need(pre.native_root==Path("/tmp")/("smarton-product-native-"+token))

def observe_old_native_tls_before_retirement(*,pre,history,binding,old_identity,_final=False):
    """Future independent pre-retirement native public-only capture.
    Old native approval and actual native work inode, never business inode.
    No private key read, credential, role, renewal or old authorization.
    """
    if _final is True:
        from tests.deploy.current115_product_test_phase2_child_runtime_locator import PreRetirementObservation
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        need(type(pre) is PreRetirementObservation and pre.execution_authorized is False)
        require_final_history_origin(1,work_fd=pre.work.fd)
    else:
        need(_final is False);gate()
    from tests.deploy.current115_product_test_native_scratch import check_cert
    from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN
    from urllib.parse import urlsplit
    _typed_pre_history(pre,history,binding)
    need(type(old_identity) is NativePrecursorApproval and old_identity.digest==history.native_public.approval_sha==binding.record()["identity_approval_sha"])
    now=int(time.time());need(history.capture_time<=now<history.old_public_expiry<=old_identity.record()["expires_at"])
    root=pre.native_root;root_fd=_protected_dir(root,0,0,0o700)
    try:
        root_before=_directory_identity(root_fd,root,0,0,0o700);need(root_before[:2]==pre.native_inode)
        need(_stable_material_file(root_fd,"approved-precursor.json",16384,0,0,0o400)==old_identity.raw)
        values={}
        for name,keys in (("db",(("db_ca_sha","ca.pem"),)),("issuer",(("issuer_ca_sha","ca.pem"),("issuer_cert_sha","server.pem"))),("ui",(("ui_ca_sha","ca.pem"),("ui_cert_sha","server.pem")))):
            path=root/"pki"/name;fd=_protected_dir(path,0,0,0o700)
            try:
                before=_directory_identity(fd,path,0,0,0o700)
                for k,file in keys:values[k]=_stable_material_file(fd,file,65536,0,0,0o400)
                need(_directory_identity(fd,path,0,0,0o700)==before)
            finally:os.close(fd)
        issuer_path=root/"issuer";fd=_protected_dir(issuer_path,0,0,0o750)
        try:
            before=_directory_identity(fd,issuer_path,0,0,0o750)
            need(_stable_material_file(fd,"identity-db-ca.pem",65536,0,0,0o440)==values["db_ca_sha"])
            need(_stable_material_file(fd,"issuer-ca.pem",65536,0,0,0o440)==values["issuer_ca_sha"] and _stable_material_file(fd,"issuer-tls-cert.pem",65536,0,0,0o440)==values["issuer_cert_sha"])
            need(_directory_identity(fd,issuer_path,0,0,0o750)==before)
        finally:os.close(fd)
        check_cert(values["issuer_ca_sha"],values["issuer_cert_sha"],[urlsplit(ISSUER).hostname])
        check_cert(values["ui_ca_sha"],values["ui_cert_sha"],[urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname])
        order=("db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha")
        approval=old_identity.record();fingerprints=tuple((k,digest(values[k]),digest(x509.load_pem_x509_certificate(values[k]).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))) for k in order)
        need(all(rawsha==approval[k] for k,rawsha,_ in fingerprints) and len({x[2] for x in fingerprints})==len(order))
        need(_directory_identity(root_fd,root,0,0,0o700)==root_before)
        observed=int(time.time());need(now<=observed<history.old_public_expiry)
        if _final is True:require_final_history_origin(1,work_fd=pre.work.fd)
        return OldNativeTlsCapture(binding.digest,pre.phase1.commitment,old_identity.digest,pre.native_inode,history.capture_time,observed,fingerprints)
    finally:os.close(root_fd)

def _bound_history(work,binding,facts,history,pre,old_tls,now):
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory
    from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,exact_retired_metadata
    need(type(history) is PublicHistory and history.execution_authorized is False and type(history.native_public) is NativePublicHistory and history.native_public.execution_authorized is False)
    _typed_pre_history(pre,history,binding)
    need(pre.phase1==facts.phase1.phase1 and pre.work.path==work)
    need(type(old_tls) is OldNativeTlsCapture and old_tls.execution_authorized is False and (old_tls.binding_sha,old_tls.phase1_commitment,old_tls.old_identity_sha,old_tls.native_inode,old_tls.history_capture_time)==(binding.digest,facts.phase1.phase1.commitment,history.native_public.approval_sha,pre.native_inode,history.capture_time))
    need(type(old_tls.observed_at) is int and history.capture_time<=old_tls.observed_at<history.old_public_expiry)
    need(type(old_tls.fingerprints) is tuple and len(old_tls.fingerprints)==5 and all(type(x) is tuple and len(x)==3 and hex64(x[1]) and hex64(x[2]) for x in old_tls.fingerprints))
    need(tuple(x[0] for x in old_tls.fingerprints)==("db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha") and len({x[2] for x in old_tls.fingerprints})==5)
    old=history.public;b=binding.record()
    need(type(old) is OldPublicCustodyObservation and old.execution_authorized is False and (old.binding_sha,old.scratch_sha)==(binding.digest,b["scratch_identity_commitment_sha"]))
    need((history.native_public.approval_sha,history.native_public.dual_policy_sha,history.native_public.public_spki)==(b["identity_approval_sha"],b["native_key_policy_sha"],facts.old_key_fingerprints))
    need(history.native_locator==facts.old_identity_binding[:4] and old.actor_decision_sha==facts.old_identity_binding[4] and old.owner_permission_sha==facts.phase1.phase1_permit_sha)
    need(exact_retired_metadata(old,facts,binding=binding,now=now)==facts.phase1.phase1)
    st=work.lstat();need(history.work_inode==(st.st_dev,st.st_ino))
    need(type(history.capture_time) is type(history.old_public_expiry) is int and history.capture_time<=now<history.old_public_expiry<=history.original_binding_expiry==b["expires_at"])
    return history.capture_time,history.old_public_expiry

def _observe_staged_app(fd,path,*,manifest,record,signed,facts,old_tls):
    before=_inventory(fd,path,0,65534,0o750,APP_INVENTORY)
    need(_stable_material_file(fd,"app-material.json",16384,0,65534,0o440)==manifest)
    need(tuple(_stable_material_file(fd,n,l,0,65534,0o440) for n,l in (("auth-scope.json",16384),("auth-scope.sig",64),("auth-scope-public.key",32)))==signed)
    need(set(record["files"])==APP_MATERIAL_FILES)
    for name in sorted(APP_MATERIAL_FILES):
        raw=_stable_material_file(fd,name,65536,0,65534,0o440)
        need(digest(raw)==record["files"][name])
        if name=="historical-binding.json":need(digest(raw)==facts.phase1.phase1.binding_sha)
        if name=="historical-identity.json":
            need(digest(raw)==old_tls.old_identity_sha)
            old=json.loads(raw.decode("ascii"),object_pairs_hook=_unique);need(canonical(old)==raw and all(old[k]==h for k,h,_ in old_tls.fingerprints))
        if name=="old-key-fingerprints.json":need(raw==canonical([list(x) for x in facts.old_key_fingerprints]))
        if name=="old-tls-fingerprints.json":need(raw==canonical([list(x) for x in old_tls.fingerprints]))
        if name=="phase1.json":
            p=facts.phase1.phase1
            need(raw==canonical(dict(commitment=p.commitment,binding_sha=p.binding_sha,a01_job=p.a01_job,deadline_us=p.deadline_us,execution_authorized=False)))
        del raw
    need(_inventory(fd,path,0,65534,0o750,APP_INVENTORY)==before)
    return before

def observe_fresh_auth_only_material(*,s,binding,scratch,runtime,facts,history,pre,old_tls,identity,native_policy_sha,approval_fd,signature_fd,public_fd,expected_sha,expected_public_sha):
    """Existing separate supervisor material observer; gate unchanged."""
    gate()
    from internal.runtime.current115_metadata_review_scope import _read_fd
    def signed_bytes():return (_read_fd(approval_fd,16384),_read_fd(signature_fd,64),_read_fd(public_fd,32))
    def read_initial():return _actual_initial_config(s=s,binding=binding,scratch=scratch,runtime=runtime,facts=facts)
    return _observe_material_core(work=s.work,binding=binding,scratch=scratch,runtime=runtime,facts=facts,history=history,pre=pre,old_tls=old_tls,identity=identity,native_policy_sha=native_policy_sha,expected_sha=expected_sha,expected_public_sha=expected_public_sha,signed_bytes=signed_bytes,read_initial=read_initial)

def _observe_material_core(*,work,binding,scratch,runtime,facts,history,pre,old_tls,identity,native_policy_sha,expected_sha,expected_public_sha,signed_bytes,read_initial,final_work_fd=None):
    # Private fixed callers only; actual public entries establish independent
    # supervisor or exact resident final-stage3 provenance before any I/O.
    if final_work_fd is None:gate()
    else:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(3,work_fd=final_work_fd,work_path=work)
    from tests.deploy.current115_product_test_business_scratch import read_only
    initial,old_spki,server_ca=read_initial()
    names=",".join("'"+r+"'" for r in sorted(AUTH_ROLES))
    role_query="SELECT count(*) FROM pg_authid WHERE rolname IN ("+names+") AND rolcanlogin AND rolpassword IS NOT NULL AND has_database_privilege(oid,'smarton','CONNECT') AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=pg_authid.oid OR m.roleid=pg_authid.oid)"
    need(read_only(runtime,role_query)=="4")
    ca_path=work/"fresh-customer-auth-ca";ca_names={"client-ca.pem","client-crl.pem"}
    ca_dir=_protected_dir(ca_path,0,0,0o700)
    try:
        ca_before=_inventory(ca_dir,ca_path,0,0,0o700,ca_names)
        ca=_stable_material_file(ca_dir,"client-ca.pem",65536,0,0,0o400)
        crl=_stable_material_file(ca_dir,"client-crl.pem",65536,0,0,0o400)
        need(_inventory(ca_dir,ca_path,0,0,0o700,ca_names)==ca_before)
    finally:os.close(ca_dir)
    roles_path=work/"fresh-customer-auth";role_names={"role-material.json","db-ca.pem"}|{r+suffix for r in AUTH_ROLES for suffix in (".crt",".key",".password")}
    roles_dir=_protected_dir(roles_path,0,65534,0o750)
    app_dir=None
    try:
        app_path=work/"fresh-customer-app";app_dir=_protected_dir(app_path,0,65534,0o750)
        app_raw=_stable_material_file(app_dir,"app-material.json",16384,0,65534,0o440)
        roles_before=_inventory(roles_dir,roles_path,0,65534,0o750,role_names)
        material=_stable_material_file(roles_dir,"role-material.json",16384,0,65534,0o440)
        need(_stable_material_file(roles_dir,"db-ca.pem",65536,0,65534,0o440)==server_ca)
        now=int(time.time())
        signed=signed_bytes()
        def check_signed(at):return verify_signed_projection(raw=signed[0],signature=signed[1],public=signed[2],
            expected_sha=expected_sha,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,phase1=facts.phase1.phase1,
            facts=facts,identity=identity,native_policy_sha=native_policy_sha,material_raw=material,app_material_raw=app_raw,server_ca=server_ca,client_ca=ca,client_crl=crl,now=at)
        projection=check_signed(now)
        capture,old_until=_bound_history(work,binding,facts,history,pre,old_tls,now)
        need(projection.expires_at<=old_until)
        # Parser owned by exact companion package, imported only after HOLD gate.
        from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import parse_app_material
        app_record=parse_app_material(app_raw,expected_sha=projection.app_material_sha,binding=binding,phase1=facts.phase1.phase1,identity=identity,native_policy_sha=native_policy_sha,old_public_until=old_until,historical_capture_time=capture,expires_at=projection.expires_at)
        app_before=_observe_staged_app(app_dir,app_path,manifest=app_raw,record=app_record,signed=signed,facts=facts,old_tls=old_tls)
        need(projection.old_client_spki==old_spki and projection.server_ca_sha==digest(server_ca))
        record=parse_auth_material(material,expected_sha=projection.material_sha,binding=binding,phase1=facts.phase1.phase1,identity=identity,native_policy_sha=native_policy_sha,expires_at=projection.expires_at)
        serials=set();spkis={old_spki,_server_ca(server_ca,projection.server_ca_sha,now),root_client_ca(ca,crl,expected_sha=digest(ca),expected_cn=CLIENT_CN,now=now)}
        need(len(spkis)==3)
        for role in sorted(AUTH_ROLES):
            crt=_stable_material_file(roles_dir,role+".crt",65536,65534,65534,0o400)
            key=_stable_material_file(roles_dir,role+".key",65536,65534,65534,0o400)
            pw=_stable_material_file(roles_dir,role+".password",120,65534,65534,0o400)
            need(re.fullmatch(rb"[A-Za-z0-9_-]{43,120}",pw) is not None)
            need(record["roles"][role]=={"cert_sha":digest(crt),"key_sha":digest(key),"password_sha":digest(pw)})
            serial,spki=_verify_auth_leaf(role=role,cert_raw=crt,key_raw=key,client_ca=ca,now=now)
            need(serial not in serials and spki not in spkis);serials.add(serial);spkis.add(spki)
            need(x509.load_pem_x509_certificate(crt).not_valid_after_utc.timestamp()>=projection.expires_at)
            del crt,key,pw
        # Reobserve actual original PG topology, baseline and signed scope
        # after all material reads. Staged peer image is metadata only; an
        # actual independently inspected peer is not present in this observer.
        need(read_initial()==(initial,old_spki,server_ca))
        need(read_only(runtime,role_query)=="4" and signed_bytes()==signed)
        need(check_signed(int(time.time()))==projection and _bound_history(work,binding,facts,history,pre,old_tls,int(time.time()))==(capture,old_until))
        ca_dir=_protected_dir(ca_path,0,0,0o700)
        try:need(_inventory(ca_dir,ca_path,0,0,0o700,ca_names)==ca_before)
        finally:os.close(ca_dir)
        need(_inventory(roles_dir,roles_path,0,65534,0o750,role_names)==roles_before)
        need(_inventory(app_dir,app_path,0,65534,0o750,APP_INVENTORY)==app_before)
        need(int(time.time())<projection.expires_at)
        return projection
    finally:
        if app_dir is not None:os.close(app_dir)
        os.close(roles_dir)

def _final_retired_facts(*,origin,retired,binding,scratch,history,pre):
    """Build compatibility comparison facts from this child's actual reads,
    never a caller Supervisor or separately supplied retired metadata."""
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as child
    from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
    work_fd=origin.fds[2];need(require_final_history_origin(3,work_fd=work_fd)==origin)
    need(type(retired) is child.ChildRetirementObservation and retired.execution_authorized is False and retired.pre==pre and retired.history==history)
    need(retired.phase1.execution_authorized is False and retired.phase1==pre.phase1 and retired.binding_sha==binding.digest and retired.scratch_sha==sha_scratch(scratch))
    # Reobserve exact stage2 old resource absence, baseline, old socket,
    # actual phase1, original source/archive while fresh material is staged
    # but no fresh business peer or HBA/role change exists yet.
    need(child._observe_retired(work_fd,pre,_final=True)==retired)
    work=child._resolve_work(work_fd);need(work==pre.work and work.path==origin.work.path)
    b,sc,h,a=child._verified_scope(work,history);need(b==binding.record() and sc==scratch)
    need((h["binding_sha"],h["scratch_sha"],h["owner_permission_sha"])==(retired.binding_sha,retired.scratch_sha,history.public.owner_permission_sha))
    socket=h["socket_mount"]
    paths=tuple(work.path/n for n in ("customer","customer-state","customer-roles","reviewer","reviewer-state","ui-pki","pki","reviewer-browser-witness.json","operator-private.key","phase.lock","continued-phase-pki"))+(pre.native_root,pre.browser.plan.parent,Path("/tmp")/(work.path.name+"-browser"))
    need(all(not os.path.lexists(p) for p in paths))
    resources=tuple(sorted({(k,n) for k,n,_ in pre.native_resources}|{("container",n) for n,_ in pre.old_business_containers}))
    ids=tuple(sorted({v for k,n,v in pre.native_resources if k=="container"}|{v for n,v in pre.old_business_containers}))
    phase=PhaseOneRetiredObservation(retired.phase1,history.public.owner_permission_sha,retired.retirement_sha)
    facts=RetiredPhaseOneFacts(phase,tuple(sorted(h["initial_hashes"].items())),socket["initial_ident_sha"],h["role_baseline_sha"],h["catalogue_sha"],(socket["device"],socket["inode"],socket["parent_device"],socket["parent_inode"]),pre.old_lock_inode,resources,ids,paths,history.native_public.public_spki,history.native_locator+(history.public.actor_decision_sha,))
    need(require_final_history_origin(3,work_fd=work_fd)==origin)
    return facts,work.path.name+"-runtime"

def _host_signer_disjoint(history,old_tls,public):
    """Pure negative check of pinned fresh host key vs retained old keys.
    Independent intent pin is necessary but cannot authorize old key reuse.
    """
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory
    from tests.deploy.current115_product_test_old_public_custody import require_new_public_disjoint
    need(type(history) is PublicHistory and history.execution_authorized is False and type(history.native_public) is NativePublicHistory and history.native_public.execution_authorized is False)
    need(type(old_tls) is OldNativeTlsCapture and old_tls.execution_authorized is False and (old_tls.old_identity_sha,old_tls.native_inode,old_tls.history_capture_time)==(history.native_public.approval_sha,history.native_public.work_inode,history.capture_time))
    raw_sha,spki_sha=require_new_public_disjoint(history.public,public)
    prior={x for row in history.public.fingerprints for x in row[1:]}
    native=history.native_public.public_spki
    need(type(native) is tuple and 1<=len(native)<=4 and all(type(x) is tuple and len(x)==2 and hex64(x[1]) for x in native))
    prior.update(x[1] for x in native)
    tls=old_tls.fingerprints
    need(type(tls) is tuple and len(tls)==5 and all(type(x) is tuple and len(x)==3 and hex64(x[1]) and hex64(x[2]) for x in tls))
    prior.update(x for row in tls for x in row[1:])
    need({raw_sha,spki_sha}.isdisjoint(prior))
    return raw_sha,spki_sha

def observe_final_staged_auth_only_material(work_fd):
    """Exact resident final stage3 only. No supplied scope or public key pin.
    Signed host material is comparison evidence; actual expanded native
    issuer/reviewer and new peer are independently observed at stage4.
    """
    from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
    origin=require_final_history_origin(3,work_fd=work_fd)
    from tests.deploy.current115_product_test_post_start_a01_final_history import retained_baseline
    from tests.deploy.current115_product_test_post_start_a01_final_decision_custody import FinalIntent
    context=retained_baseline(work_fd);need(type(context) is tuple and len(context)==10)
    actual,retired,binding,scratch,old_identity,history,pre,old_live,old_tls,intent=context
    need(actual==origin and type(intent) is FinalIntent and intent.execution_authorized is False and hex64(intent.fresh_auth_host_public_sha))
    expected_public_sha=intent.fresh_auth_host_public_sha
    facts,runtime=_final_retired_facts(origin=origin,retired=retired,binding=binding,scratch=scratch,history=history,pre=pre)
    work=origin.work.path;app_path=work/"fresh-customer-app"
    def signed_bytes():
        fd=_protected_dir(app_path,0,65534,0o750)
        try:
            before=_inventory(fd,app_path,0,65534,0o750,APP_INVENTORY)
            result=tuple(_stable_material_file(fd,n,l,0,65534,0o440) for n,l in (("auth-scope.json",16384),("auth-scope.sig",64),("auth-scope-public.key",32)))
            need(_inventory(fd,app_path,0,65534,0o750,APP_INVENTORY)==before)
            return result
        finally:os.close(fd)
    signed=signed_bytes();expected_sha=digest(signed[0]);need(digest(signed[2])==expected_public_sha)
    need(_host_signer_disjoint(history,old_tls,signed[2])[0]==expected_public_sha)
    # Only signed scope metadata is read here. Fresh native identity is not
    # inferred as live; the next independent stage verifies actual issuer.
    fd=_protected_dir(app_path,0,65534,0o750)
    try:
        before=_inventory(fd,app_path,0,65534,0o750,APP_INVENTORY)
        manifest=_stable_material_file(fd,"app-material.json",16384,0,65534,0o440)
        identity_raw=_stable_material_file(fd,"fresh-identity.json",16384,0,65534,0o440)
        need(_inventory(fd,app_path,0,65534,0o750,APP_INVENTORY)==before)
    finally:os.close(fd)
    from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import verify_app_scope
    from internal.runtime.current115_product_test_native_identity import parse_approval
    scope,record=verify_app_scope(*signed,expected_scope_sha=expected_sha,expected_public_sha=expected_public_sha,manifest_raw=manifest,now=int(time.time()))
    need(scope['expires_at']<=intent.expires_at)
    need(record["files"]["fresh-identity.json"]==scope["fresh_identity_sha"]==digest(identity_raw))
    identity=parse_approval(identity_raw,expected_sha=scope["fresh_identity_sha"],now=int(time.time()))
    def read_initial():
        current,name=_final_retired_facts(origin=origin,retired=retired,binding=binding,scratch=scratch,history=history,pre=pre)
        need(current==facts and name==runtime)
        return _read_initial_public_config(work=work,scratch=scratch,runtime=runtime,facts=facts,final_work_fd=work_fd)
    projection=_observe_material_core(work=work,binding=binding,scratch=scratch,runtime=runtime,facts=facts,history=history,pre=pre,old_tls=old_tls,identity=identity,native_policy_sha=scope["native_policy_sha"],expected_sha=expected_sha,expected_public_sha=expected_public_sha,signed_bytes=signed_bytes,read_initial=read_initial,final_work_fd=work_fd)
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False and signed_bytes()==signed)
    need(_host_signer_disjoint(history,old_tls,signed[2])[0]==expected_public_sha)
    need(retained_baseline(work_fd)==context and require_final_history_origin(3,work_fd=work_fd)==origin)
    return projection,expected_sha,expected_public_sha

def observe_fresh_auth_restoration(*,s,binding,scratch,runtime,facts,projection):
    """Recheck actual baseline after separately reviewed cleanup, no writes."""
    gate()
    from tests.deploy.current115_product_test_business_scratch import read_only
    from tests.deploy.current115_product_test_native_scratch import inspect_resource
    from tests.deploy.current115_product_test_continued_host import catalogue_fingerprint
    from tests.deploy.current115_product_test_continued_phase_host import temporary_role_state,canonical as archived_canonical
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False and projection.binding_sha==binding.digest and projection.phase1_commitment==facts.phase1.phase1.commitment)
    initial,old_spki,server_ca=_actual_initial_config(s=s,binding=binding,scratch=scratch,runtime=runtime,facts=facts)
    need(old_spki==projection.old_client_spki and digest(server_ca)==projection.server_ca_sha)
    need(not os.path.lexists(s.work/"fresh-customer-auth") and not os.path.lexists(s.work/"fresh-customer-auth-ca") and not os.path.lexists(s.work/"fresh-customer-app") and not os.path.lexists(s.work/"fresh-customer-state"))
    peer=s.prefix+"-post-start-customer"
    # _actual_initial_config also proves exact old-runtime-only business network.
    return verify_restored_projection(projection,actual_config=initial,actual_ident=INITIAL_IDENT,
        actual_role_baseline_sha=digest(archived_canonical(temporary_role_state(runtime))),actual_catalogue_sha=catalogue_fingerprint(runtime),
        actual_password_count=int(read_only(runtime,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")),
        actual_network_client_count=int(read_only(runtime,"SELECT count(*) FROM pg_stat_activity WHERE datname='smarton' AND client_addr IS NOT NULL")),
        actual_fresh_peer_absent=inspect_resource("container",peer) is None)

@dataclass(frozen=True,slots=True,repr=False)
class InstalledAuthOnlyHost:
    # Returned only after fixed actual config and role transition readback.
    # Original public CA/HBA/CRL bytes retained privately for exact rollback.
    projection:AuthOnlyProjection
    original:tuple
    runtime_id:str
    lock_identity:tuple
    approval_sha:str
    role_original:object
    fresh_target_hashes:tuple
    execution_authorized:bool=False

def _fresh_lock(*,s,work_fd,lock_fd,binding,approval_sha):
    import fcntl
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import _resolve_work
    gate()
    work=_resolve_work(work_fd);need(work.path==s.work and work.path.name==s.prefix=="smarton-product-business-"+s.token and re.fullmatch(r"[a-f0-9]{12}",s.token) is not None and os.geteuid()==0 and hex64(approval_sha))
    need(type(lock_fd) is int and lock_fd>=3 and fcntl.fcntl(lock_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    path=s.work/"fresh-auth.lock";a=os.fstat(lock_fd);b=path.lstat()
    need(path.resolve()==path and Path(os.readlink("/proc/self/fd/"+str(lock_fd)))==path)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and _file_identity(a)==_file_identity(b))
    want=("SMARTON_CURRENT115_PRODUCT_TEST_FRESH_AUTH_LOCK_V1\n"+binding.digest+"\n"+approval_sha+"\n"+s.token+"\n").encode("ascii")
    need(a.st_size==len(want) and os.pread(lock_fd,256,0)==want)
    fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(_file_identity(os.fstat(lock_fd))==_file_identity(path.lstat())==_file_identity(a))
    return a.st_dev,a.st_ino

def _config_parts(projection):
    need(type(projection) is AuthOnlyProjection and projection.execution_authorized is False and projection.roles==AUTH_ROLES)
    desired={"pg_hba.conf":projection.hba,"client-ca.pem":projection.client_ca,"client-crl.pem":projection.client_crl}
    need(desired["pg_hba.conf"]==_render_hba(projection.peer_ip) and all(type(x) is bytes and 0<len(x)<=196608 for x in desired.values()))
    return desired

def _assert_owned_no_peer(*,s,scratch,runtime,projection):
    from tests.deploy.current115_product_test_business_scratch import verify_runtime_live,read_only
    from tests.deploy.current115_product_test_native_scratch import inspect_resource
    from tests.deploy.current115_product_test_continued_host import catalogue_fingerprint
    from tests.deploy.current115_product_test_continued_phase_host import temporary_role_state,canonical as archived_canonical,_hash_file
    from tests.deploy.current115_product_test_original_source import verify_original_source_by_id
    gate()
    need(runtime==s.prefix+"-runtime" and scratch["target_container_id"]!=scratch["source_container_id"])
    need(verify_runtime_live(scratch,s.token) is True and inspect_resource("container",s.prefix+"-post-start-customer") is None)
    need(verify_original_source_by_id(scratch) is True and _hash_file(s.work/"source.tar")==scratch["source_archive_sha"])
    need(read_only(runtime,"SELECT count(*) FROM pg_stat_activity WHERE datname='smarton' AND client_addr IS NOT NULL")=="0")
    need(read_only(runtime,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    need(catalogue_fingerprint(runtime)==projection.catalogue_sha and digest(archived_canonical(temporary_role_state(runtime)))==projection.role_baseline_sha)
    return True

def _replace_fresh_config(*,s,scratch,runtime,projection,before,after):
    # Reuse existing fixed private three-file writer/reloader, not old phase
    # authority or generic caller-selected operations.
    from tests.deploy.current115_product_test_continued_phase_host import _read_config,_publish_parts,_reload,_read_config_frames
    gate();need(_assert_owned_no_peer(s=s,scratch=scratch,runtime=runtime,projection=projection) is True)
    target=scratch["target_container_id"];desired=_config_parts(projection)
    original=before if after==desired else after
    need(type(original) is dict and set(original)==CONFIG_NAMES and {k:digest(v) for k,v in original.items()}==dict(projection.initial_hashes))
    need(original!=desired and ((before==original and after==desired) or (before==desired and after==original)))
    live=_read_config_frames(target,"peer");need(live.pop("pg_ident.conf")==INITIAL_IDENT and live==before)
    try:
        _publish_parts(target,after);_reload(runtime,target,after)
        live=_read_config_frames(target,"peer");need(live.pop("pg_ident.conf")==INITIAL_IDENT and live==after)
        need(_assert_owned_no_peer(s=s,scratch=scratch,runtime=runtime,projection=projection) is True)
    except BaseException:
        try:
            _publish_parts(target,before);_reload(runtime,target,before)
            live=_read_config_frames(target,"peer");need(live.pop("pg_ident.conf")==INITIAL_IDENT and live==before)
            need(_assert_owned_no_peer(s=s,scratch=scratch,runtime=runtime,projection=projection) is True)
        except BaseException:raise RuntimeError("fresh auth config restoration HOLD; retire whole isolated scratch") from None
        raise
    return True

def install_fresh_auth_only_host(*,s,binding,scratch,runtime,facts,history,pre,old_tls,identity,native_policy_sha,work_fd,lock_fd,approval_fd,signature_fd,public_fd,expected_sha,expected_public_sha,preseed_custody,preseed_key):
    # No actual material or host operation before this separate hard gate.
    # Credential transition currently also hard HOLD; missing quiet reviewed
    # local transaction means config never changes and no peer may start.
    gate()
    from tests.deploy.current115_product_test_post_start_a01_fresh_auth_role_transition import install_fresh_auth_role_credentials,restore_fresh_auth_role_credentials,verify_transition
    lock=_fresh_lock(s=s,work_fd=work_fd,lock_fd=lock_fd,binding=binding,approval_sha=expected_sha)
    projection=observe_fresh_auth_only_material(s=s,binding=binding,scratch=scratch,runtime=runtime,facts=facts,history=history,pre=pre,old_tls=old_tls,identity=identity,native_policy_sha=native_policy_sha,
        approval_fd=approval_fd,signature_fd=signature_fd,public_fd=public_fd,expected_sha=expected_sha,expected_public_sha=expected_public_sha)
    original,old_spki,server_ca=_actual_initial_config(s=s,binding=binding,scratch=scratch,runtime=runtime,facts=facts)
    need(projection.old_client_spki==old_spki and projection.server_ca_sha==digest(server_ca) and int(time.time())<projection.expires_at)
    need(_assert_owned_no_peer(s=s,scratch=scratch,runtime=runtime,projection=projection) is True)
    # No config publish until an independently reviewed role adapter returns
    # actual four-verifier rotation proof. Current adapter cannot return True.
    context=dict(s=s,binding=binding,scratch=scratch,runtime=runtime,projection=projection,approval_sha=expected_sha,work_fd=work_fd,lock_fd=lock_fd)
    rotated=install_fresh_auth_role_credentials(context=context,preseed_custody=preseed_custody,preseed_key=preseed_key)
    # A bare boolean is not a role transition witness; exact before/after
    # independently observed baseline and fresh hash-only vector required.
    try:
        need(type(rotated) is tuple and len(rotated)==3)
        role_original,role_current,fresh_hashes=rotated
        need(verify_transition(projection,role_original,role_current,fresh_target_hashes=fresh_hashes,restored=False) is True)
    except BaseException:raise RuntimeError("fresh auth role transition proof HOLD; retire whole isolated scratch") from None
    try:
        need(_fresh_lock(s=s,work_fd=work_fd,lock_fd=lock_fd,binding=binding,approval_sha=expected_sha)==lock and int(time.time())<projection.expires_at)
        need(_replace_fresh_config(s=s,scratch=scratch,runtime=runtime,projection=projection,before=original,after=_config_parts(projection)) is True)
    except BaseException:
        try:
            restored=restore_fresh_auth_role_credentials(context=context,preseed_custody=preseed_custody,preseed_key=preseed_key,original=role_original,fresh_target_hashes=fresh_hashes)
            need(verify_transition(projection,role_original,restored,fresh_target_hashes=fresh_hashes,restored=True) is True)
        except BaseException:raise RuntimeError("fresh auth role restoration HOLD; retire whole isolated scratch") from None
        raise
    return InstalledAuthOnlyHost(projection,tuple(sorted(original.items())),scratch["target_container_id"],lock,expected_sha,role_original,fresh_hashes)

def restore_fresh_auth_only_host(*,s,binding,scratch,runtime,facts,installed,work_fd,lock_fd,preseed_custody,preseed_key):
    # Exact reaped app/peer and zero network clients precede restore. No
    # expiration renewal: restoration remains necessary after expiry.
    gate()
    from tests.deploy.current115_product_test_post_start_a01_fresh_auth_role_transition import restore_fresh_auth_role_credentials,verify_transition,accept_baseline
    need(type(installed) is InstalledAuthOnlyHost and installed.execution_authorized is False and installed.runtime_id==scratch["target_container_id"])
    p=installed.projection;need(type(p) is AuthOnlyProjection and p.execution_authorized is False and p.binding_sha==binding.digest and p.phase1_commitment==facts.phase1.phase1.commitment)
    need(_fresh_lock(s=s,work_fd=work_fd,lock_fd=lock_fd,binding=binding,approval_sha=installed.approval_sha)==installed.lock_identity)
    need(_assert_owned_no_peer(s=s,scratch=scratch,runtime=runtime,projection=p) is True)
    need((p.initial_hashes,p.initial_ident_sha,p.role_baseline_sha,p.catalogue_sha)==(facts.initial_hashes,facts.initial_ident_sha,facts.role_baseline_sha,facts.catalogue_sha))
    need(accept_baseline(p,installed.role_original)==installed.role_original)
    original=dict(installed.original)
    # Close candidate trust first, then restore exact archived verifier bytes.
    need(_replace_fresh_config(s=s,scratch=scratch,runtime=runtime,projection=p,before=_config_parts(p),after=original) is True)
    context=dict(s=s,binding=binding,scratch=scratch,runtime=runtime,projection=p,approval_sha=installed.approval_sha,work_fd=work_fd,lock_fd=lock_fd)
    try:
        restored=restore_fresh_auth_role_credentials(context=context,preseed_custody=preseed_custody,preseed_key=preseed_key,original=installed.role_original,fresh_target_hashes=installed.fresh_target_hashes)
        need(verify_transition(p,installed.role_original,restored,fresh_target_hashes=installed.fresh_target_hashes,restored=True) is True)
    except BaseException:raise RuntimeError("fresh auth role restoration HOLD; retire whole isolated scratch") from None
    initial,old_spki,server_ca=_actual_initial_config(s=s,binding=binding,scratch=scratch,runtime=runtime,facts=facts)
    need(initial==original and old_spki==p.old_client_spki and digest(server_ca)==p.server_ca_sha)
    # Final independent absent-material/peer restoration observer runs after
    # the separate exact owner cleanup of staged app/auth/state directories.
    return True
