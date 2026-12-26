"""Exact source-only continued product-test private runtime phase projection.
Existing successful customer-only image/entry/HBA is immutable and unchanged.
The future continued image starts that exact entry with only original five
customer roles. This module renders fixed separately approved phase bytes;
it cannot change HBA, TLS, roles or issue credentials, and all active pins HOLD.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
from datetime import datetime,timezone
import json,os,re
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.x509.oid import NameOID
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,ROLES,DB_HOST
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
from tests.deploy.current115_product_test_live_owner_current_continuation import verify_owner_current_permission_fds
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PHASE_PINS=(
    ("tests/deploy/current115_product_test_owner_current_bridge.py","6b0d44f6220f20c7dd4bf4e0a0c612e3ae518aea"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("deploy/smarton/customer-current115-product-test-continued-runtime/phase-profile.json","c905c1a743ba1d81c3a57202690266444116471f"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/entry.sh","b8f393f36089beaa20aae3c0fbc30a8d9c2a7ff8"),
)
INITIAL="CUSTOMER_ONLY";START="START";A01="A01"
CUSTOMER_ROLES=("customer_strategy_requester","oidc_challenge_runtime","session_issuer","session_resolver","session_revoker")
CUSTOMER_CN="product-test-business-client-ca"
START_CN="product-test-business-start-client-ca"
A01_CN="product-test-business-a01-client-ca"
SERVER_CN="product-test-business-server-ca"
def need(ok):
    if ok is not True:raise ValueError("continued runtime phase HOLD")
def digest(raw):return sha256(raw).hexdigest()
def hex64(x):return type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) is not None
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_PHASE_PINS))
    for path,want in REVIEWED_PHASE_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def exact_ip(raw,net):
    ip=IPv4Address(raw);need(type(raw) is str and str(ip)==raw and ip in net and ip not in (net.network_address,net.broadcast_address));return raw
def root_client_ca(raw,crl,*,expected_sha,expected_cn,now):
    need(type(raw) is bytes and type(crl) is bytes and 0<len(raw)<=65536 and 0<len(crl)<=65536 and hex64(expected_sha) and digest(raw)==expected_sha)
    need(raw.count(b"-----BEGIN CERTIFICATE-----")==raw.count(b"-----END CERTIFICATE-----")==1 and crl.count(b"-----BEGIN X509 CRL-----")==crl.count(b"-----END X509 CRL-----")==1)
    cert=x509.load_pem_x509_certificate(raw);revoked=x509.load_pem_x509_crl(crl)
    name=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME);key=cert.public_key()
    need(len(cert.subject)==1 and len(name)==1 and name[0].value==expected_cn and cert.issuer==cert.subject and isinstance(key,RSAPublicKey) and key.key_size>=2048)
    limits=cert.extensions.get_extension_for_class(x509.BasicConstraints).value;usage=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    need(limits.ca is True and usage.key_cert_sign is True and usage.crl_sign is True)
    at=datetime.fromtimestamp(now,timezone.utc)
    need(cert.not_valid_before_utc<=at<cert.not_valid_after_utc and revoked.last_update_utc<=at<revoked.next_update_utc and revoked.issuer==cert.subject and len(revoked)==0 and revoked.is_signature_valid(key))
    key.verify(cert.signature,cert.tbs_certificate_bytes,PKCS1v15(),cert.signature_hash_algorithm)
    return digest(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
def _server_ca(raw,expected_sha,now):
    need(type(raw) is bytes and 0<len(raw)<=65536 and hex64(expected_sha) and digest(raw)==expected_sha and raw.count(b"-----BEGIN CERTIFICATE-----")==raw.count(b"-----END CERTIFICATE-----")==1)
    ca=x509.load_pem_x509_certificate(raw);name=ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME);key=ca.public_key();at=datetime.fromtimestamp(now,timezone.utc)
    need(len(ca.subject)==1 and len(name)==1 and name[0].value==SERVER_CN and ca.issuer==ca.subject and isinstance(key,RSAPublicKey) and key.key_size>=2048 and ca.not_valid_before_utc<=at<ca.not_valid_after_utc and ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True)
    key.verify(ca.signature,ca.tbs_certificate_bytes,PKCS1v15(),ca.signature_hash_algorithm)
    return digest(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
@dataclass(frozen=True,slots=True,repr=False)
class PhaseProjection:
    phase:str
    hba:bytes
    client_ca:bytes
    client_crl:bytes
    hba_sha:str
    ca_sha:str
    crl_sha:str
    permitted_roles:frozenset
    # Bytes are candidate config only, no actual application or role authority.
def _render_hba(customer_ip,start_ip,a01_ip,phase):
    need(tuple(CUSTOMER_ROLES)==("customer_strategy_requester","oidc_challenge_runtime","session_issuer","session_resolver","session_revoker") and set(CUSTOMER_ROLES)==ROLES and len(START_ROLES)==3 and len(A01_ROLES)==14 and "browser_session_runtime" in A01_ROLES and not (set(CUSTOMER_ROLES)&set(START_ROLES) or set(CUSTOMER_ROLES)&set(A01_ROLES) or set(START_ROLES)&set(A01_ROLES)))
    need(phase in (INITIAL,START,A01) and all(type(x) is str and str(IPv4Address(x))==x for x in (customer_ip,start_ip,a01_ip)))
    lines=["local smarton smarton_admin peer map=product_test_business_local","local all all reject",
           "hostssl smarton "+",".join(CUSTOMER_ROLES)+" "+customer_ip+"/32 scram-sha-256 clientcert=verify-full"]
    active=set(CUSTOMER_ROLES)
    if phase in (START,A01):
        lines.append("hostssl smarton "+",".join(sorted(START_ROLES))+" "+start_ip+"/32 scram-sha-256 clientcert=verify-full");active.update(START_ROLES)
    if phase==A01:
        lines.append("hostssl smarton "+",".join(sorted(A01_ROLES))+" "+a01_ip+"/32 scram-sha-256 clientcert=verify-full");active.update(A01_ROLES)
    lines+=["host all all 0.0.0.0/0 reject","host all all ::0/0 reject"]
    return ("\n".join(lines)+"\n").encode("ascii"),frozenset(active)
def pure_projection(*,phase,binding,scratch,client_policy,server_ca,customer_ca,customer_crl,customer_ca_sha,start_ca,start_crl,a01_ca,a01_crl,now):
    """Pure fixed bytes. Even a successful result cannot install configuration."""
    need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and type(client_policy) is dict and set(client_policy)=={"start_client_ip","a01_client_ip","server_ca_sha","start_client_ca_sha","a01_client_ca_sha"} and type(now) is int)
    b=binding.record();net=IPv4Network(b["business_cidr"],strict=True)
    need(b["business_db_host"]==DB_HOST and (b["business_db_ip"],b["customer_business_ip"],b["business_cidr"])==(scratch["db_ip"],scratch["customer_business_ip"],scratch["private_cidr"]))
    need(scratch["approval_mount_sha"]==b["native_approval_sha"] and digest(json.dumps(scratch,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii"))==b["scratch_identity_commitment_sha"])
    addresses=[exact_ip(raw,net) for raw in (b["business_db_ip"],b["customer_business_ip"],scratch["reviewer_business_ip"],client_policy["start_client_ip"],client_policy["a01_client_ip"])]
    need(len(set(addresses))==5)
    # Independent root operator's separately pinned CA hashes; additionally
    # require all actual issuer public keys to be distinct, not only bytes.
    sh=_server_ca(server_ca,client_policy["server_ca_sha"],now)
    ch=root_client_ca(customer_ca,customer_crl,expected_sha=customer_ca_sha,expected_cn=CUSTOMER_CN,now=now)
    st=root_client_ca(start_ca,start_crl,expected_sha=client_policy["start_client_ca_sha"],expected_cn=START_CN,now=now)
    ah=root_client_ca(a01_ca,a01_crl,expected_sha=client_policy["a01_client_ca_sha"],expected_cn=A01_CN,now=now)
    need(len({sh,ch,st,ah})==4)
    hba,roles=_render_hba(addresses[1],addresses[3],addresses[4],phase)
    parts=((customer_ca,customer_crl),) if phase==INITIAL else ((customer_ca,customer_crl),(start_ca,start_crl)) if phase==START else ((customer_ca,customer_crl),(start_ca,start_crl),(a01_ca,a01_crl))
    need(all(a.endswith(b"\n") and c.endswith(b"\n") for a,c in parts))
    ca=b"".join(x[0] for x in parts);crl=b"".join(x[1] for x in parts)
    return PhaseProjection(phase,hba,ca,crl,digest(hba),digest(ca),digest(crl),roles)
def protected_phase_projection(*,phase,previous_phase,approval_fd,signature_fd,public_fd,expected_permission_sha,expected_public_sha,binding,scratch,session_digest,expected_authorizer,client_policy,server_ca,customer_ca,customer_crl,customer_ca_sha,start_ca,start_crl,a01_ca,a01_crl,now):
    """Future host can only request a forward phase after independently
    validated protected owner/current permission and actual live host proof.
    This module has no writer, DB grants, reloads, provider or role activation.
    """
    gate();need((previous_phase,phase) in ((INITIAL,START),(START,A01)))
    permission=verify_owner_current_permission_fds(approval_fd=approval_fd,signature_fd=signature_fd,public_fd=public_fd,expected_sha=expected_permission_sha,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,session_digest=session_digest,expected_authorizer=expected_authorizer,expected_client_policy=client_policy,now=now)
    need(permission.binding_sha==binding.digest and permission.execution_authorized is False and now<permission.expires_at)
    return pure_projection(phase=phase,binding=binding,scratch=scratch,client_policy=client_policy,server_ca=server_ca,customer_ca=customer_ca,customer_crl=customer_crl,customer_ca_sha=customer_ca_sha,start_ca=start_ca,start_crl=start_crl,a01_ca=a01_ca,a01_crl=a01_crl,now=now)
