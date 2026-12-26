"""Pure corrected115 native A01 protected endpoint review boundary.

No connection, credential resolution, provider transport, activation or grant.
An actual future non-root broker/reviewer must independently authenticate its
root FD plan/peer and exact source profile, then use only validated native
private mTLS config. Claim-only approval cannot authorize this positive profile.
"""
from dataclasses import dataclass
from datetime import datetime,timezone
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
import fcntl,os,re,stat
from psycopg.conninfo import conninfo_to_dict
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_pem_private_key
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID

SCOPE="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
PURPOSE="SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1"
HOST="smarton-customer-db.railway.internal"
DB="smarton"
BROKER="customer_strategy_transport_broker"
WORKER="role_attempt_runtime"
REVIEWER="production_usage_reviewer"
BROKER_ROOT=Path("/run/smarton-current115-a01-broker-review")
REVIEW_ROOT=Path("/run/smarton-current115-a01-receipt-review")
ROLES=frozenset((BROKER,WORKER,REVIEWER))
def _need(v):
    if not v:raise ValueError("native115 A01 endpoint profile unavailable")
def _sha(raw):return sha256(raw).hexdigest()
def _digest(v):return type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None

@dataclass(frozen=True,slots=True,repr=False)
class NativeApproval:
    approval_sha256:str
    cluster_identifier:str
    journal_sha256:str
    plan_sha256:str
    cidr:IPv4Network
    native_request_sha256:str
    expires_at:int

def parse_approval(raw,*,expected_sha256,expected_archive_plan_sha256,expected_request_sha256,now):
    """Pure parser; expected digests originate from independently signed root plan."""
    _need(type(raw) is bytes and 0<len(raw)<=1024 and all(_digest(v) for v in (expected_sha256,expected_archive_plan_sha256,expected_request_sha256)) and _sha(raw)==expected_sha256)
    _need(type(now) is int and now>0 and raw.endswith(b"\n") and b"\r" not in raw and b"\x00" not in raw)
    lines=raw.decode("ascii").splitlines()
    _need(len(lines)==8)
    scope,cluster,journal,plan,cidr,request,expiry,purpose=lines
    _need(scope==SCOPE and purpose==PURPOSE and re.fullmatch("[0-9]{19,20}",cluster) and _digest(journal) and plan==expected_archive_plan_sha256 and request==expected_request_sha256)
    _need(re.fullmatch("[1-9][0-9]{0,11}",expiry) and now<int(expiry)<=now+1200)
    network=IPv4Network(cidr,strict=True)
    _need(network.with_prefixlen==cidr and 16<=network.prefixlen<=30 and any(network.subnet_of(IPv4Network(n)) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    return NativeApproval(expected_sha256,cluster,journal,plan,network,request,int(expiry))

def approval_from_root_fd(fd,**expected):
    _need(type(fd) is int and fd>=0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd);_need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,a.st_nlink,stat.S_IMODE(a.st_mode))==(0,0,1,0o400) and 0<a.st_size<=1024)
    raw=os.pread(fd,1025,0);b=os.fstat(fd)
    exact=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_nlink,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    _need(exact(a)==exact(b) and len(raw)==a.st_size)
    return parse_approval(raw,**expected)

def _role_root(role):
    _need(type(role) is str and role in ROLES)
    return REVIEW_ROOT if role==REVIEWER else BROKER_ROOT

def native_dsn(raw,*,role,approval,expected_hostaddr,now,process_expires_at):
    """Only native fixed alias + independently approved private target IP."""
    _need(type(approval) is NativeApproval and type(now) is int and type(process_expires_at) is int and now<process_expires_at<=approval.expires_at and process_expires_at<=now+120)
    _need(type(approval.cidr) is IPv4Network and 16<=approval.cidr.prefixlen<=30 and any(approval.cidr.subnet_of(IPv4Network(n)) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    _need(type(raw) is bytes and 0<len(raw)<=4096 and type(expected_hostaddr) is str)
    ip=IPv4Address(expected_hostaddr)
    _need(str(ip)==expected_hostaddr and ip in approval.cidr and ip not in (approval.cidr.network_address,approval.cidr.broadcast_address) and not ip.is_loopback)
    root=_role_root(role);expected={"host":HOST,"hostaddr":str(ip),"port":"5432","dbname":DB,"user":role,"sslmode":"verify-full",
       "sslrootcert":str(root/"server-ca.pem"),"sslcert":str(root/(role+".pem")),"sslkey":str(root/(role+".key"))}
    try:v=conninfo_to_dict(raw.decode("utf-8"))
    except Exception:raise ValueError("native115 A01 endpoint profile unavailable") from None
    _need(set(v)==set(expected)|{"password","connect_timeout"} and all(v.get(k)==x for k,x in expected.items()))
    _need(type(v["password"]) is str and 32<=len(v["password"])<=1024 and v["connect_timeout"] in ("2","3","4","5"))
    return v

def _cert(raw):
    _need(type(raw) is bytes and 0<len(raw)<=65536 and raw.count(b"-----BEGIN CERTIFICATE-----")==1 and raw.count(b"-----END CERTIFICATE-----")==1)
    return x509.load_pem_x509_certificate(raw)
def _spki(cert):return cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
def _valid(cert,now):
    return cert.not_valid_before_utc<=now<cert.not_valid_after_utc
def _ca(cert,now):
    _need(_valid(cert,now) and cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and cert.issuer==cert.subject)
    cert.verify_directly_issued_by(cert)

def validate_client_material(*,role,server_ca_pem,client_ca_pem,certificate_pem,key_pem,
       expected_server_ca_sha256,expected_client_ca_sha256,expected_certificate_sha256,now):
    """No same-CA substitution; verify leaf signature and exact private key match."""
    _role_root(role);_need(type(now) is int and all(_digest(v) for v in (expected_server_ca_sha256,expected_client_ca_sha256,expected_certificate_sha256)))
    try:
        server,client,leaf=map(_cert,(server_ca_pem,client_ca_pem,certificate_pem))
        moment=datetime.fromtimestamp(now,timezone.utc)
        _ca(server,moment);_ca(client,moment)
        _need(_spki(server)!=_spki(client) and server.subject!=client.subject)
        _need(_sha(server.public_bytes(Encoding.DER))==expected_server_ca_sha256 and _sha(client.public_bytes(Encoding.DER))==expected_client_ca_sha256)
        _need(_sha(leaf.public_bytes(Encoding.DER))==expected_certificate_sha256 and _valid(leaf,moment))
        _need(leaf.subject==x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,role)]))
        _need(not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and ExtendedKeyUsageOID.CLIENT_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        leaf.verify_directly_issued_by(client)
        _need(type(key_pem) is bytes and 0<len(key_pem)<=65536)
        key=load_pem_private_key(key_pem,password=None)
        _need(_spki(leaf)==key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        return leaf
    except Exception:raise ValueError("native115 A01 endpoint profile unavailable") from None
