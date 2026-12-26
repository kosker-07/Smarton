"""Separate reviewer-issuer fixture activation preparation; source only.

No Docker, listener, DB, role grant, protected-file write, browser or network
operation here. A separately reviewed parent native approval and an independent
reviewer-issuer root FD must exist BEFORE activation. Pure test values cannot
authorize a real scope. The reviewed-profile pin list intentionally stays empty.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
from uuid import UUID
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from datetime import datetime,timezone
import fcntl,json,os,re,stat,time
from internal.runtime.current115_metadata_reviewer_native_identity import (
    ISSUER,AUDIENCE,CALLBACK,REALM,ReviewerBinding,
)

ROOT=Path(__file__).resolve().parents[2]
NATIVE_SCOPE="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
NATIVE_PLAN="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
NATIVE_PURPOSE="SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1"
ISSUER_PURPOSE="SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_IDP_DISPOSABLE_V1"
BASE_REALM="deploy/smarton/customer-metadata-reviewer-fixture-idp/smarton-metadata-reviewers-fixture-realm.json"
BASE_REALM_BLOB="069a2faa8eb66dd33d6fb19482c4dfac98ffc231"
IDENTITY_MODULE="internal/runtime/current115_metadata_reviewer_native_identity.py"
IDENTITY_BLOB="4989ce737f96f71e48c5ab327cb7e21dd0b45a14"
REVIEWED_ACTIVATION_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
    ("internal/runtime/current115_metadata_reviewer_identity.py","252acd71fc0f54d0b55e5a4969a2819ad4682359"),
    ("internal/runtime/current115_metadata_application_repository.py","488168c1325f730a5d0cd55f4d5b0b0e9abf6001"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/runtime/current115_metadata_operator_scope_signature.py","bf5dcf2e1d4a52acffde4028f4fbeb83e390f50f"),
    ("internal/runtime/current115_metadata_ui_store_repository.py","86e25749770c7950f0bf0e7b4fdb6084451d8684"),
    ("internal/runtime/current115_metadata_review_action.py","c11ab89561f2af988a5b2ea8cc0a6b5a14997fe6"),
    ("internal/runtime/current115_metadata_review_ui.py","120fc5c42fd5c81a45fc5992bec70b77f39adcae"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/entry.sh","bf4afa77eea747324ade29d0dbe67acb7d5082d3"),
    ("deploy/smarton/customer-prospective115-native-a01-metadata-review/Dockerfile","d27c776887edd288fcc014bc3d64ca4dd60c94cf"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/Dockerfile","7f01bf5a665c177c9788216f03cb6c8443aef7d1"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-active/entry.sh","c0e5ba5830387a8283cf6cd3517005bf12e5e6a9"),
    ("internal/db/current115_metadata_owner_decision_v1.proposal.sql","262c8f288acafeae591587c42e28ee3762d96450"),
    ("internal/db/current115_metadata_admission_v1.proposal.sql","d0b0e8e9673226f2c59251506a682e5152c60b75"),
    ("internal/db/current115_metadata_ui_v1.proposal.sql","f53a76bee52efc23fe97ccec24215def25520b2c"),
    ("internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql","f194a8b36907ea3e5944fdc45df6e9fafb8c8d42"),
    ("tests/deploy/customer_current115_native_metadata_review_stack_ci.py","c686e3723f84c94fd6740f7cb7133bf88e83784e"),
    ("tests/deploy/customer_current115_native_metadata_review_e2e_ci.py","38d20c8bf56f1ebed94ccde960bde72c942d5001"),
    ("tests/deploy/current115_metadata_operator_setup.py","d3e95d55d9785da4e1e9caf41d712d0cab43cd9b"),
    ("tests/deploy/current115_native_reviewer_issuer_diagnostic_ci.py","c5af8da32a6372bf8ed1e85b80fbda1d3d1151e0"),
    ("tests/deploy/test_current115_reviewer_issuer_diagnostic_source.py","fdbd7c05fb18281278848dc0d4cc2dad610e9a87"),
    ("tests/deploy/test_current115_reviewer_issuer_entry_hold_categories.py","70320fe5ea08e2a5fce2c9e59d9ef8ff70eb1065"),
    ("docs/review/current115-issuer-bash-readonly-mount-20261226.md","ac38250d063a952effe01bfefdc8db149e5d8ac8"),
    ("tests/deploy/test_current115_reviewer_generated_namespaces.py","7e6831b23c4e2bc078da3b3099f85c9a4a4a1050"),
    ("docs/review/current115-reviewer-generated-namespaces-20261226.md","7d2dba77a2e99ea95dceec7cefe2bbb9ccbcb0bd"),
    ("tests/deploy/current115_metadata_owner_policy_version_probe.py","e2898d1f73cef25966636f479be898e80d657879"),
    ("tests/deploy/current115_metadata_owner_decision_diagnostic.py","dc95ebd4dde8fd33029c8db182bbf16ea7456673"),
    ("tests/deploy/test_current115_metadata_owner_decision_diagnostic.py","ea78215d42718f90cb855a111c2d83a29d6fab33"),
    ("docs/review/current115-metadata-owner-readonly-diagnostic-20261226.md","50040f94896a5cdbc9d9142aba9f364b086aa5ea"),
    ("tests/deploy/current115_native_reviewer_browser_preparation_ci.py","3c3ca6d2404be885cd92d6a9c092bda68c216608"),
    ("tests/deploy/test_current115_reviewer_browser_diagnostic_source.py","804a643ccda34894a970d284c69bc71bc933333a"),
    ("docs/review/current115-reviewer-browser-phase-diagnostic-20261226.md","1a2584b3e5d19bb9abefc21a9ff5a3d47ebadd25"),
    ("tests/deploy/test_current115_reviewer_preauth_network_stability.py","cc18f2120682846fbd6ed8e6bc977457a21c4971"),
    ("docs/review/current115-reviewer-preauth-network-stability-20261226.md","31ea01455cad3a803af7a5c297101307c13238bf"),
    ("docs/review/current115-reviewer-action-response-diagnostic-20261226.md","92995c4ff566ea1a4800c93a3ad0da130311853b"),
    ("tests/deploy/test_current115_reviewer_http_hold_diagnostic.py","fc2f5ba7d3790f035af97883f236b9be460a41db"),
    ("docs/review/current115-reviewer-private-post-hold-diagnostic-20261226.md","fd3aff41df3022c5802e907a7ea6d3cf04edf332"),
    ("tests/deploy/current115_native_reviewer_ipc.py","26cc0a304a9d0bbe9cbdfd2e6b7240ca1a46f0a7"),
    ("tests/deploy/test_current115_reviewer_atomic_phase_ipc.py","5efe3d5a5786b3fc3ad243a4b29033a2691dccb0"),
    ("tests/deploy/test_current115_reviewer_exact_browser_headers.py","36941c77ddc9433c493189ad07ee9fbe50691491"),
    ("docs/review/current115-reviewer-phase-ipc-and-header-proof-20261226.md","41e004141a12caa6a12f0f21959548730d3c9fb8"),
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)  # independent reviewer must explicitly approve successor, no bypass
DIGEST_FIELDS=frozenset(("parent_approval_sha","native_request_sha","active_realm_sha","reviewer_db_ca_sha","reviewer_db_cert_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha"))
FIELD_NAMES=frozenset(("purpose","fixture_only","parent_approval_sha","native_request_sha","parent_cluster","reviewer_db_cluster","reviewer_actor","reviewer_external_sub","reviewer_db_cidr","reviewer_ui_cidr","reviewer_db_ip","issuer_db_ip","issuer_ui_ip","reviewer_ui_ip","active_realm_sha","reviewer_db_ca_sha","reviewer_db_cert_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha","expires_at"))
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("native reviewer fixture activation HOLD")
def sha(raw):return sha256(raw).hexdigest()
def hex64(x):return type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) is not None
def label(x):return type(x) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}",x) is not None
def cluster(x):return type(x) is str and re.fullmatch(r"[0-9]{19,20}",x) is not None
def exact(path,want):
    p=ROOT/path;raw=p.read_bytes()
    need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    return raw
def disposable():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY")=="yes")
def require_reviewed_activation():
    disposable();need(bool(REVIEWED_ACTIVATION_PINS))
    for path,digest in REVIEWED_ACTIVATION_PINS:exact(path,digest)
def private_net(text):
    try:n=IPv4Network(text,strict=True)
    except ValueError:raise Hold("native reviewer fixture network HOLD") from None
    need(str(n)==text and 16<=n.prefixlen<=30 and any(n.subnet_of(IPv4Network(k)) for k in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    return n
def private_host(text,n):
    try:ip=IPv4Address(text)
    except ValueError:raise Hold("native reviewer fixture endpoint HOLD") from None
    need(str(ip)==text and ip in n and ip not in (n.network_address,n.broadcast_address));return ip
def uuid_value(text):
    try:return type(text) is str and str(UUID(text))==text
    except (ValueError,AttributeError):return False
def root_readonly_fd(fd):
    need(type(fd) is int and fd>=0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=16384)
    raw=os.pread(fd,16385,0);b=os.fstat(fd)
    ident=lambda v:(v.st_dev,v.st_ino,v.st_uid,v.st_gid,v.st_mode,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
    need(len(raw)==a.st_size and ident(a)==ident(b));return raw

@dataclass(frozen=True,slots=True,repr=False)
class ParentNativeApproval:
    digest:str
    system_identifier:str
    journal_sha:str
    cidr:str
    request_sha:str
    expires_at:int

def parse_parent(raw,*,expected_sha,now):
    need(type(raw) is bytes and hex64(expected_sha) and sha(raw)==expected_sha and type(now) is int)
    try:scope,system,journal,plan,cidr,request,expiry,purpose=raw.decode("ascii").splitlines()
    except (ValueError,UnicodeError):raise Hold("native parent approval HOLD") from None
    need(raw==("\n".join((scope,system,journal,plan,cidr,request,expiry,purpose))+"\n").encode("ascii"))
    need(scope==NATIVE_SCOPE and plan==NATIVE_PLAN and purpose==NATIVE_PURPOSE and cluster(system) and all(hex64(v) for v in (journal,request)) and re.fullmatch(r"[0-9]{10}",expiry) is not None)
    private_net(cidr);until=int(expiry);need(now<until<=now+1800)
    return ParentNativeApproval(expected_sha,system,journal,cidr,request,until)

def _pairs(items):
    d={}
    for k,v in items:need(k not in d);d[k]=v
    return d
@dataclass(frozen=True,slots=True,repr=False)
class IssuerApproval:
    digest:str
    canonical_record:bytes
    parent:ParentNativeApproval
    def record(self):return json.loads(self.canonical_record)

def parse_issuer(raw,*,expected_sha,parent,binding,now):
    """Compare independent issuer scope to exact native parent; not approval creation."""
    need(type(raw) is bytes and 0<len(raw)<=16384 and hex64(expected_sha) and sha(raw)==expected_sha and type(parent) is ParentNativeApproval and type(binding) is ReviewerBinding and type(now) is int)
    try:v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
    except Exception:raise Hold("reviewer issuer approval HOLD") from None
    need(type(v) is dict and set(v)==FIELD_NAMES and raw==(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii"))
    need(v["purpose"]==ISSUER_PURPOSE and v["fixture_only"] is True and all(hex64(v[x]) for x in DIGEST_FIELDS))
    need((v["parent_approval_sha"],v["native_request_sha"],v["parent_cluster"])==(parent.digest,parent.request_sha,parent.system_identifier))
    need(cluster(v["reviewer_db_cluster"]) and v["reviewer_db_cluster"]!=parent.system_identifier)
    need(len({v["reviewer_db_ca_sha"],v["issuer_ca_sha"],v["ui_ca_sha"]})==3 and len({v["reviewer_db_cert_sha"],v["issuer_cert_sha"],v["ui_cert_sha"]})==3)
    need((v["reviewer_actor"],v["reviewer_external_sub"])==(binding.reviewer_actor,binding.external_sub))
    db,ui=private_net(v["reviewer_db_cidr"]),private_net(v["reviewer_ui_cidr"])
    native=private_net(parent.cidr)
    need(not db.overlaps(ui) and not db.overlaps(native) and not ui.overlaps(native))
    need(private_host(v["reviewer_db_ip"],db)!=private_host(v["issuer_db_ip"],db) and private_host(v["issuer_ui_ip"],ui)!=private_host(v["reviewer_ui_ip"],ui))
    need(type(v["expires_at"]) is int and now<v["expires_at"]<=parent.expires_at)
    return IssuerApproval(expected_sha,raw,parent)

def approval_from_fds(*,parent_fd,parent_sha,issuer_fd,issuer_sha,binding,now):
    require_reviewed_activation()
    parent=parse_parent(root_readonly_fd(parent_fd),expected_sha=parent_sha,now=now)
    return parse_issuer(root_readonly_fd(issuer_fd),expected_sha=issuer_sha,parent=parent,binding=binding,now=now)

@dataclass(frozen=True,slots=True,repr=False)
class SyntheticRealmMaterial:
    external_sub:str
    username:str
    password:str
    otp:str
    client_secret:str
    def __post_init__(self):
        need(uuid_value(self.external_sub) and type(self.username) is str and re.fullmatch(r"fixture-metadata-reviewer-[a-f0-9]{12}",self.username) is not None)
        need(type(self.password) is str and re.fullmatch(r"[A-Za-z0-9_-]{35,100}-Az1!",self.password) is not None)
        need(type(self.otp) is str and re.fullmatch(r"[a-f0-9]{40}",self.otp) is not None)
        need(type(self.client_secret) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",self.client_secret) is not None and len({self.password,self.otp,self.client_secret})==3)

def compile_synthetic_realm(material,binding):
    """Pure in-memory compiler, no writes, credentials are synthetic only.
    Do not use output until an externally approved hash matches issuer scope.
    """
    need(type(material) is SyntheticRealmMaterial and type(binding) is ReviewerBinding and material.external_sub==binding.external_sub)
    realm=json.loads(exact(BASE_REALM,BASE_REALM_BLOB))
    need(realm["enabled"] is False and realm["users"]==[] and len(realm["clients"])==1)
    c=realm["clients"][0];need(c["clientId"]==AUDIENCE and c["enabled"] is False and "secret" not in c and c["consentRequired"] is False and c["redirectUris"]==[CALLBACK])
    realm["enabled"]=True;c.update(enabled=True,secret=material.client_secret)
    realm["users"]=[{"id":material.external_sub,"username":material.username,"enabled":True,"emailVerified":True,"firstName":"Synthetic","lastName":"Metadata Reviewer","email":material.username+"@example.invalid","requiredActions":[],"credentials":[{"type":"password","value":material.password,"temporary":False},{"type":"otp","userLabel":"Fixture authenticator","secretData":json.dumps({"value":material.otp}),"credentialData":json.dumps({"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})}]}]
    return (json.dumps(realm,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")

def issuer_projection(approval,active_realm):
    """Nonsecret projection for protected mount; never a root approval itself.
    No write/start. Actual supervisor must independently validate DB system ID,
    host/IP/CA/key/cert and private networks, then mount read-only.
    """
    need(type(approval) is IssuerApproval and type(active_realm) is bytes)
    v=approval.record();need(sha(active_realm)==v["active_realm_sha"])
    fields=(ISSUER_PURPOSE,approval.digest,approval.parent.digest,approval.parent.request_sha,v["reviewer_db_cluster"],v["active_realm_sha"],v["reviewer_db_ca_sha"],v["issuer_cert_sha"],v["issuer_ca_sha"],str(v["expires_at"]),"fixture-only")
    return ("\n".join(fields)+"\n").encode("ascii")

IDENTITY_DB_HOST="metadata-reviewer-idp-db.smarton.invalid"
IDENTITY_DB_NAME="smarton_metadata_reviewer_fixture_identity"
IDENTITY_DB_ROLE="smarton_metadata_reviewer_idp"
IDENTITY_DB_LOCAL_ADMIN="smarton_metadata_reviewer_ci_admin"
# Separate identity scratch DB only. No existing product DB role, grant,
# bootstrap, schema, connection or runtime mutation.
IDENTITY_DB_BOOTSTRAP_SQL="""DO $bootstrap$
DECLARE v text;
BEGIN
 v:=pg_read_file('/run/smarton-reviewer-db/identity-role-password',0,121);
 IF v !~ '^[A-Za-z0-9_-]{43,120}$' THEN RAISE EXCEPTION 'invalid fixture identity password'; END IF;
 EXECUTE format('CREATE ROLE smarton_metadata_reviewer_idp LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD %L',v);
END;
$bootstrap$;
CREATE DATABASE smarton_metadata_reviewer_fixture_identity OWNER smarton_metadata_reviewer_idp;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE smarton_metadata_reviewer_fixture_identity FROM PUBLIC;
GRANT CONNECT ON DATABASE smarton_metadata_reviewer_fixture_identity TO smarton_metadata_reviewer_idp;
"""
def scratch_identity_db_plan(*,issuer_db_ip,reviewer_db_cidr):
    """Pure target plan for a NEW synthetic identity cluster, not execution."""
    ip=private_host(issuer_db_ip,private_net(reviewer_db_cidr))
    hba=("local all "+IDENTITY_DB_LOCAL_ADMIN+" peer map=smarton_reviewer_fixture\nlocal all all reject\nhostssl "+IDENTITY_DB_NAME+" "+IDENTITY_DB_ROLE+" "+str(ip)+"/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n")
    return {"db_host":IDENTITY_DB_HOST,"db_name":IDENTITY_DB_NAME,"local_admin":IDENTITY_DB_LOCAL_ADMIN,"db_role":IDENTITY_DB_ROLE,"bootstrap_sql":IDENTITY_DB_BOOTSTRAP_SQL,"pg_hba":hba,"pg_ident":"smarton_reviewer_fixture postgres "+IDENTITY_DB_LOCAL_ADMIN+"\n","fixture_only":True}

def _cert_pair(*,host,ca_pem,cert_pem,key_pem):
    ca=x509.load_pem_x509_certificate(ca_pem);leaf=x509.load_pem_x509_certificate(cert_pem)
    now=datetime.now(timezone.utc)
    need(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False)
    need(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)==[host])
    need(ExtendedKeyUsageOID.SERVER_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    need(ca.not_valid_before_utc<=now<ca.not_valid_after_utc and leaf.not_valid_before_utc<=now<leaf.not_valid_after_utc)
    leaf.verify_directly_issued_by(ca)
    key=serialization.load_pem_private_key(key_pem,password=None)
    _pub=lambda k:k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    need(_pub(key.public_key())==_pub(leaf.public_key()))

def prepare_protected_issuer_mount(*,work,approval,active_realm,db_password,db_ca_pem,db_cert_pem,issuer_ca_pem,issuer_cert_pem,issuer_key_pem):
    """Future independently reviewed scratch supervisor ONLY. No container or
    DB start. Caller must also independently attest actual DB cluster and all
    private network/endpoint identifiers against the operator approval.
    """
    require_reviewed_activation()
    need(type(approval) is IssuerApproval and type(db_password) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",db_password) is not None)
    v=approval.record();need(time.time()<v["expires_at"])
    for raw,name in ((active_realm,"active_realm_sha"),(db_ca_pem,"reviewer_db_ca_sha"),(db_cert_pem,"reviewer_db_cert_sha"),(issuer_ca_pem,"issuer_ca_sha"),(issuer_cert_pem,"issuer_cert_sha")):
        need(type(raw) is bytes and 0<len(raw)<=65536 and sha(raw)==v[name])
    _cert_pair(host="identity.metadata-reviewer.smarton.invalid",ca_pem=issuer_ca_pem,cert_pem=issuer_cert_pem,key_pem=issuer_key_pem)
    work=Path(work);need(work.is_absolute() and work.resolve()==work and not work.is_symlink())
    st=work.stat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o700)
    mount=work/"reviewer-issuer-activation";mount.mkdir(mode=0o750);os.chown(mount,0,0);mount.chmod(0o750)
    def write(p,raw):
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw)
            os.fchown(fd,0,0);os.fchmod(fd,0o440)
        finally:os.close(fd)
    projection=issuer_projection(approval,active_realm)
    for name,data in (("projection.txt",projection),("identity-db-password",db_password.encode("ascii")),("identity-db-ca.pem",db_ca_pem),("issuer-ca.pem",issuer_ca_pem),("issuer-tls-cert.pem",issuer_cert_pem),("issuer-tls-key.pem",issuer_key_pem)):
        write(mount/name,data)
    realm=work/"reviewer-active-realm.json";write(realm,active_realm)
    return mount,realm,sha(projection)
