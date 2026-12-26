"""Separate normal-product test native identity precursor — no product authority.
Existing customer/GA4/reviewer fixture runtime untouched. No business DB or
provider access. Native login and two explicit local precursor actions only.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from uuid import UUID
from ipaddress import IPv4Address,IPv4Network
import fcntl,json,os,re,stat,time
from internal.runtime.current115_product_test_profile import PURPOSE as PARENT_PURPOSE,PROFILE,ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CALLBACK,ROLE_FIELDS
CUSTOMER_AUDIENCE="smarton-product-customer-test-v1"
CUSTOMER_CALLBACK=CUSTOMER_ORIGIN+"/oidc/callback"
PRECURSOR_PURPOSE="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_PRECURSOR_DISPOSABLE_V1"
REALM="smarton-product-review-test"
ROOT=Path(__file__).resolve().parents[2]
BASE_REALM="deploy/smarton/customer-current115-product-test-native-idp/smarton-product-review-test-realm.json"
REVIEWED_NATIVE_PRECURSOR_PINS=(("internal/runtime/current115_product_test_native_app.py","c3bac51775450ae20d00cbb0825d8f8115871f58"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),)
FIXED_ACTORS={"customer_subject":"product-test-customer","metadata_reviewer_actor":"product-test-independent-reviewer"}
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("product test native precursor HOLD")
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def digest(v):return sha256(v).hexdigest()
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def external(v):
    try:return type(v) is str and str(UUID(v))==v
    except Exception:return False
def actor(v):return type(v) is str and re.fullmatch(r"product-test-[a-z0-9-]{1,64}",v) is not None
def private_net(v):
    n=IPv4Network(v,strict=True);need(str(n)==v and 24<=n.prefixlen<=30 and any(n.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")));return n
def private_ip(v,n):
    ip=IPv4Address(v);need(str(ip)==v and ip in n and ip not in (n.network_address,n.broadcast_address));return ip
def activation_guard():
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_NATIVE_PRECURSOR_PINS))
    for name,want in REVIEWED_NATIVE_PRECURSOR_PINS:
        raw=(ROOT/name).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
@dataclass(frozen=True,slots=True,repr=False)
class SyntheticUser:
    external_sub:str
    username:str
    password:str
    otp:str
    def __post_init__(self):
        need(external(self.external_sub) and type(self.username) is str and re.fullmatch(r"product-test-(customer|reviewer)-[a-f0-9]{12}",self.username) is not None)
        need(type(self.password) is str and re.fullmatch(r"[A-Za-z0-9_-]{35,100}-Az1!",self.password) is not None and type(self.otp) is str and re.fullmatch(r"[a-f0-9]{40}",self.otp) is not None)
def compile_realm(*,customer,reviewer,customer_secret,reviewer_secret):
    need(type(customer) is type(reviewer) is SyntheticUser and customer.username.startswith("product-test-customer-") and reviewer.username.startswith("product-test-reviewer-"))
    need(all(type(s) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",s) is not None for s in (customer_secret,reviewer_secret)))
    need(len({customer.external_sub,reviewer.external_sub})==2 and len({customer.password,reviewer.password,customer.otp,reviewer.otp,customer_secret,reviewer_secret})==6)
    realm=json.loads((ROOT/BASE_REALM).read_text());need(realm["realm"]==REALM and realm["enabled"] is False and realm["users"]==[] and len(realm["clients"])==2)
    clients={x["clientId"]:x for x in realm["clients"]};need(set(clients)=={CUSTOMER_AUDIENCE,AUDIENCE})
    for aud,path,secret in ((CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,customer_secret),(AUDIENCE,CALLBACK,reviewer_secret)):
        c=clients[aud];need(c["enabled"] is False and "secret" not in c and c["redirectUris"]==[path] and c["attributes"]["pkce.code.challenge.method"]=="S256" and c["directAccessGrantsEnabled"] is False);c.update(enabled=True,secret=secret)
    realm["enabled"]=True
    def user(m):
        return {"id":m.external_sub,"username":m.username,"enabled":True,"emailVerified":True,"firstName":"Synthetic","lastName":"Product Test","email":m.username+"@example.invalid","requiredActions":[],"credentials":[{"type":"password","value":m.password,"temporary":False},{"type":"otp","userLabel":"Synthetic test authenticator","secretData":json.dumps({"value":m.otp}),"credentialData":json.dumps({"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})}]}
    realm["users"]=[user(customer),user(reviewer)]
    return canonical(realm)
FIELDS=frozenset(("purpose","parent_purpose","profile","issuer","customer_origin","review_origin","customer_audience","reviewer_audience","test_only","product_authority","tenant","actors","customer_external_sub","reviewer_external_sub","identity_db_cluster","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","realm_sha","db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha","expires_at"))
@dataclass(frozen=True,slots=True,repr=False)
class NativePrecursorApproval:
    raw:bytes
    digest:str
    def record(self):return json.loads(self.raw)
def parse_approval(raw,*,expected_sha,now):
    need(type(raw) is bytes and 0<len(raw)<=16384 and hex64(expected_sha) and digest(raw)==expected_sha)
    def pairs(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need((v["purpose"],v["parent_purpose"],v["profile"],v["issuer"],v["customer_origin"],v["review_origin"],v["customer_audience"],v["reviewer_audience"])==(PRECURSOR_PURPOSE,PARENT_PURPOSE,PROFILE,ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CUSTOMER_AUDIENCE,AUDIENCE))
    need(v["test_only"] is True and v["product_authority"] is False)
    need(actor(v["tenant"]) and type(v["actors"]) is dict and set(v["actors"])==ROLE_FIELDS and all(actor(x) for x in v["actors"].values()) and len(set(v["actors"].values())|{v["tenant"]})==len(ROLE_FIELDS)+1)
    need(all(v["actors"][k]==a for k,a in FIXED_ACTORS.items()) and external(v["customer_external_sub"]) and external(v["reviewer_external_sub"]) and v["customer_external_sub"]!=v["reviewer_external_sub"])
    need(type(v["identity_db_cluster"]) is str and re.fullmatch(r"[0-9]{19,20}",v["identity_db_cluster"]) is not None)
    db,ui=private_net(v["db_cidr"]),private_net(v["ui_cidr"]);need(not db.overlaps(ui))
    need(private_ip(v["db_ip"],db)!=private_ip(v["issuer_db_ip"],db) and private_ip(v["issuer_ui_ip"],ui)!=private_ip(v["app_ui_ip"],ui))
    need(all(hex64(v[k]) for k in ("realm_sha","db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha")) and len({v["db_ca_sha"],v["issuer_ca_sha"],v["ui_ca_sha"]})==3 and v["issuer_cert_sha"]!=v["ui_cert_sha"])
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+600)
    return NativePrecursorApproval(raw,expected_sha)
def protected_root_approval(fd,*,expected_sha,now):
    activation_guard();need(os.geteuid()==0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=16384)
    raw=os.pread(fd,16385,0);b=os.fstat(fd)
    ident=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(len(raw)==a.st_size and ident(a)==ident(b))
    return parse_approval(raw,expected_sha=expected_sha,now=now)
def issuer_projection(approval,realm):
    need(type(approval) is NativePrecursorApproval and type(realm) is bytes)
    v=approval.record();need(digest(realm)==v["realm_sha"])
    r=json.loads(realm);need(r["realm"]==REALM and r["enabled"] is True and {x["id"] for x in r["users"]}=={v["customer_external_sub"],v["reviewer_external_sub"]})
    return ("\n".join((PRECURSOR_PURPOSE,approval.digest,v["identity_db_cluster"],v["realm_sha"],v["db_ca_sha"],v["issuer_cert_sha"],v["issuer_ca_sha"],str(v["expires_at"]),"test-only"))+"\n").encode("ascii")

IDENTITY_DB_HOST="product-test-idp-db.smarton.invalid"
IDENTITY_DB_NAME="smarton_product_test_identity"
IDENTITY_DB_ROLE="smarton_product_test_idp"
IDENTITY_DB_ADMIN="smarton_product_test_ci_admin"
IDENTITY_DB_BOOTSTRAP_SQL="""DO $bootstrap$
DECLARE v text;
BEGIN
 v:=pg_read_file('/run/product-test-idp-db/identity-role-password',0,121);
 IF v !~ '^[A-Za-z0-9_-]{43,120}$' THEN RAISE EXCEPTION 'invalid synthetic identity password'; END IF;
 EXECUTE format('CREATE ROLE smarton_product_test_idp LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',v);
END;
$bootstrap$;
CREATE DATABASE smarton_product_test_identity OWNER smarton_product_test_idp;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE smarton_product_test_identity FROM PUBLIC;
GRANT CONNECT ON DATABASE smarton_product_test_identity TO smarton_product_test_idp;
"""
def identity_db_plan(*,issuer_db_ip,db_cidr):
    """Pure config for separate new synthetic identity cluster only."""
    ip=private_ip(issuer_db_ip,private_net(db_cidr))
    return {"host":IDENTITY_DB_HOST,"database":IDENTITY_DB_NAME,"role":IDENTITY_DB_ROLE,"local_admin":IDENTITY_DB_ADMIN,
      "bootstrap_sql":IDENTITY_DB_BOOTSTRAP_SQL,"pg_hba":"local all "+IDENTITY_DB_ADMIN+" peer map=product_test_identity\nlocal all all reject\nhostssl "+IDENTITY_DB_NAME+" "+IDENTITY_DB_ROLE+" "+str(ip)+"/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n",
      "pg_ident":"product_test_identity postgres "+IDENTITY_DB_ADMIN+"\n","test_only":True,"business_db":False}
