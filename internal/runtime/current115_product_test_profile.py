"""Closed normal-product callback-test namespace and protected public profile.

No customer session, OIDC exchange, DB, grant, owner decision, action, receipt,
provider, allocation or transport is constructed or returned here. Test-only
policy cannot be promoted to the separately closed production profile.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import base64,json,os,re,stat,time
from cryptography.hazmat.primitives.serialization import load_der_public_key,Encoding,PublicFormat
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

PURPOSE="SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_V1"
PROFILE="current115-product-a01-metadata-test-v1"
AUDIENCE="smarton-product-metadata-review-test-v1"
ISSUER="https://identity.product-review.smarton.invalid/realms/smarton-product-review-test"
CUSTOMER_ORIGIN="https://customer.product-test.smarton.invalid"
REVIEW_ORIGIN="https://product-review.smarton.invalid"
CALLBACK=REVIEW_ORIGIN+"/review/oidc/callback"
INSTALLER="09208ea1df3c2ba0ad8792bb3b0e72e74b20c00e"
INSTALLER_TREE="e5c37349c0cb251977e2feaf560e21ae508090b8"
HOSTINGER_HOLD_TOPOLOGY="67ee602663703239d31e46dcb1154948c991bb6a"
ROOT=Path("/run/smarton-product-test")
ROLE_FIELDS=frozenset(("customer_subject","owner_actor","operator_actor","worker_actor","launch_reviewer_actor","configuration_reviewer_actor","metadata_reviewer_actor","broker_actor"))
FIELDS=frozenset(("purpose","profile","issuer","audience","customer_origin","review_origin","callback","installer","installer_tree","hostinger_hold_topology","tenant","external_sub","actors","kid","public_key_der","not_after","test_only","receipt_authorized","execution_authorized"))
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("closed product test profile HOLD")
def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
def _pairs(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out
def _label(v):
    return type(v) is str and re.fullmatch(r"product-test-[a-z0-9-]{1,64}",v) is not None
@dataclass(frozen=True,slots=True,repr=False)
class ProfileObservation:
    profile_sha256:str
    public_key_sha256:str
    profile_validated:bool=True
    execution_authorized:bool=False
    receipt_authorized:bool=False
    state:str="HOLD_PRODUCT_TEST_NO_AUTHORITY"

def inspect_profile(raw,*,expected_sha,now):
    need(type(raw) is bytes and 0<len(raw)<=8192 and type(expected_sha) is str and re.fullmatch(r"[a-f0-9]{64}",expected_sha) is not None and sha256(raw).hexdigest()==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need((v["purpose"],v["profile"],v["issuer"],v["audience"],v["customer_origin"],v["review_origin"],v["callback"],v["installer"],v["installer_tree"],v["hostinger_hold_topology"])==(PURPOSE,PROFILE,ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CALLBACK,INSTALLER,INSTALLER_TREE,HOSTINGER_HOLD_TOPOLOGY))
    need(v["test_only"] is True and v["receipt_authorized"] is v["execution_authorized"] is False)
    need(type(now) is int and type(v["not_after"]) is int and now<v["not_after"]<=now+600)
    need(_label(v["tenant"]) and _label(v["external_sub"]) and type(v["actors"]) is dict and set(v["actors"])==ROLE_FIELDS and all(_label(x) for x in v["actors"].values()))
    need(len(set(v["actors"].values())|{v["tenant"],v["external_sub"]})==len(ROLE_FIELDS)+2)
    need(type(v["kid"]) is str and re.fullmatch(r"product-test-[a-z0-9-]{1,64}",v["kid"]) is not None and type(v["public_key_der"]) is str and len(v["public_key_der"])<=2048)
    der=base64.b64decode(v["public_key_der"],validate=True);need(base64.b64encode(der).decode("ascii")==v["public_key_der"])
    key=load_der_public_key(der);need(isinstance(key,RSAPublicKey) and 2048<=key.key_size<=4096 and key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)==der)
    return ProfileObservation(expected_sha,sha256(der).hexdigest())

def read_protected_profile(expected_sha,*,now=None):
    # Package's sole file read: public test-only profile, never a credential.
    # Strict fixed mount, no arbitrary path; default entry does not call this.
    need(os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes")
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s=os.fstat(d);need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,os.getegid(),0o750))
        fd=os.open("profile.json",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
        try:
            a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=8192)
            raw=os.pread(fd,8193,0);z=os.fstat(fd)
            ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
            need(len(raw)==a.st_size and ident(a)==ident(z))
            return inspect_profile(raw,expected_sha=expected_sha,now=int(time.time()) if now is None else now)
        finally:os.close(fd)
    finally:os.close(d)
