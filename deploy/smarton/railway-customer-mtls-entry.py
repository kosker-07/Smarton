"""Customer-only package entry: materialize bounded approved secrets, then exec.
No live service is configured by building this image; the owner path is separate.
"""
import base64,json,os,ssl,stat,sys
from datetime import datetime,timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
ROOT=Path("/run/secrets");CA=ROOT/"smarton-db-ca.pem";ROLE_DIR=ROOT/"roles"
PREFIX="SMARTON_RAILWAY_DB_CLIENT_";EDGE="SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE"
CA_KEY="SMARTON_RAILWAY_DB_CA_B64"
KEY_GATE="SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE"
IDENTITY={"SMARTON_CUSTOMER_OIDC_POLICY_B64":"smarton-oidc-policy.json",
          "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":"smarton-oidc-client-secret",
          "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":"smarton-oidc-cookie-key",
          "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":"smarton-session-view-key"}

def decode_bounded(encoded,limit):
    if type(encoded) is not str or not 1<=len(encoded)<=4*((limit+2)//3):
        raise ValueError("credential bounds")
    b=base64.b64decode(encoded,validate=True)
    if not 1<=len(b)<=limit:raise ValueError("credential bounds")
    return b

def pem(encoded,kind):
    b=decode_bounded(encoded,24576)
    begin=b"-----BEGIN "+kind+b"-----";end=b"-----END "+kind+b"-----"
    if not b.startswith(begin+b"\n") or not b.rstrip().endswith(end) or b.count(begin)!=1 or b.count(end)!=1:raise ValueError("credential format")
    return b
def public_key(key):return key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)

def validate_pair(role,cert,key):
    c=x509.load_pem_x509_certificate(cert);k=serialization.load_pem_private_key(key,password=None)
    common=c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(c.subject)!=1 or len(common)!=1 or common[0].value!=role:raise ValueError('client role identity')
    if c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('client CA')
    eku=c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if set(eku)!={ExtendedKeyUsageOID.CLIENT_AUTH}:raise ValueError('client purpose')
    now=datetime.now(timezone.utc)
    if not c.not_valid_before_utc<=now<c.not_valid_after_utc:raise ValueError('client cert validity')
    if public_key(c.public_key())!=public_key(k.public_key()):raise ValueError('client key mismatch')
    return c.serial_number,public_key(c.public_key())

def protected_file(path,data):
    if path.exists() or path.is_symlink():
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o777!=0o400 or st.st_nlink!=1 or path.read_bytes()!=data:raise ValueError('existing credential file')
        return
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o400)
    with os.fdopen(fd,'wb') as f:f.write(data)


def _no_dupes(pairs):
    d=dict(pairs)
    if len(d)!=len(pairs):raise ValueError("duplicate identity policy")
    return d

def inventory(env,load_configuration,parse_conninfo):
    from internal.runtime.railway_mtls_customer import validate_environment
    if env.get(EDGE)!="1" or env.get("PORT","8080")!="8080" or any(k in env for k in ("LD_PRELOAD","LD_LIBRARY_PATH","PYTHONPATH","PYTHONHOME","PYTHONSTARTUP","SSL_CERT_FILE","SSL_CERT_DIR")):raise ValueError("edge gate")
    bootstrap={EDGE,CA_KEY,*IDENTITY}|{k for k in env if k.startswith(PREFIX)}
    if env.get(KEY_GATE) not in (None,"0","1"):raise ValueError("customer key route gate")
    config=validate_environment({k:v for k,v in env.items() if k not in bootstrap and k!=KEY_GATE},load_configuration,parse_conninfo)
    roles=tuple(sorted(config.connections))
    expected={PREFIX+r.upper()+"_"+kind for r in roles for kind in ("CERT_B64","KEY_B64")}
    if bootstrap!={EDGE,CA_KEY,*IDENTITY}|expected or not ({EDGE,CA_KEY,*IDENTITY}|expected).issubset(env):
        raise ValueError("customer secret inventory")
    ca=pem(env[CA_KEY],b"CERTIFICATE");ssl.create_default_context(cadata=ca.decode("ascii"))
    pairs={};serials=set();keys=set()
    for r in roles:
        c=pem(env[PREFIX+r.upper()+"_CERT_B64"],b"CERTIFICATE")
        k=pem(env[PREFIX+r.upper()+"_KEY_B64"],b"PRIVATE KEY")
        serial,pub=validate_pair(r,c,k)
        if serial in serials or pub in keys:raise ValueError("credential reuse")
        serials.add(serial);keys.add(pub);pairs[r]=(c,k)
    identity={name:decode_bounded(env[k],131072 if name.endswith(".json") else 1024 if name.endswith("secret") else 32)
              for k,name in IDENTITY.items()}
    policy=json.loads(identity["smarton-oidc-policy.json"].decode("utf-8"),object_pairs_hook=_no_dupes)
    if type(policy) is not dict or policy.get("provider_ref")!="smarton-customer" or "smarton-owner-idp" in str(policy.get("issuer","")).lower():
        raise ValueError("customer-only identity policy")
    secret=identity["smarton-oidc-client-secret"].decode("utf-8")
    if not secret or any(ord(c)<33 for c in secret):raise ValueError("client secret format")
    a=identity["smarton-oidc-cookie-key"];b=identity["smarton-session-view-key"]
    if len(a)!=32 or len(b)!=32 or a==b:raise ValueError("distinct identity keys")
    return ca,pairs,identity,bootstrap-{EDGE}

def directory(path):
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
        raise ValueError("private directory")

def materialize(root,ca,pairs,identity):
    directory(root)
    role_dir=root/"roles"
    if set(root.iterdir())-({root/"smarton-db-ca.pem",role_dir}|{root/n for n in identity}):
        raise ValueError("secret root inventory")
    if not role_dir.exists():role_dir.mkdir(mode=0o700)
    directory(role_dir)
    allowed={role_dir/(r+s) for r in pairs for s in (".crt",".key")}
    if set(role_dir.iterdir())-allowed:raise ValueError("role file inventory")
    protected_file(root/"smarton-db-ca.pem",ca)
    for role,(c,k) in pairs.items():
        protected_file(role_dir/(role+".crt"),c);protected_file(role_dir/(role+".key"),k)
    for name,value in identity.items():protected_file(root/name,value)

def main():
    # Railway permits a service-level UID override. Reject it before reading
    # credentials, even if an operator accidentally prepares root-owned files.
    if (os.getuid(),os.geteuid(),os.getgid(),os.getegid())!=(65534,65534,65534,65534):
        raise ValueError("customer runtime identity")
    sys.path.insert(0,'/app')
    from psycopg.conninfo import conninfo_to_dict
    from internal.runtime.launch import load_configuration
    ca,pairs,identity,remove=inventory(os.environ,load_configuration,conninfo_to_dict)
    materialize(ROOT,ca,pairs,identity)
    env=dict(os.environ)
    for k in remove:
        env.pop(k,None);os.environ.pop(k,None)
    argv=["/usr/bin/python3","-I","-c","import sys,runpy;sys.path.insert(0,'/app');runpy.run_module('internal.runtime.railway_customer_mtls_main',run_name='__main__')"]
    os.execve(argv[0],argv,env)
if __name__=="__main__":
    try:main()
    except Exception:
        print("SMARTon customer identity entry rejected",file=sys.stderr);sys.exit(1)
