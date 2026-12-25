#!/usr/bin/env python3
"""Actual disposable host root materializer + unchanged isolated image consumers.

No DB, HTTP listener, provider, real tenant or live deployment. The actual
image entrypoints are deliberately NOT started; their exact mount loaders and
TLS setup are exercised as a distinct startup-preflight proof.
"""
import base64
from contextlib import contextmanager
from datetime import datetime,timedelta,timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from deploy.smarton.customer_key_mount_review import (
    ADDRESS,FIXTURE,GATE,INVENTORY,PASSWORD_PREFIX,SUBJECT,TARGET,TENANT,VERSION,
    ReviewDenied,materialize_fixture,parse_fixture_bundle
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID

CHECKS=[]
def require(label,ok):
    if label in CHECKS or not ok:
        raise AssertionError(label)
    CHECKS.append(label)

def denied(label,call):
    try:
        call()
    except (ReviewDenied,OSError):
        require(label,True)
    else:
        raise AssertionError(label)

def cert_name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,value)])

class FixtureCA:
    def __init__(self,name):
        self.name=cert_name(name)
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.pem=self.cert(self.name,self.key,None)
    def cert(self,name,key,purpose,dns=None):
        now=datetime.now(timezone.utc)
        ca=purpose is None
        builder=(x509.CertificateBuilder().subject_name(name).issuer_name(self.name)
                 .public_key(key.public_key()).serial_number(x509.random_serial_number())
                 .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(hours=2))
                 .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),True)
                 .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                    key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,
                    crl_sign=ca,encipher_only=False,decipher_only=False),True))
        if purpose is not None:
            builder=builder.add_extension(x509.ExtendedKeyUsage([purpose]),False)
        if dns:
            builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]),False)
        return builder.sign(self.key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    def pair(self,name,purpose,dns=None):
        key=ec.generate_private_key(ec.SECP256R1())
        return self.cert(cert_name(name),key,purpose,dns),key.private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())

def pin(pem):
    return sha256(x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)).hexdigest()

def fixture_files():
    hop=FixtureCA("SMARTon synthetic mount hop authority")
    model_server_name="smarton-customer-key-enrollment.railway.internal"
    gw_cert,gw_key=hop.pair("customer-key-gateway",ExtendedKeyUsageOID.CLIENT_AUTH)
    srv,srv_key=hop.pair(model_server_name,ExtendedKeyUsageOID.SERVER_AUTH,model_server_name)
    db=FixtureCA("SMARTon synthetic mount db authority")
    dbcert,dbkey=db.pair("vault_writer",ExtendedKeyUsageOID.CLIENT_AUTH)
    raw=lambda value:json.dumps(value,sort_keys=True,separators=(",",":")).encode()
    gateway={
        "route.json":raw({"privateAddress":ADDRESS,"serverCertificateSha256":pin(srv)}),
        "gateway.pem":gw_cert,"gateway.key":gw_key,"server-ca.pem":hop.pem,
    }
    enrollment={
        "scope.json":raw({"tenant":TENANT,"subject":SUBJECT,"masterKeyVersion":VERSION,
                           "privateBind":ADDRESS,"gatewayCertificateSha256":pin(gw_cert)}),
        "db-password":PASSWORD_PREFIX+secrets.token_hex(24).encode(),
        "db-client.pem":dbcert,"db-client.key":dbkey,"db-ca.pem":db.pem,
        "gateway-ca.pem":hop.pem,"server.pem":srv,"server.key":srv_key,
        "master.key":secrets.token_bytes(32),"view.key":secrets.token_bytes(32),
    }
    return gateway,enrollment

def bundle(kind,files):
    return json.dumps({"version":1,"fixture":FIXTURE,"kind":kind,
                       "files":{n:base64.b64encode(v).decode("ascii") for n,v in files.items()}},
                      separators=(",",":")).encode()

@contextmanager
def temporary_env(key,value):
    old=os.environ.get(key)
    try:
        if value is None:os.environ.pop(key,None)
        else:os.environ[key]=value
        yield
    finally:
        if old is None:os.environ.pop(key,None)
        else:os.environ[key]=old

@contextmanager
def parent_dir(path,mode=0o700):
    path.mkdir(mode=mode)
    path.chmod(mode)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:yield fd
    finally:os.close(fd)

def inventory_exact(path,expected):
    st=path.lstat()
    if (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))!=(0,65534,0o750) or set(p.name for p in path.iterdir())!=set(expected):
        return False
    for name,value in expected.items():
        f=path/name;s=f.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))!=(0,65534,0o440) or f.read_bytes()!=value:return False
    return True

def docker(*args,wanted=True):
    r=subprocess.run(["docker",*args],capture_output=True,timeout=60,check=False)
    if (r.returncode==0)!=wanted:
        # No arbitrary child output or synthetic credential is emitted.
        raise AssertionError("unexpected isolated image command verdict")
    return r

PRELUDE=r'''
import os,stat,sys,ssl
from pathlib import Path
sys.path.insert(0,"/app")
assert (os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(65534,65534,65534,65534)
assert not any(name.startswith(("OPENAI_","DEEPSEEK_","HIGGSFIELD_","PG","POSTGRES_","DATABASE_")) for name in os.environ)
target=Path(sys.argv[1])
st=target.lstat()
assert (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,65534,0o750)
assert any(row.split()[4]==str(target) and "ro" in row.split()[5].split(",") for row in Path("/proc/self/mountinfo").read_text().splitlines())
assert set(os.listdir("/sys/class/net"))=={"lo"}
for item in target.iterdir():
    st=item.lstat()
    assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,65534,0o440)
try: (target/"forbidden-write").write_bytes(b"synthetic")
except OSError: pass
else: raise AssertionError("writable mount")
'''
GATEWAY_PROBE=PRELUDE+r'''
from internal.runtime.customer_key_gateway import load_key_gateway
assert not Path("/run/secrets/smarton-key-enrollment").exists()
gateway=load_key_gateway()
assert gateway.address=="172.30.199.17" and gateway.context.verify_mode==ssl.CERT_REQUIRED
assert gateway.context.check_hostname
print("GATEWAY_ACTUAL_LOADER_MTLS_CONTEXT_ONLY")
'''
ENROLLMENT_PROBE=PRELUDE+r'''
from internal.runtime.customer_key_enrollment import DIR, Scope, _read, _cert_serial
assert not Path("/run/smarton-key-gateway").exists()
scope=Scope.from_bytes(_read(DIR,"scope.json",4096))
assert (scope.tenant,scope.subject,scope.version,scope.bind)==("mount-fixture-tenant","mount-fixture-subject","mount-fixture-v1","172.30.199.17")
password=_read(DIR,"db-password",256)
assert password.startswith(b"review-fixture-") and len(password)>32
master=_read(DIR,"master.key",32);view=_read(DIR,"view.key",32)
assert len(master)==len(view)==32 and master!=view
assert _cert_serial(_read(DIR,"db-client.pem",65536),_read(DIR,"db-client.key",65536))>0
for name in ("db-ca.pem","gateway-ca.pem","server.pem","server.key"):_read(DIR,name,65536)
db=ssl.create_default_context(cafile=str(DIR/"db-ca.pem"))
db.load_cert_chain(str(DIR/"db-client.pem"),str(DIR/"db-client.key"))
assert db.check_hostname and db.verify_mode==ssl.CERT_REQUIRED
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version=ssl.TLSVersion.TLSv1_2
tls.verify_mode=ssl.CERT_REQUIRED;tls.load_verify_locations(cafile=str(DIR/"gateway-ca.pem"));tls.load_cert_chain(str(DIR/"server.pem"),str(DIR/"server.key"))
print("ENROLLMENT_ACTUAL_FILE_LOADER_MTLS_CONTEXT_ONLY")
'''

def consumer(image,kind,source,valid=True):
    program=GATEWAY_PROBE if kind=="gateway" else ENROLLMENT_PROBE
    # No regular image entrypoint or DB is started. Default nonroot USER from
    # the unchanged image, only the exact consumer mount is present.
    return docker("run","--rm","--pull=never","--network","none","--read-only",
                  "--cap-drop","ALL","--security-opt","no-new-privileges",
                  "--mount","type=bind,src="+str(source)+",target="+TARGET[kind]+",readonly",
                  "--entrypoint","/usr/local/bin/python3",image,"-I","-B","-c",program,TARGET[kind],
                  wanted=valid)

def main(app_image,key_image):
    if (os.getuid(),os.geteuid())!=(0,0) or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get(GATE)!=FIXTURE:
        raise RuntimeError("disposable root CI only")
    gateway,enrollment=fixture_files()
    g=bundle("gateway",gateway);k=bundle("enrollment",enrollment)
    with tempfile.TemporaryDirectory(prefix="smarton-key-mount-root-fixture-") as td:
        root=Path(td)
        with parent_dir(root/"protected") as fd:
            require("fixture_exact_gateway_inventory",parse_fixture_bundle("gateway",g)==gateway)
            require("fixture_exact_enrollment_inventory",parse_fixture_bundle("enrollment",k)==enrollment)
            denied("fixture_cross_role_bundle_denied",lambda:materialize_fixture("gateway",fd,k))
            denied("fixture_missing_gateway_file_denied",lambda:materialize_fixture("gateway",fd,bundle("gateway",{n:v for n,v in gateway.items() if n!="route.json"})))
            denied("fixture_extra_vault_file_in_gateway_denied",lambda:materialize_fixture("gateway",fd,bundle("gateway",{**gateway,"master.key":enrollment["master.key"]})))
            denied("fixture_duplicate_json_key_denied",lambda:materialize_fixture("gateway",fd,g.replace(b'"version":1',b'"version":1,"version":1')))
            denied("fixture_noncanonical_base64_denied",lambda:materialize_fixture("gateway",fd,g.replace(base64.b64encode(gateway["route.json"]),b"###")))
            changed=dict(enrollment);scope=json.loads(changed["scope.json"]);scope["tenant"]="not-fixture-tenant";changed["scope.json"]=json.dumps(scope).encode()
            denied("fixture_real_scope_denied",lambda:materialize_fixture("enrollment",fd,bundle("enrollment",changed)))
            changed=dict(enrollment);changed["view.key"]=changed["master.key"]
            denied("fixture_reused_master_view_denied",lambda:materialize_fixture("enrollment",fd,bundle("enrollment",changed)))
            changed=dict(enrollment);changed["db-password"]=b"x"*64
            denied("fixture_unrecognized_password_denied",lambda:materialize_fixture("enrollment",fd,bundle("enrollment",changed)))
            with temporary_env(GATE,None):
                denied("fixture_disabled_gate_denied",lambda:materialize_fixture("gateway",fd,g))
            with temporary_env("OPENAI_API_KEY","synthetic-never-output"):
                denied("fixture_ambient_provider_denied",lambda:materialize_fixture("gateway",fd,g))
            pid=os.fork()
            if pid==0:
                try:
                    os.setgroups([]);os.setgid(65534);os.setuid(65534)
                    materialize_fixture("gateway",fd,g)
                except ReviewDenied:os._exit(0)
                except BaseException:os._exit(2)
                os._exit(3)
            _,status=os.waitpid(pid,0)
            require("fixture_actual_nonroot_supervisor_denied",os.WIFEXITED(status) and os.WEXITSTATUS(status)==0)
            require("fixture_all_invalid_before_write",os.listdir(fd)==[])
            require("fixture_materializer_gateway_receipt",materialize_fixture("gateway",fd,g)=={"fixture":True,"kind":"gateway","files":4,"activationAuthorized":False})
            require("fixture_materializer_enrollment_receipt",materialize_fixture("enrollment",fd,k)=={"fixture":True,"kind":"enrollment","files":10,"activationAuthorized":False})
            denied("fixture_no_existing_mount_overwrite",lambda:materialize_fixture("gateway",fd,g))
            require("fixture_root_gateway_exact_permissions",inventory_exact(root/"protected"/"gateway",gateway))
            require("fixture_root_enrollment_exact_permissions",inventory_exact(root/"protected"/"enrollment",enrollment))
            require("fixture_independent_cross_peer_pins",
                    json.loads(gateway["route.json"])["serverCertificateSha256"]==pin(enrollment["server.pem"])
                    and json.loads(enrollment["scope.json"])["gatewayCertificateSha256"]==pin(gateway["gateway.pem"]))
        with parent_dir(root/"bad-parent",0o755) as fd:
            denied("fixture_insecure_parent_rejected",lambda:materialize_fixture("gateway",fd,g))
        with parent_dir(root/"alias-parent") as fd:
            (root/"alias-parent"/"gateway").symlink_to(root/"protected"/"gateway",target_is_directory=True)
            denied("fixture_symlinked_mount_rejected",lambda:materialize_fixture("gateway",fd,g))
            require("fixture_symlink_target_unmodified",inventory_exact(root/"protected"/"gateway",gateway))
        for image,label in ((app_image,"gateway"),(key_image,"enrollment")):
            require("actual_image_default_nonroot_"+label,docker("image","inspect","--format","{{.Config.User}}",image).stdout.strip()==b"65534:65534")
        got=consumer(app_image,"gateway",root/"protected"/"gateway")
        require("actual_unchanged_gateway_consumer_mount_and_tls",got.stdout.strip()==b"GATEWAY_ACTUAL_LOADER_MTLS_CONTEXT_ONLY")
        got=consumer(key_image,"enrollment",root/"protected"/"enrollment")
        require("actual_unchanged_enrollment_consumer_mount_and_tls",got.stdout.strip()==b"ENROLLMENT_ACTUAL_FILE_LOADER_MTLS_CONTEXT_ONLY")
        consumer(app_image,"gateway",root/"protected"/"enrollment",False)
        require("actual_gateway_other_service_mount_denied",True)
        consumer(key_image,"enrollment",root/"protected"/"gateway",False)
        require("actual_enrollment_other_service_mount_denied",True)
    print(json.dumps({"scope":"root fixture materialization + unchanged nonroot image consumer-file preflight",
                      "checks":CHECKS,"passed":len(CHECKS),"failed":0,
                      "actualConsumerImages":2,"actualProductEntrypointStartup":False,
                      "realCredentials":False,"realCustomer":False,"providerCalls":0,
                      "managedRailwayMountVerified":False,"activationAuthorized":False},sort_keys=True))

if __name__=="__main__":
    try:main(*sys.argv[1:])
    except Exception:
        print("isolated customer key materialization fixture rejected",file=sys.stderr)
        raise
