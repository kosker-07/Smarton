"""Protected private native product-test scratch utilities, never current product.

Source activation is independently reviewed and default closed. Only a fresh
identity-only scratch cluster, two internal networks, closed native app and
generated synthetic realm are in scope. No business DB/role or provider.
"""
from pathlib import Path
from hashlib import sha1,sha256
from datetime import datetime,timedelta,timezone
from ipaddress import IPv4Network
from types import SimpleNamespace
import base64,json,os,re,stat,subprocess,time
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.runtime.current115_product_test_native_identity import need,canonical,digest
from current115_native_reviewer_e2e_host import inspect_resource,remove_labeled,private_subnets
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_SCRATCH_PINS=(("tests/deploy/current115_product_test_native_scratch_operator.py","bc119264099374b76c74e23ccda98ef7c929b0ad"),
    ("tests/deploy/current115_product_test_native_browser_child.py","fe4b4aa12eaba44b4a99c79f2ef08f6a51d7120f"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/test_current115_product_test_native_scratch_source.py","98cc2d61581aebcee15663a94d37aef6e54311ff"),
    ("docs/review/current115-product-native-precursor-supervisor-20261226.md","f6ec53f834840f9af25452d60a1ba746252a1910"),
    ("deploy/smarton/customer-current115-product-test-native-idp/smarton-product-review-test-realm.json","7e792e688219fdb2d05da416b7c4db48e463c8f5"),
    ("deploy/smarton/customer-current115-product-test-native-idp/Dockerfile","a52a33fb1931b7b1017c3611db0bad52110788c2"),
    ("deploy/smarton/customer-current115-product-test-native-idp/entry.sh","30d3d94669efa8d5113868dece43534480ecd62a"),
    ("deploy/smarton/customer-current115-product-test-native-app/Dockerfile","18092f8956c3bf6a49bf5e998f306c32f769582a"),
    ("deploy/smarton/customer-current115-product-test-native-app/entry.py","855adef4dad1b1684a8ea2c0fd3b235ff4071f69"),
    ("deploy/smarton/compose.customer-current115-product-native-precursor-review.yaml","855f3678637168815cde6478869a440eb9570215"),
    ("internal/runtime/current115_product_test_native_identity.py","4ec438937a1361834a6dcea9fb9ec858aca156d1"),
    ("internal/runtime/current115_product_test_native_app.py","c3bac51775450ae20d00cbb0825d8f8115871f58"),
    ("tests/deploy/current115_product_test_native_browser.py","306eebd632a55757dbd53131ac0957b52a425492"),
    ("tests/deploy/test_current115_product_test_native_precursor_source.py","ae91c1d448b77ac16705411eb5f29c03927bb754"),
    ("docs/review/current115-product-native-precursor-20261226.md","1a380be58fea3216930b9da1dd867e4dc5383ca8"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("Dockerfile.railway-customer-mtls","1007070e532dc8667d5940c3372169358f27add3"),
    ("deploy/smarton/requirements.customer.txt","5fe701f16fa7b8e4bd1370eb861caeaa4779af4e"),
    ("tests/deploy/current115_native_reviewer_e2e_host.py","ce9ebc90b3075a9409ac936fb676cc7154e52631"),
    ("tests/deploy/test_current115_product_native_precursor_diagnostics.py","0a17f67319f03c2a72af8cee0f7f4476fa379e54"),
    ("docs/review/current115-product-native-precursor-browser-diagnostic-20261226.md","cee4e2a48feb01230df65bcd835b0a321c2a735f"),
    ("tests/deploy/current115_native_reviewer_browser_child.py","9822a86d0cd278950e1adbe41eb48dc5d4ff4e22"),
    ("docs/review/current115-product-native-precursor-otp-contract-20261226.md","5ce28922edc8e4d1c5ac55da19a29a9b3f2e8c9f"),
    ("deploy/smarton/customer-metadata-reviewer-fixture-idp/smarton-metadata-reviewers-fixture-realm.json","069a2faa8eb66dd33d6fb19482c4dfac98ffc231"),
    ("tests/deploy/current115_native_metadata_reviewer_browser.py","2f74a3df6c33f7bc744f5c219aa0eed70d5e8a0b"),
    ("tests/deploy/test_current115_product_native_callback_diagnostics.py","cc4a27efc04840296199c0155979f60bcded92ad"),
    ("docs/review/current115-product-native-precursor-callback-diagnostics-20261226.md","7b1031ff658ae95fc759249f037784492a320440"),
    ("docs/review/current115-product-native-precursor-code-exchange-contract-20261226.md","6ffc6351861a4e4568e7416f5147358fefa9132e"),)
LABEL="smarton.scratch.product-native-precursor"
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
def root_guard():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_SCRATCH_PINS))
    for p,want in REVIEWED_SCRATCH_PINS:
        raw=(ROOT/p).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def cmd(*args,timeout=60):
    q=subprocess.run(args,capture_output=True,timeout=timeout);need(q.returncode==0);return q.stdout
def mkdir(p,mode=0o700,uid=0,gid=0):
    p.mkdir(mode=mode);os.chown(p,uid,gid);p.chmod(mode);return p
def write(p,raw,*,uid=0,gid=0,mode=0o400):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
        os.fchown(fd,uid,gid);os.fchmod(fd,mode)
    finally:os.close(fd)
def protected_read(path,limit=65536):
    p=Path(path);need(p.is_absolute() and p.resolve()==p and p.parent.is_dir())
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=limit)
        raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(len(raw)==a.st_size and ident(a)==ident(b));return raw
    finally:os.close(fd)
def mount(p,dst,ro=True):return "type=bind,source="+str(p)+",target="+dst+(",readonly" if ro else "")
def wait(probe,until):
    while time.time()<until:
        if probe():return
        time.sleep(.25)
    need(False)
def network_pairs():
    # Reuse exact typed Docker inventory/non-overlap validator only; no old fixture.
    db,ui=private_subnets(SimpleNamespace(cmd=cmd));need(not db.overlaps(ui));return db,ui
def owned(kind,name,label):
    item=inspect_resource(kind,name);need(item is not None)
    labels=item["Config"]["Labels"] if kind in ("image","container") else item["Labels"]
    need(labels.get(LABEL)==label);return item
def exact_network(name,identity,label,cidr,expected):
    n=owned("network",name,label);need(n["Id"]==identity and n["Internal"] is True and n["Driver"]=="bridge" and type(n["IPAM"]["Config"]) is list and len(n["IPAM"]["Config"])==1)
    ipam=n["IPAM"]["Config"][0];need(ipam["Subnet"]==cidr and ("Gateway" not in ipam or ipam["Gateway"]==str(IPv4Network(cidr).network_address+1)) and set(ipam)<={"Subnet","Gateway","IPRange","AuxiliaryAddresses"} and not ipam.get("IPRange") and not ipam.get("AuxiliaryAddresses"))
    actual={x["Name"]:x["IPv4Address"].split("/")[0] for x in (n.get("Containers") or {}).values()}
    need(actual==expected);return n
def no_ports(item):
    # Image may expose a declared internal port; no host publication at all.
    need(not item["HostConfig"].get("PortBindings") and not item["HostConfig"].get("PublishAllPorts") and not item["HostConfig"].get("Privileged") and all(v in (None,[]) for v in (item["NetworkSettings"].get("Ports") or {}).values()))
def cert_pair(root,name,hosts):
    """New synthetic CA and leaf, exact SANs. No external trust."""
    d=mkdir(root/name);now=datetime.now(timezone.utc);ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048);key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)]);subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,hosts[0])])
    basic=lambda ca:x509.BasicConstraints(ca=ca,path_length=0 if ca else None)
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1)).add_extension(basic(True),True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True).sign(ca_key,hashes.SHA256()))
    leaf=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1)).add_extension(basic(False),True).add_extension(x509.KeyUsage(True,False,True,False,False,False,False,False,False),True).add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(ca_key,hashes.SHA256()))
    for path,raw in ((d/"ca.pem",ca.public_bytes(serialization.Encoding.PEM)),(d/"server.pem",leaf.public_bytes(serialization.Encoding.PEM)),(d/"server.key",key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))):write(path,raw)
    return d/"ca.pem",d/"server.pem",d/"server.key"
def check_cert(ca_raw,leaf_raw,hosts):
    ca=x509.load_pem_x509_certificate(ca_raw);leaf=x509.load_pem_x509_certificate(leaf_raw);now=datetime.now(timezone.utc)
    need(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False and leaf.issuer==ca.subject and ca.not_valid_before_utc<=now<ca.not_valid_after_utc and leaf.not_valid_before_utc<=now<leaf.not_valid_after_utc)
    need(set(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))==set(hosts))
    ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
    return base64.b64encode(sha256(leaf.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
def cleanup_reserved(items,label):
    """Retire only named owned resources, attempt all even after failures."""
    failed=[]
    for kind,name in items:
        try:remove_labeled(cmd,kind,name,LABEL,label)
        except Exception:failed.append(kind)
    need(not failed)
