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
REVIEWED_SCRATCH_PINS=(("tests/deploy/current115_product_test_business_operator.py","0aa2e4a87f83c2b17266a58270b8413ec3be9b26"),
    ("tests/deploy/current115_product_test_business_identity_only.py","0399ed9bf964633fa6ffa182828d41ef6cc34742"),
    ("tests/deploy/current115_product_test_canonical_session_witness.py","824e10e0cecaab1a16917dfd2cddea3414fe9663"),
    ("tests/deploy/current115_product_test_canonical_customer_browser_child.py","f141590b0474c5d49cef5f0585a4dea3697777b4"),
    ("tests/deploy/current115_product_test_business_scratch_supervisor.py","1ec83200a3611ec2d75c78cbc35bebe1c32bac09"),
    ("tests/deploy/test_current115_product_test_business_scratch_source.py","c86d914c85534f3de3716d6f4e18ff0235025087"),
    ("docs/review/current115-product-test-customer-only-business-scratch-20261226.md","932f268e5371037be0817f60028bc892afd588df"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/entry.sh","b8f393f36089beaa20aae3c0fbc30a8d9c2a7ff8"),
    ("deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile","0f679153c3215109d83b3ab1652ea4c1efabe675"),
    ("deploy/smarton/customer-current115-product-canonical-test/Dockerfile","f1a5cab5a20f87fa8dd7b26217a3621a52d61e7b"),
    ("deploy/smarton/customer-current115-product-canonical-test/entry.py","dca7eec534ebcc73eb711dd13119612238796d33"),
    ("deploy/smarton/compose.customer-current115-product-test-canonical-customer.yaml","3c9930404b49d26896feddbf680ed124028cf08d"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_business_roles.py","59eb0895a81aa6e2f86ef9af6ad3fae873df216b"),
    ("internal/runtime/current115_product_test_canonical_customer.py","8e1bbea9461465469d68349fb89096001b51583c"),
    ("tests/deploy/current115_product_test_canonical_customer_browser.py","f713a472577099f015a3e2fdf10872a86a20dfa3"),
    ("tests/deploy/test_current115_product_test_canonical_customer_source.py","94391b043afb4c930ed8dee1e882137c50c682c6"),
    ("docs/review/current115-product-test-canonical-customer-binding-20261226.md","ab466fd7712b5e55880668e6bcf648109df8cff2"),
    ("tests/deploy/current115_product_test_active_scope_contract.py","bac1b09d292102a1b005691da79e749400975698"),
    ("tests/deploy/current115_product_test_intent.py","1412041f23c68feb99917da302dc5ca60dfa424e"),
    ("tests/deploy/current115_product_test_profile_compiler.py","51c831781446010b70c562c1ac820f3885eca264"),
    ("internal/runtime/current115_a01_metadata_review_intent.py","abb620301bee3044e024e0dc5c61aa3b6b0605a4"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("internal/auth/oidc_callback.py","4af75a78553654c50c4b11d95b148ca29dfc3660"),
    ("internal/auth/oidc_challenge.py","a78904b954b074e003d07fa2e1fc3798f63793cc"),
    ("internal/auth/session.py","b53c9eb44eaa599cbaa09bb0bee10a950baf2958"),
    ("internal/runtime/customer_strategy_request.py","86682b087fca45e2db0e5a7747a1faf06de63cd6"),
    ("internal/runtime/railway_mtls_customer.py","3d3c85d5947449f2e08ce7bd7d33113d4e4d2357"),
    ("internal/runtime/railway_customer_db_params.py","723e7117d069556be83e9c6bc099ac763894cc61"),
    ("internal/contracts/service.py","08cce87e8f005abb21d04cae9fb2b81cf8b1b02b"),
    ("tests/deploy/current115_product_test_native_scratch_operator.py","bc119264099374b76c74e23ccda98ef7c929b0ad"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_native_browser.py","306eebd632a55757dbd53131ac0957b52a425492"),
    ("tests/deploy/current115_native_reviewer_e2e_host.py","ce9ebc90b3075a9409ac936fb676cc7154e52631"),
    ("deploy/smarton/customer-current115-product-test-native-idp/entry.sh","30d3d94669efa8d5113868dece43534480ecd62a"),
    ("deploy/smarton/customer-current115-product-test-native-idp/Dockerfile","a52a33fb1931b7b1017c3611db0bad52110788c2"),
    ("deploy/smarton/customer-current115-product-test-native-idp/smarton-product-review-test-realm.json","7e792e688219fdb2d05da416b7c4db48e463c8f5"),
    ("tests/deploy/customer_prospective115_host_compose_ci.py","c0c939435354e711cdde74543ca5be6b4f8734bd"),
    ("tests/deploy/customer_current115_native_backup_restore_ci.py","189c432f576f47a851368f39d9fef0f9be94bc43"),
    ("deploy/smarton/compose.customer-prospective115-peer-review.yaml","3c1e4dfbbe9434b045e67db16575ca65451ac846"),
    ("Dockerfile.railway-customer-mtls","1007070e532dc8667d5940c3372169358f27add3"),
    ("deploy/smarton/requirements.customer.txt","5fe701f16fa7b8e4bd1370eb861caeaa4779af4e"),
    ("tests/deploy/test_current115_product_test_business_failure_diagnostic.py","6a0e5a40353fc4d14a55d45728b7398ae57fb6de"),
    ("docs/review/current115-product-test-customer-only-business-failure-diagnostic-20261226.md","eeafc55f9d968729cb0e00199d6908568402227b"),
    ("tests/deploy/current115_native_reviewer_browser_child.py","9822a86d0cd278950e1adbe41eb48dc5d4ff4e22"),
    ("tests/deploy/test_current115_product_test_customer_startup_diagnostic.py","d9b9939add3c22a2831a786ee58bf1ab7bda836b"),
    ("docs/review/current115-product-test-customer-startup-diagnostic-20261226.md","9ca1428fe65ab0afd50201048902a72a5ef02b24"),
    ("tests/deploy/current115_product_test_readiness_catalog.py","6fb2bf85c2f5b531012bfd8c3a9f28b278993ec3"),
    ("docs/review/current115-product-test-rpc-readiness-diagnostic-20261226.md","e05391b825ca4ff89ec40612d5fd5aa96e1f8b9a"),
    ("tests/deploy/test_current115_product_test_issuer_dn_compat.py","e64498d13cd59faf83ed41cb72cbdaf92246c37f"),
    ("docs/review/current115-product-test-issuer-dn-compat-20261226.md","c049fad5858b9cab7782068e3ffc9580a9648a82"),)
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
