"""Fixed dormant fresh customer authentication listener and protected material loader.
No requester, role mutation, strategy, provider, or live production operation.
Actual exact independent host/profile must be separately reviewed. Gate closed.
"""
from dataclasses import asdict,dataclass
from http.server import HTTPServer
from hashlib import sha256
from pathlib import Path
from datetime import datetime,timezone
from urllib.parse import urlsplit
import base64,json,os,re,stat,ssl,time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key,load_pem_private_key
from cryptography.x509.oid import ExtendedKeyUsageOID
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,parse_native,parse_binding
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,parse_approval,canonical,digest
from internal.runtime.current115_product_test_profile import CUSTOMER_ORIGIN,REVIEW_ORIGIN
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,need,hexn
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import PostStartFreshCustomerApp,FreshCustomerCallbackMetadata,CURRENT,gate
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_exchange import AUTH,Reply

MOUNT=Path("/run/smarton-product-test-post-start-customer-app")
STATE=Path("/run/smarton-product-test-post-start-customer-state")
MANIFEST="app-material.json"
WITNESS="callback.json"
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_APP_MATERIAL_V1"
HOST_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_AUTH_HOST_FIXTURE_V1"
HOST_DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_FRESH_CUSTOMER_AUTH_HOST_FIXTURE_SIGNATURE_V1\0"
HOST_FIELDS=frozenset(("purpose","binding_sha","scratch_sha","phase1_commitment","original_deadline_us","fresh_identity_sha","native_policy_sha","material_sha","app_material_sha","peer_ip","peer_image_id","server_ca_sha","client_ca_sha","client_crl_sha","old_client_spki","root_public_sha","initial_hashes","initial_ident_sha","role_baseline_sha","catalogue_sha","expires_at","fixture_only","auth_only","execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized"))
FILES=frozenset(("historical-native.txt","historical-binding.json","historical-identity.json","phase1.json","fresh-identity.json","fresh-keys.json",
 "issuer-ca.pem","issuer-cert.pem","customer-ui-ca.pem","customer-ui-cert.pem","customer-ui-key.pem","customer-client-secret","cookie-key",
 "old-key-fingerprints.json","old-tls-fingerprints.json","fresh-tls-fingerprints.json"))
SCOPE_FILES=frozenset(("auth-scope.json","auth-scope.sig","auth-scope-public.key"))
MANIFEST_FIELDS=frozenset(("purpose","binding_sha","phase1_commitment","old_identity_approval_sha","old_native_policy_sha","old_public_until",
 "historical_capture_time","fresh_identity_approval_sha","fresh_native_policy_sha","expires_at","files"))

def _pairs(items):
    out={}
    for k,v in items:need(k not in out);out[k]=v
    return out

def _record(raw,fields):
    need(type(raw) is bytes and 0<len(raw)<=65536)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
    need(type(v) is dict and set(v)==fields and raw==canonical(v));return v

def _list(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
    need(type(v) is list and raw==canonical(v) and all(type(row) is list for row in v))
    return tuple(tuple(row) for row in v)

def verify_material_manifest(raw,*,expected_sha):
    """Pure exact manifest comparison, never independent authority."""
    need(hexn(expected_sha,64) and digest(raw)==expected_sha)
    m=_record(raw,MANIFEST_FIELDS);need(m["purpose"]==PURPOSE)
    need(all(hexn(m[k],64) for k in ("binding_sha","phase1_commitment","old_identity_approval_sha","old_native_policy_sha","fresh_identity_approval_sha","fresh_native_policy_sha")))
    need(all(type(m[k]) is int and m[k]>0 for k in ("historical_capture_time","old_public_until","expires_at")))
    need(m["historical_capture_time"]<m["old_public_until"] and m["historical_capture_time"]<m["expires_at"])
    need(type(m["files"]) is dict and set(m["files"])==FILES and all(hexn(x,64) for x in m["files"].values()))
    return m

def parse_app_material(raw,*,expected_sha,binding,phase1,identity,native_policy_sha,old_public_until,historical_capture_time,expires_at):
    """Compare a fixed manifest to independently supplied actual context only."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.execution_authorized is False and phase1.binding_sha==binding.digest)
    need(type(identity) is NativePrecursorApproval and hexn(native_policy_sha,64))
    need(type(old_public_until) is type(historical_capture_time) is type(expires_at) is int)
    m=verify_material_manifest(raw,expected_sha=expected_sha);b=binding.record()
    need((m["binding_sha"],m["phase1_commitment"],m["old_identity_approval_sha"],m["old_native_policy_sha"],m["old_public_until"],m["historical_capture_time"],m["fresh_identity_approval_sha"],m["fresh_native_policy_sha"],m["expires_at"])==
        (binding.digest,phase1.commitment,b["identity_approval_sha"],b["native_key_policy_sha"],old_public_until,historical_capture_time,identity.digest,native_policy_sha,expires_at))
    need(identity.digest!=b["identity_approval_sha"] and expires_at<=min(old_public_until,phase1.deadline_us//1000000,identity.record()["expires_at"]))
    return m

def verify_app_scope(raw,signature,public,*,expected_scope_sha,expected_public_sha,manifest_raw,now):
    """Signature/metadata equality, no actual independently observed authority."""
    need(type(signature) is bytes and len(signature)==64 and type(public) is bytes and len(public)==32)
    need(hexn(expected_scope_sha,64) and digest(raw)==expected_scope_sha and hexn(expected_public_sha,64) and digest(public)==expected_public_sha)
    v=_record(raw,HOST_FIELDS);need(v["purpose"]==HOST_PURPOSE and v["root_public_sha"]==expected_public_sha)
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,HOST_DOMAIN+raw)
    except Exception:raise ValueError("fresh auth scope signature HOLD") from None
    need(v["fixture_only"] is v["auth_only"] is True and all(v[k] is False for k in ("execution_authorized","requester_authorized","start_authorized","provider_authorized","production_authorized")))
    m=verify_material_manifest(manifest_raw,expected_sha=v["app_material_sha"])
    need((v["binding_sha"],v["phase1_commitment"],v["fresh_identity_sha"],v["native_policy_sha"],v["expires_at"])==(m["binding_sha"],m["phase1_commitment"],m["fresh_identity_approval_sha"],m["fresh_native_policy_sha"],m["expires_at"]))
    need(type(now) is int and type(v["original_deadline_us"]) is int and now<v["expires_at"]<=min(now+120,v["original_deadline_us"]//1000000,m["old_public_until"]))
    need(hexn(v["material_sha"],64) and hexn(v["scratch_sha"],64) and v["material_sha"]!=v["app_material_sha"])
    return v,m

def _identity(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _mount(path,readonly):
    need(type(readonly) is bool and path.resolve()==path)
    matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(path):matches.append(f[5].split(","))
    need(len(matches)==1 and ((matches[0].count("ro")==1 and "rw" not in matches[0]) if readonly else (matches[0].count("rw")==1 and "ro" not in matches[0])))

def _directory(path,*,uid,gid,mode):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(uid,gid,mode) and _identity(s)==_identity(path.lstat()))
        return fd,s
    except BaseException:os.close(fd);raise

def _read(fd,name,limit):
    need(name in FILES|SCOPE_FILES|{MANIFEST})
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
    try:
        a=os.fstat(f);n=os.stat(name,dir_fd=fd,follow_symlinks=False)
        need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and _identity(a)==_identity(n) and 0<a.st_size<=limit)
        raw=os.pread(f,limit+1,0);b=os.fstat(f);z=os.stat(name,dir_fd=fd,follow_symlinks=False)
        need(len(raw)==a.st_size and _identity(a)==_identity(b)==_identity(z));return raw
    finally:os.close(f)

def _inventory(fd,names):
    need(set(os.listdir(fd))==names)
    return {name:_identity(os.stat(name,dir_fd=fd,follow_symlinks=False)) for name in sorted(names)}

@dataclass(frozen=True)
class _MaterialSnapshot:
    directory:tuple
    files:tuple

def _snapshot(fd,first):
    names=FILES|SCOPE_FILES|{MANIFEST}
    need(_identity(first)==_identity(os.fstat(fd))==_identity(MOUNT.lstat()))
    return _MaterialSnapshot(_identity(first),tuple(_inventory(fd,names).items()))

def _read_material(*,scope_sha,public_sha):
    gate();need(os.geteuid()==os.getegid()==65534)
    _mount(MOUNT,True);fd,start=_directory(MOUNT,uid=0,gid=65534,mode=0o750)
    try:
        initial_snapshot=_snapshot(fd,start)
        scope_raw=_read(fd,"auth-scope.json",16384);sig=_read(fd,"auth-scope.sig",64);pub=_read(fd,"auth-scope-public.key",32);manifest=_read(fd,MANIFEST,16384)
        v,m=verify_app_scope(scope_raw,sig,pub,expected_scope_sha=scope_sha,expected_public_sha=public_sha,manifest_raw=manifest,now=int(time.time()))
        material={k:_read(fd,k,65536) for k in sorted(FILES)}
        need({k:digest(x) for k,x in material.items()}==m["files"])
        need(all(_read(fd,k,65536)==x for k,x in {"auth-scope.json":scope_raw,"auth-scope.sig":sig,"auth-scope-public.key":pub,MANIFEST:manifest}.items()))
        need(_snapshot(fd,start)==initial_snapshot)
        _mount(MOUNT,True)
        need(verify_app_scope(scope_raw,sig,pub,expected_scope_sha=scope_sha,expected_public_sha=public_sha,manifest_raw=manifest,now=int(time.time()))==(v,m))
        return v,m,material,initial_snapshot
    finally:os.close(fd)

def _tls_context(material,identity,fresh_fingerprints,snapshot):
    gate()
    r=identity.record();ca_raw=material["customer-ui-ca.pem"];leaf_raw=material["customer-ui-cert.pem"];key_raw=material["customer-ui-key.pem"]
    need((digest(ca_raw),digest(leaf_raw))==(r["ui_ca_sha"],r["ui_cert_sha"]))
    for name,filename in (("issuer_ca_sha","issuer-ca.pem"),("issuer_cert_sha","issuer-cert.pem"),("ui_ca_sha","customer-ui-ca.pem"),("ui_cert_sha","customer-ui-cert.pem")):
        cert=x509.load_pem_x509_certificate(material[filename]);spki=digest(cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        need((name,digest(material[filename]),spki) in fresh_fingerprints)
    ca=x509.load_pem_x509_certificate(ca_raw);leaf=x509.load_pem_x509_certificate(leaf_raw);key=load_pem_private_key(key_raw,password=None);now=datetime.now(timezone.utc)
    need(isinstance(ca.public_key(),RSAPublicKey) and isinstance(leaf.public_key(),RSAPublicKey) and leaf.issuer==ca.subject and ca.not_valid_before_utc<=now<ca.not_valid_after_utc and leaf.not_valid_before_utc<=now<leaf.not_valid_after_utc)
    need(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    need(set(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)=={ExtendedKeyUsageOID.SERVER_AUTH})
    san=list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    need(len(san)==2 and all(type(x) is x509.DNSName for x in san) and {x.value for x in san}=={urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname})
    ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,PKCS1v15(),leaf.signature_hash_algorithm)
    spki=lambda k:k.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    need(spki(leaf.public_key())==spki(key.public_key()))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    _mount(MOUNT,True);fd,first=_directory(MOUNT,uid=0,gid=65534,mode=0o750)
    try:
        need(type(snapshot) is _MaterialSnapshot and _snapshot(fd,first)==snapshot)
        expected=(leaf_raw,key_raw)
        need((_read(fd,"customer-ui-cert.pem",65536),_read(fd,"customer-ui-key.pem",65536))==expected)
        ctx.load_cert_chain(str(MOUNT/"customer-ui-cert.pem"),str(MOUNT/"customer-ui-key.pem"))
        need((_read(fd,"customer-ui-cert.pem",65536),_read(fd,"customer-ui-key.pem",65536))==expected)
        need(_snapshot(fd,first)==snapshot);_mount(MOUNT,True)
    finally:os.close(fd)
    return ctx

def load_protected_auth_only(*,scope_sha,public_sha):
    # Actual distinct host profile and independent current observation MUST
    # be established before this gate may ever be opened.
    gate()
    v,m,data,snapshot=_read_material(scope_sha=scope_sha,public_sha=public_sha)
    # Historical capture timestamp is signed by the separate host intent.
    # It reconstructs the exact old binding only as historical comparison,
    # never as current permission or a renewed old expiry.
    b=json.loads(data["historical-binding.json"].decode("ascii"),object_pairs_hook=_pairs)
    old_now=m["historical_capture_time"]
    native=parse_native(data["historical-native.txt"],expected_sha=b["native_approval_sha"],now=old_now)
    old=parse_approval(data["historical-identity.json"],expected_sha=m["old_identity_approval_sha"],now=old_now)
    binding=parse_binding(data["historical-binding.json"],expected_sha=m["binding_sha"],native=native,identity=old,
        expected_native_policy_sha=m["old_native_policy_sha"],expected_reviewer_policy_sha=b["product_identity_policy_sha"],expected_scratch_sha=v["scratch_sha"],now=old_now)
    phase=_record(data["phase1.json"],frozenset(("commitment","binding_sha","a01_job","deadline_us","execution_authorized")))
    need((phase["commitment"],phase["binding_sha"],phase["deadline_us"],phase["execution_authorized"])==(m["phase1_commitment"],binding.digest,v["original_deadline_us"],False))
    need(phase["execution_authorized"] is False and hexn(phase["a01_job"],48) and type(phase["deadline_us"]) is int)
    phase1=PhaseOne(phase["commitment"],phase["binding_sha"],phase["a01_job"],phase["deadline_us"])
    fresh=parse_approval(data["fresh-identity.json"],expected_sha=m["fresh_identity_approval_sha"],now=int(time.time()))
    need(parse_app_material(canonical(m),expected_sha=v["app_material_sha"],binding=binding,phase1=phase1,identity=fresh,native_policy_sha=m["fresh_native_policy_sha"],old_public_until=m["old_public_until"],historical_capture_time=m["historical_capture_time"],expires_at=m["expires_at"])==m)
    raw_keys=data["fresh-keys.json"];encoded=json.loads(raw_keys.decode("ascii"),object_pairs_hook=_pairs)
    need(type(encoded) is dict and 1<=len(encoded)<=4 and raw_keys==canonical(encoded))
    keys={}
    for k,val in encoded.items():
        der=base64.b64decode(val,validate=True);need(base64.b64encode(der).decode("ascii")==val);keys[k]=load_der_public_key(der)
    ctx=_tls_context(data,fresh,_list(data["fresh-tls-fingerprints.json"]),snapshot)
    app=PostStartFreshCustomerApp(binding=binding,phase1=phase1,identity=fresh,old_identity=old,native_policy_sha=m["fresh_native_policy_sha"],keys=keys,
        issuer_ca=data["issuer-ca.pem"],issuer_cert=data["issuer-cert.pem"],customer_client_secret=data["customer-client-secret"].decode("ascii"),cookie_key=data["cookie-key"],expected_material_sha=v["material_sha"],
        old_key_fingerprints=_list(data["old-key-fingerprints.json"]),old_tls_fingerprints=_list(data["old-tls-fingerprints.json"]),fresh_tls_fingerprints=_list(data["fresh-tls-fingerprints.json"]),old_public_until=m["old_public_until"],expires_at=m["expires_at"])
    return app,ctx,fresh.record()["app_ui_ip"],m["expires_at"]

def publish_callback(app):
    """Fixed local one-shot hash metadata only; not an independent witness."""
    gate();need(type(app) is PostStartFreshCustomerApp and os.geteuid()==os.getegid()==65534)
    actual=app.protected_callback_metadata();need(type(actual) is FreshCustomerCallbackMetadata and actual.execution_authorized is False)
    raw=canonical(asdict(actual));need(0<len(raw)<=8192)
    _mount(STATE,False);fd,start=_directory(STATE,uid=65534,gid=65534,mode=0o700)
    try:
        need(not os.listdir(fd));f=os.open(WITNESS,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=fd)
        try:need(os.write(f,raw)==len(raw));os.fsync(f)
        finally:os.close(f)
        os.fsync(fd);need(set(os.listdir(fd))=={WITNESS} and (os.fstat(fd).st_dev,os.fstat(fd).st_ino)==(start.st_dev,start.st_ino))
        f=os.open(WITNESS,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            a=os.fstat(f);need((a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(65534,65534,0o400,1) and os.pread(f,8193,0)==raw and _identity(a)==_identity(os.fstat(f))==_identity(os.stat(WITNESS,dir_fd=fd,follow_symlinks=False)))
        finally:os.close(f)
        need(STATE.resolve()==STATE and (STATE.lstat().st_dev,STATE.lstat().st_ino)==(start.st_dev,start.st_ino));return None
    finally:os.close(fd)

def _remaining_timeout(until):
    left=until-time.time()
    if left<=0:raise TimeoutError("fresh auth scope expired")
    return min(8,left)

class _BoundedTLSHTTPServer(HTTPServer):
    """Never wrap the listening socket; handshake each accepted peer within scope."""
    def __init__(self,address,handler,*,context,until):
        self._context=context;self._until=until
        super().__init__(address,handler)
    def get_request(self):
        raw,address=super().get_request();peer=None
        try:
            raw.settimeout(_remaining_timeout(self._until))
            peer=self._context.wrap_socket(raw,server_side=True,do_handshake_on_connect=False)
            peer.settimeout(_remaining_timeout(self._until));peer.do_handshake()
            peer.settimeout(_remaining_timeout(self._until));return peer,address
        except BaseException:
            try:
                if peer is not None:peer.close()
            finally:raw.close()
            raise

def serve_private(*,scope_sha,public_sha):
    gate()
    from http.server import BaseHTTPRequestHandler
    app,ctx,ip,until=load_protected_auth_only(scope_sha=scope_sha,public_sha=public_sha)
    failed_callback=False
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def setup(self):self.request.settimeout(_remaining_timeout(until));super().setup()
        def log_message(self,*args):pass
        def log_request(self,*args):pass
        def log_error(self,*args):pass
        def single(self,name):
            values=self.headers.get_all(name,[]);need(len(values)<=1);return values[0] if values else None
        def do_GET(self):
            nonlocal failed_callback
            claimed_callback=False
            try:
                self.request.settimeout(_remaining_timeout(until))
                need(not self.single("Transfer-Encoding") and self.single("Content-Length") in (None,"0") and not any(k.lower().startswith("x-forwarded-") or k.lower() in ("forwarded","authorization") for k in self.headers))
                reply=app.handle(host=self.single("Host"),scheme="https",method="GET",target=self.path,cookie_header=self.single("Cookie") or "",origin=self.single("Origin"),content_type=self.single("Content-Type"),body=b"")
                need(type(reply) is Reply)
                if reply.state=="FRESH_CUSTOMER_AUTHENTICATED":
                    claimed_callback=True;publish_callback(app);need(int(time.time())<until)
                if reply.location:need(reply.location==CURRENT or reply.location.startswith(AUTH+"?"))
                self.request.settimeout(_remaining_timeout(until));raw=reply.body.encode("utf-8");self.send_response(reply.status)
                for k,x in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(raw))),("Cache-Control","no-store"),("Referrer-Policy","same-origin"),("X-Content-Type-Options","nosniff"),("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'"),("X-SMARTON-PRODUCT-TEST-STATE",reply.state),("Connection","close")):self.send_header(k,x)
                if reply.location:self.send_header("Location",reply.location)
                for x in reply.cookies:self.send_header("Set-Cookie",x)
                self.end_headers();self.wfile.write(raw)
            except Exception:
                if claimed_callback:
                    failed_callback=True;app.retire()
            finally:self.close_connection=True
    server=None
    try:
        server=_BoundedTLSHTTPServer((ip,443),Handler,context=ctx,until=until)
        while not failed_callback and time.time()<until:
            server.timeout=min(1,max(.01,until-time.time()));server.handle_request()
    finally:
        try:
            if server is not None:server.server_close()
        finally:app.retire()
