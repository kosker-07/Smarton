"""Separate genuine canonical customer request test composition: default HOLD.
Uses existing durable PG challenge/session/request RPCs, not local precursor
rows or old reviewer-only receipts. No owner/START/manifest/hold/claim/receipt,
provider or production authority. Exact one explicit server-approved request.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit,parse_qs,urlencode
from http.client import HTTPSConnection
import base64,errno,json,os,re,secrets,socket,sqlite3,ssl,stat,time
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from internal.auth.oidc_callback import AuthorizationCoordinator,ExchangeRequest,ExchangeResult,CallbackResult,_COOKIE
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_identity import SubjectBinding
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.contracts.service import Context,Response
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,CUSTOMER_ORIGIN
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,need,canonical,digest
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,ROLES,gate
from internal.runtime.current115_product_test_business_roles import role_factories,role_start_stage,ROLE_START_STAGES,role_session_diagnostic,reset_role_session_diagnostic

APP_START_STAGES=frozenset(("entry_arity","application_gate","application_mount","application_directory","native_approval","identity_approval","canonical_binding","public_keys","ui_certificate","request_marker_and_app","app_guard","app_identity","app_key_policy","role_factories","session_authority","rpc_readiness","code_exchange","authorization_coordinator","ui_tls","listener_bind","listener_tls","serve"))|ROLE_START_STAGES
APP_START_ERRORS=frozenset(("guard_hold","os_error","value_error","type_error","import_error","other"))
APP_START_ERRNOS=frozenset(("not_os_error","EACCES","EPERM","ENOENT","EINVAL","EADDRNOTAVAIL","EADDRINUSE","ECONNREFUSED","ETIMEDOUT","other"))
_start_stage="entry_arity"
def _trace_start(stage):
    global _start_stage
    if stage in APP_START_STAGES:_start_stage=stage
_readiness={"challenge":"uncalled","request":"uncalled"}
def _readiness_result(challenge,request):
    """Same two actual calls and exact True identity; retain short circuit."""
    global _readiness
    _readiness={"challenge":"raised","request":"uncalled"}
    reset_role_session_diagnostic()
    first=challenge.ready()
    _readiness["challenge"]="true" if first is True else "false"
    if first is not True:return False
    _readiness["request"]="raised"
    reset_role_session_diagnostic()
    second=request.ready()
    _readiness["request"]="true" if second is True else "false"
    return second is True
def startup_failure(exc):
    from internal.runtime.current115_product_test_native_identity import Hold
    stage=role_start_stage() if _start_stage=="role_factories" else _start_stage
    category="guard_hold" if isinstance(exc,Hold) else "os_error" if isinstance(exc,OSError) else "value_error" if isinstance(exc,ValueError) else "type_error" if isinstance(exc,TypeError) else "import_error" if isinstance(exc,ImportError) else "other"
    err=errno.errorcode.get(exc.errno,"other") if isinstance(exc,OSError) else "not_os_error"
    return (stage,category,err if err in APP_START_ERRNOS else "other")
def startup_hold_line(exc):
    stage,category,err=startup_failure(exc)
    result={"stage":stage,"category":category,"errno":err}
    if stage=="rpc_readiness":result.update(readiness=dict(_readiness),role_session=role_session_diagnostic())
    return "PRODUCT_TEST_CUSTOMER_APP_START_HOLD "+json.dumps(result,sort_keys=True,separators=(",",":"))
AUTH=ISSUER+"/protocol/openid-connect/auth"
TOKEN_PATH=urlsplit(ISSUER).path+"/protocol/openid-connect/token"
FORM="/request/strategy";STATUS="/request/status"
BIND="__Host-product-test-canonical-bind";SESSION="__Host-product-test-canonical-session"
def token():return secrets.token_urlsafe(32)
def opaque(x):return type(x) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",x) is not None
def sha(x):return digest(x.encode("ascii"))
def cookie(k,v,age):return k+"="+v+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+str(age)
def cookies(raw):
    if not raw:return {}
    need(type(raw) is str and len(raw)<=4096);out={}
    for term in raw.split(";"):
        k,sep,v=term.strip().partition("=");need(sep=="=" and k in (BIND,SESSION,_COOKIE) and k not in out)
        need((k==_COOKIE and re.fullmatch(r"[A-Za-z0-9_-]{1,1024}",v) is not None) or (k!=_COOKIE and opaque(v)));out[k]=v
    return out
def fields(raw,required,limit):
    need(type(raw) is str and 0<len(raw)<=limit)
    p=parse_qs(raw,strict_parsing=True,keep_blank_values=True,max_num_fields=len(required),encoding="ascii",errors="strict")
    need(set(p)==set(required) and all(len(v)==1 for v in p.values()));return {k:v[0] for k,v in p.items()}
@dataclass(frozen=True,slots=True,repr=False)
class Reply:
    status:int
    state:str
    body:str=""
    location:str|None=None
    cookies:tuple=()

class OneShotRequest:
    """Local anti-retry marker only; PG session/request remains authoritative.
    Commit CLAIMED before calling canonical ask; ambiguous outcome never retries.
    """
    def __init__(self,path,*,clock=time.time):
        p=Path(path);s=p.parent.lstat();need(p.is_absolute() and p.parent.resolve()==p.parent and stat.S_ISDIR(s.st_mode) and (s.st_uid,stat.S_IMODE(s.st_mode))==(os.geteuid(),0o700))
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);a=os.fstat(fd);os.close(fd);self._id=(a.st_dev,a.st_ino);self._p=p;self._clock=clock
        c=self._db()
        try:c.execute("""CREATE TABLE request_gate(singleton INTEGER PRIMARY KEY CHECK(singleton=1),state_sha TEXT NOT NULL,csrf_sha TEXT NOT NULL,session_sha TEXT NOT NULL,request_key_sha TEXT NOT NULL,expires_at INTEGER NOT NULL,phase TEXT NOT NULL CHECK(phase IN ('OPEN','CLAIMED','QUEUED')))""")
        finally:c.close()
    def _db(self):
        s=self._p.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode),s.st_nlink)==(*self._id,os.geteuid(),0o600,1))
        c=sqlite3.connect(self._p.as_uri()+"?mode=rw",uri=True,timeout=3,isolation_level="IMMEDIATE")
        c.execute("PRAGMA journal_mode=DELETE");c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA trusted_schema=OFF");c.execute("PRAGMA secure_delete=ON");return c
    def open(self,session,key,until):
        need(opaque(session) and re.fullmatch(r"[a-f0-9]{48}",key) is not None and int(self._clock())<until)
        state,csrf=token(),token();c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                c.execute("INSERT INTO request_gate VALUES(1,?,?,?,?,?,'OPEN')",(sha(state),sha(csrf),sha(session),sha(key),until))
        finally:c.close()
        return state,csrf
    def claim(self,session,key,state,csrf):
        need(all(opaque(x) for x in (session,state,csrf)) and re.fullmatch(r"[a-f0-9]{48}",key) is not None)
        c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                n=c.execute("UPDATE request_gate SET phase='CLAIMED' WHERE singleton=1 AND phase='OPEN' AND state_sha=? AND csrf_sha=? AND session_sha=? AND request_key_sha=? AND expires_at>?",(sha(state),sha(csrf),sha(session),sha(key),int(self._clock()))).rowcount
                need(n==1)
        finally:c.close()
    def queued(self,session,key):
        c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                need(c.execute("UPDATE request_gate SET phase='QUEUED' WHERE singleton=1 AND phase='CLAIMED' AND session_sha=? AND request_key_sha=?",(sha(session),sha(key))).rowcount==1)
        finally:c.close()

class CustomerCodeExchange:
    """One fixed private synthetic issuer endpoint; customer client only.
    No reviewer secret in customer process, no external URL/credentials/route.
    """
    def __init__(self,identity,*,native_policy_sha,ca_pem,cert_pem,client_secret):
        gate();need(type(identity) is NativePrecursorApproval and type(native_policy_sha) is str and re.fullmatch(r"[a-f0-9]{64}",native_policy_sha) is not None)
        v=identity.record();need(digest(ca_pem)==v["issuer_ca_sha"] and digest(cert_pem)==v["issuer_cert_sha"] and type(client_secret) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",client_secret) is not None)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_verify_locations(cadata=ca_pem.decode("ascii"));need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
        self._ctx=ctx;self._ip=v["issuer_ui_ip"];self._cert=digest(x509.load_pem_x509_certificate(cert_pem).public_bytes(Encoding.DER));self._secret=client_secret
        self.provider_ref="product-test-customer-"+native_policy_sha[:32]
    def __call__(self,request):
        need(type(request) is ExchangeRequest and request.provider_ref==self.provider_ref and request.redirect_uri==CUSTOMER_CALLBACK and type(request.code) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",request.code) is not None and opaque(request.pkce_verifier))
        owner=self
        class Fixed(HTTPSConnection):
            def connect(self):
                s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(5)
                try:
                    s.connect((owner._ip,443));self.sock=owner._ctx.wrap_socket(s,server_hostname=urlsplit(ISSUER).hostname);need(digest(self.sock.getpeercert(binary_form=True))==owner._cert)
                except BaseException:
                    if self.sock:self.sock.close()
                    s.close();raise
        c=Fixed(urlsplit(ISSUER).hostname,443,context=self._ctx,timeout=5)
        try:
            body=urlencode(dict(grant_type="authorization_code",code=request.code,client_id=CUSTOMER_AUDIENCE,client_secret=self._secret,redirect_uri=CUSTOMER_CALLBACK,code_verifier=request.pkce_verifier)).encode("ascii")
            c.request("POST",TOKEN_PATH,body=body,headers={"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded","Cache-Control":"no-store","Connection":"close"})
            r=c.getresponse();need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip().lower()=="application/json")
            raw=r.read(65537);need(0<len(raw)<=65536)
            def unique(items):
                o={}
                for k,v in items:need(k not in o);o[k]=v
                return o
            d=json.loads(raw.decode("utf-8"),object_pairs_hook=unique);need(type(d) is dict and type(d.get("id_token")) is str and 0<len(d["id_token"])<=16384 and type(d.get("token_type")) is str and d["token_type"].lower()=="bearer")
            return ExchangeResult(d["id_token"])
        finally:c.close()

class CanonicalCustomerRequestApp:
    """New test-only HTTP wrapper, not production customer ORIGINS widening."""
    def __init__(self,binding,identity,*,keys,issuer_ca,issuer_cert,customer_client_secret,cookie_key,expected_role_material_sha,request_gate):
        _trace_start("app_guard")
        gate();need(type(binding) is ProductTestCanonicalBinding and type(identity) is NativePrecursorApproval and type(request_gate) is OneShotRequest and type(cookie_key) is bytes and len(cookie_key)==32)
        _trace_start("app_identity")
        v=binding.record();i=identity.record();need(identity.digest==v["identity_approval_sha"] and (v["tenant"],v["actors"],v["customer_external_sub"],v["reviewer_external_sub"])==(i["tenant"],i["actors"],i["customer_external_sub"],i["reviewer_external_sub"]))
        need(type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(x,RSAPublicKey) and x.key_size>=2048 for k,x in keys.items()))
        _trace_start("app_key_policy")
        policy={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[i["customer_external_sub"],i["reviewer_external_sub"]],"public":{k:digest(x.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,x in keys.items()}}
        need(digest(canonical(policy))==v["native_key_policy_sha"] and int(time.time())<v["expires_at"])
        _trace_start("role_factories")
        factory=role_factories(binding,expected_material_sha=expected_role_material_sha)
        _trace_start("session_authority")
        self._authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
        challenge=PostgresAuthorizationChallenges(factory("oidc_challenge_runtime"),expected_database="smarton")
        self._request=CustomerStrategyRequest(factory("customer_strategy_requester"),expected_database="smarton")
        _trace_start("rpc_readiness")
        need(_readiness_result(challenge,self._request))
        self._v=v;self._request_gate=request_gate
        _trace_start("code_exchange")
        exchange=CustomerCodeExchange(identity,native_policy_sha=v["native_key_policy_sha"],ca_pem=issuer_ca,cert_pem=issuer_cert,client_secret=customer_client_secret)
        def issue(verified,ttl):
            need(type(verified) is VerifiedIdentity and (verified.tenant,verified.subject,verified.mfa)==(v["tenant"],v["actors"]["customer_subject"],True))
            remaining=v["expires_at"]-int(time.time());need(remaining>0);return self._authority.issue(verified,min(ttl,remaining))
        _trace_start("authorization_coordinator")
        self._coordinator=AuthorizationCoordinator(challenge,cookie_key=cookie_key,origin=CUSTOMER_ORIGIN,callback_path=urlsplit(CUSTOMER_CALLBACK).path,provider_ref=exchange.provider_ref,issuer=ISSUER,audience=CUSTOMER_AUDIENCE,keys=keys,bindings={v["customer_external_sub"]:SubjectBinding(v["tenant"],v["actors"]["customer_subject"])},mfa_acr={"2"},exchange=exchange,issue_session=issue,challenge_ttl=min(120,v["expires_at"]-int(time.time())),session_ttl=120,max_auth_age=300,max_token_age=300)
    def current(self,value):
        if not opaque(value) or int(time.time())>=self._v["expires_at"]:return None
        identity=self._authority.verify(value)
        if type(identity) is not Context or (identity.tenant,identity.subject,identity.mfa)!=(self._v["tenant"],self._v["actors"]["customer_subject"],True) or type(identity.can_submit) is not bool:return None
        return identity
    def handle(self,*,host,scheme,method,target,cookie_header="",origin=None,content_type=None,body=b""):
        claimed=False
        try:
            need(host==urlsplit(CUSTOMER_ORIGIN).hostname and scheme=="https" and int(time.time())<self._v["expires_at"])
            need(type(target) is str and target.startswith("/") and len(target)<=4096 and all(33<=ord(x)<127 for x in target))
            u=urlsplit(target);need(not u.scheme and not u.netloc and not u.fragment);c=cookies(cookie_header);session=c.get(SESSION)
            if u.path=="/login" and method=="GET" and not u.query and not body:
                need(session is None);binding=token()
                start=self._coordinator.begin(browser_binding=binding,request_origin=CUSTOMER_ORIGIN);need(start is not None and start.redirect_uri==CUSTOMER_CALLBACK)
                location=AUTH+"?"+urlencode(dict(client_id=CUSTOMER_AUDIENCE,response_type="code",scope="openid",redirect_uri=CUSTOMER_CALLBACK,state=start.state,nonce=start.nonce,code_challenge=start.code_challenge,code_challenge_method="S256",acr_values="2",prompt="login",max_age="0"))
                return Reply(303,"NATIVE_LOGIN_REQUIRED",location=location,cookies=(cookie(BIND,binding,min(120,self._v["expires_at"]-int(time.time()))),start.set_cookie))
            if u.path==urlsplit(CUSTOMER_CALLBACK).path and method=="GET" and not body:
                need(session is None)
                try:q=fields(u.query,("code","state","iss","session_state"),4096)
                except Exception:q=fields(u.query,("code","state","iss"),4096)
                need(q["iss"]==ISSUER)
                result=self._coordinator.callback(browser_binding=c.get(BIND),request_origin=CUSTOMER_ORIGIN,cookie_value=c.get(_COOKIE),state=q["state"],code=q["code"])
                need(type(result) is CallbackResult and opaque(result.session_token) and self.current(result.session_token) is not None)
                return Reply(303,"CANONICAL_CUSTOMER_AUTHENTICATED",location=FORM,cookies=(cookie(SESSION,result.session_token,min(120,self._v["expires_at"]-int(time.time()))),cookie(BIND,"",0),result.clear_cookie))
            if u.path==FORM and method=="GET" and not u.query and not body:
                need(self.current(session) is not None);state,csrf=self._request_gate.open(session,self._v["request_key"],self._v["expires_at"])
                return Reply(200,"EXPLICIT_CANONICAL_REQUEST_REQUIRED",'<h1>Request a synthetic strategy draft — no execution authority</h1><form method="POST" action="'+FORM+'"><input type="hidden" name="state_token" value="'+state+'"><input type="hidden" name="csrf_token" value="'+csrf+'"><button name="choice" value="REQUEST_STRATEGY">Request strategy draft</button></form>')
            if u.path==FORM and method=="POST" and not u.query:
                context=self.current(session);need(origin==CUSTOMER_ORIGIN and content_type=="application/x-www-form-urlencoded" and context is not None and type(body) is bytes)
                q=fields(body.decode("ascii"),("state_token","csrf_token","choice"),2048);need(q["choice"]=="REQUEST_STRATEGY")
                key=self._v["request_key"];self._request_gate.claim(session,key,q["state_token"],q["csrf_token"]);claimed=True
                result=self._request.ask(_digest(session),key)
                need(type(result) is Response and result.status==202 and result.body=={"status":"QUEUED"} and self.current(session)==context)
                self._request_gate.queued(session,key)
                return Reply(202,"CANONICAL_REQUEST_QUEUED","<p>One strategy request queued. No execution or product receipt authorized.</p>")
            if u.path==STATUS and method=="GET" and not u.query and not body:
                context=self.current(session);need(context is not None);r=self._request.status(_digest(session))
                need(type(r) is Response and r.status==200 and set(r.body)=={"state"} and self.current(session)==context)
                return Reply(200,"CANONICAL_REQUEST_STATUS",json.dumps(r.body,sort_keys=True))
            return Reply(404,"HOLD")
        except Exception:
            if claimed:return Reply(503,"CANONICAL_REQUEST_UNKNOWN_HOLD","<p>Request outcome unavailable. Do not retry.</p>")
            return Reply(403,"HOLD","<p>Canonical test request unavailable. Do not retry automatically.</p>")

def load_protected_customer(*,native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha,material_sha):
    """Fixed root-approved readonly config; no arbitrary request/ambient DSN."""
    from internal.runtime.current115_product_test_native_identity import parse_approval
    from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.asymmetric import padding
    _trace_start("application_gate")
    gate();need(os.geteuid()!=0 and all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) is not None for x in (native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha,material_sha)))
    _trace_start("application_mount")
    root=Path("/run/smarton-product-test-canonical-customer");records=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(root):records.append(f[5].split(","))
    need(len(records)==1 and records[0].count("ro")==1 and "rw" not in records[0])
    _trace_start("application_directory")
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s=os.fstat(d);need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,os.getegid(),0o750))
        need(set(os.listdir(d))=={"native-approval.txt","binding.json","identity-approval.json","keys.json","issuer-ca.pem","issuer-cert.pem","customer-client-secret","cookie-key","ui-ca.pem","ui-cert.pem","ui-key.pem"})
        def rd(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);z=os.fstat(fd)
                ident=lambda q:(q.st_dev,q.st_ino,q.st_uid,q.st_gid,q.st_mode,q.st_nlink,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(z));return raw
            finally:os.close(fd)
        _trace_start("native_approval")
        now=int(time.time());native=parse_native(rd("native-approval.txt",4096),expected_sha=native_sha,now=now)
        _trace_start("identity_approval")
        identity=parse_approval(rd("identity-approval.json",16384),expected_sha=identity_sha,now=now)
        _trace_start("canonical_binding")
        binding=parse_binding(rd("binding.json",16384),expected_sha=binding_sha,native=native,identity=identity,expected_native_policy_sha=native_policy_sha,expected_reviewer_policy_sha=reviewer_policy_sha,expected_scratch_sha=scratch_sha,now=now)
        _trace_start("public_keys")
        key_raw=rd("keys.json",16384)
        def unique(items):
            o={}
            for k,v in items:need(k not in o);o[k]=v
            return o
        kv=json.loads(key_raw.decode("ascii"),object_pairs_hook=unique);need(type(kv) is dict and key_raw==canonical(kv) and 1<=len(kv)<=4)
        keys={}
        for kid,encoded in kv.items():
            der=base64.b64decode(encoded,validate=True);need(base64.b64encode(der).decode("ascii")==encoded);keys[kid]=load_der_public_key(der)
        _trace_start("ui_certificate")
        ca=rd("ui-ca.pem",65536);cert=rd("ui-cert.pem",65536);rd("ui-key.pem",65536);v=binding.record()
        need(digest(ca)==v["customer_ui_ca_sha"] and digest(cert)==v["customer_ui_cert_sha"])
        rootcert=x509.load_pem_x509_certificate(ca);leaf=x509.load_pem_x509_certificate(cert)
        need(rootcert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and leaf.issuer==rootcert.subject and leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)==[urlsplit(CUSTOMER_ORIGIN).hostname])
        rootcert.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
        _trace_start("request_marker_and_app")
        app=CanonicalCustomerRequestApp(binding,identity,keys=keys,issuer_ca=rd("issuer-ca.pem",65536),issuer_cert=rd("issuer-cert.pem",65536),customer_client_secret=rd("customer-client-secret",120).decode("ascii"),cookie_key=rd("cookie-key",32),expected_role_material_sha=material_sha,request_gate=OneShotRequest(Path("/run/smarton-product-test-canonical-state/request.sqlite")))
        _trace_start("ui_tls")
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(root/"ui-cert.pem",root/"ui-key.pem")
        return app,ctx,binding
    finally:os.close(d)

def serve_private(**pins):
    from http.server import BaseHTTPRequestHandler,HTTPServer
    app,ctx,binding=load_protected_customer(**pins)
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def setup(self):self.request.settimeout(8);super().setup()
        def log_message(self,*args):pass
        def log_request(self,*args):pass
        def log_error(self,*args):pass
        def single(self,n):
            v=self.headers.get_all(n,[]);need(len(v)<=1);return v[0] if v else None
        def dispatch(self):
            try:
                need(self.command in ("GET","POST") and not self.single("Transfer-Encoding") and not any(x.lower().startswith("x-forwarded-") or x.lower() in ("forwarded","authorization","x-reviewer-actor","x-smarton-request-key") for x in self.headers))
                length=self.single("Content-Length")
                if self.command=="POST":
                    need(type(length) is str and re.fullmatch(r"[0-9]{1,4}",length) is not None and 0<int(length)<=2048);body=self.rfile.read(int(length));need(len(body)==int(length))
                else:need(length in (None,"0"));body=b""
                reply=app.handle(host=self.single("Host"),scheme="https",method=self.command,target=self.path,cookie_header=self.single("Cookie") or "",origin=self.single("Origin"),content_type=self.single("Content-Type"),body=body)
                raw=reply.body.encode("utf-8");self.send_response(reply.status)
                for k,v in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(raw))),("Cache-Control","no-store"),("Referrer-Policy","same-origin"),("X-Content-Type-Options","nosniff"),("Content-Security-Policy","default-src 'none'; form-action 'self' "+AUTH+"; frame-ancestors 'none'"),("X-SMARTON-PRODUCT-TEST-STATE",reply.state),("Connection","close")):self.send_header(k,v)
                if reply.location:
                    need(reply.location==FORM or reply.location.startswith(AUTH+"?"));self.send_header("Location",reply.location)
                for value in reply.cookies:self.send_header("Set-Cookie",value)
                self.end_headers();self.wfile.write(raw)
            except Exception:pass
            self.close_connection=True
        do_GET=dispatch;do_POST=dispatch
    _trace_start("listener_bind")
    server=HTTPServer((binding.record()["customer_ui_ip"],443),Handler)
    _trace_start("listener_tls")
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    _trace_start("serve")
    try:server.serve_forever(poll_interval=.1)
    finally:server.server_close()
if __name__=="__main__":
    try:
        import sys
        k=("native_sha","binding_sha","identity_sha","native_policy_sha","reviewer_policy_sha","scratch_sha","material_sha")
        need(len(sys.argv)==len(k)+1);serve_private(**dict(zip(k,sys.argv[1:])))
    except Exception as exc:
        print(startup_hold_line(exc),file=sys.stderr,flush=True);raise SystemExit(78)
