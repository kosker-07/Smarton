"""Distinct native reviewer INITIAL_AUTH for the same fresh product-test binding.

No precursor receipt, customer token, business role, decision or enrollment.
A separately reviewed durable product step-up adapter may reuse only the fixed
bound token verifier and its own transaction-owned nonce redemption. Default HOLD.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit,urlencode,parse_qs
from http.client import HTTPSConnection
import base64,hmac,json,os,re,secrets,sqlite3,ssl,socket,stat,threading,time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding,_object,_COMPACT
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,need,canonical,digest,hex64
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,reviewer_policy_inputs
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,REVIEW_ORIGIN,CALLBACK
from tests.deploy.current115_product_test_active_scope_contract import product_test_reviewer_policy_commitment
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PRODUCT_TEST_REVIEWER_NATIVE_PINS=(
    ("tests/deploy/current115_product_test_active_scope_contract.py","bac1b09d292102a1b005691da79e749400975698"),
    ("tests/deploy/current115_product_test_profile_compiler.py","51c831781446010b70c562c1ac820f3885eca264"),
    ("tests/deploy/current115_product_test_intent.py","1412041f23c68feb99917da302dc5ca60dfa424e"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("internal/runtime/current115_a01_metadata_review_intent.py","abb620301bee3044e024e0dc5c61aa3b6b0605a4"),
    ("internal/runtime/current115_metadata_review_scope.py","aff938afd2636c2cb44f0357f7e769678adc2fbb"),
    ("internal/auth/oidc_identity.py","d1d4a63b40a0349ebbc5a4355d72d09b90184102"),
    ("internal/auth/session.py","b53c9eb44eaa599cbaa09bb0bee10a950baf2958"),
    ("internal/contracts/service.py","08cce87e8f005abb21d04cae9fb2b81cf8b1b02b"),
)
INITIAL="INITIAL_AUTH";STEPUP="DECISION_STEP_UP"
AUTH=ISSUER+"/protocol/openid-connect/auth";TOKEN_PATH=urlsplit(ISSUER).path+"/protocol/openid-connect/token"
INITIAL_PAGE="/review/initial"
BROWSER_COOKIE="__Host-product-test-reviewer-browser";IDENTITY_COOKIE="__Host-product-test-reviewer-initial"
def gate():
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE")=="1" and bool(REVIEWED_PRODUCT_TEST_REVIEWER_NATIVE_PINS))
    for name,want in REVIEWED_PRODUCT_TEST_REVIEWER_NATIVE_PINS:
        raw=(ROOT/name).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def opaque(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",v) is not None
def token():return secrets.token_urlsafe(32)
def commitment(purpose,field,value):
    need(purpose in (INITIAL,STEPUP) and field in ("state","nonce","pkce","browser","session") and opaque(value))
    return digest(("smarton-product-test-reviewer-v1|"+purpose+"|"+field+"|"+value).encode("ascii"))
def cookie(key,value,age):return key+"="+value+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+str(age)
def cookies(raw):
    if not raw:return {}
    need(type(raw) is str and len(raw)<=1024);out={}
    for part in raw.split(";"):
        k,sep,v=part.strip().partition("=");need(sep=="=" and k in (BROWSER_COOKIE,IDENTITY_COOKIE) and k not in out and opaque(v));out[k]=v
    return out
def callback_fields(raw):
    need(type(raw) is str and 0<len(raw)<=4096)
    p=parse_qs(raw,strict_parsing=True,keep_blank_values=True,max_num_fields=4,encoding="ascii",errors="strict")
    need(set(p) in ({"code","state","iss"},{"code","state","iss","session_state"}) and all(len(x)==1 for x in p.values()))
    v={k:x[0] for k,x in p.items()};need(v["iss"]==ISSUER and opaque(v["state"]) and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",v["code"]) is not None);return v
@dataclass(frozen=True,slots=True,repr=False)
class ReviewerPolicy:
    """Only a verified signed native token mapped to this exact scope is identity.
    Constructed policy alone is NOT authority or a decision.
    """
    binding_sha:str
    identity_policy_sha:str
    tenant:str
    reviewer_actor:str
    external_sub:str
    expires_at:int
    keys:MappingProxyType
    @classmethod
    def from_binding(cls,binding,identity,keys,*,now):
        need(type(binding) is ProductTestCanonicalBinding and type(identity) is NativePrecursorApproval and type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(v,RSAPublicKey) and v.key_size>=2048 for k,v in keys.items()))
        b,i=binding.record(),identity.record()
        need(identity.digest==b["identity_approval_sha"] and (b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"])==(i["tenant"],i["actors"],i["customer_external_sub"],i["reviewer_external_sub"]))
        need(type(now) is int and now<b["expires_at"]<=i["expires_at"] and b["reviewer_external_sub"]!=b["customer_external_sub"])
        public={k:digest(v.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,v in keys.items()}
        dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[i["customer_external_sub"],i["reviewer_external_sub"]],"public":public}
        need(digest(canonical(dual))==b["native_key_policy_sha"])
        expected=product_test_reviewer_policy_commitment(**reviewer_policy_inputs(binding,public_spki=public));need(expected==b["product_identity_policy_sha"])
        return cls(binding.digest,expected,b["tenant"],b["actors"]["metadata_reviewer_actor"],b["reviewer_external_sub"],b["expires_at"],MappingProxyType(dict(keys)))
    def verify(self,value,*,purpose,expected_nonce,redeem_nonce,clock=time.time):
        """Fixed policy + exact pwd/MFA, actual signed JWT and one-shot nonce.

        Purpose is established by the trusted caller's distinct stored initial
        or durable step-up transaction, never an HTTP field or token claim.
        This method grants no product authority; it cannot commit a decision.
        """
        gate()
        try:
            need(purpose in (INITIAL,STEPUP) and opaque(expected_nonce) and callable(redeem_nonce) and int(clock())<self.expires_at)
            need(type(value) is str and len(value)<=16384 and _COMPACT.fullmatch(value) is not None)
            raw=_object(value.split(".")[1])
            # Reject an extra or missing AMR before invoking the exact existing
            # signature and nonce verifier. Raw claims never leave this method.
            amr=raw.get("amr");need(type(amr) is list and len(amr)==2 and all(type(x) is str for x in amr) and set(amr)=={"pwd","mfa"})
            verifier=OIDCIdentityVerifier(issuer=ISSUER,audience=AUDIENCE,keys=dict(self.keys),bindings={self.external_sub:SubjectBinding(self.tenant,self.reviewer_actor)},mfa_acr={"2"},redeem_nonce=redeem_nonce,clock=clock,max_auth_age=300,max_token_age=300)
            result=verifier.verify(value,expected_nonce=expected_nonce)
            need(type(result) is VerifiedIdentity and (result.tenant,result.subject,result.mfa)==(self.tenant,self.reviewer_actor,True))
            return result
        except Exception:return None
@dataclass(frozen=True,slots=True,repr=False)
class NativeInitial:
    state:str
    nonce:str
    challenge:str
    expires_at:int
class InitialReviewerStore:
    """Fresh one-shot local INITIAL_AUTH only, no product decision or receipt.

    Only digests are persisted. Raw nonce/PKCE stay in one live protected
    server process; restart after any pending/claimed state refuses reuse.
    """
    def __init__(self,path,policy,*,clock=time.time):
        gate();need(type(policy) is ReviewerPolicy and callable(clock));self.policy=policy;self._clock=clock
        p=Path(path);a=p.parent.lstat();need(p.is_absolute() and p.parent.resolve()==p.parent and stat.S_ISDIR(a.st_mode) and (a.st_uid,stat.S_IMODE(a.st_mode))==(os.geteuid(),0o700))
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);a=os.fstat(fd);os.close(fd);self._id=(a.st_dev,a.st_ino);self._path=p;self._lock=threading.Lock();self._pending=None
        c=self._db()
        try:c.execute("""CREATE TABLE initial(singleton INTEGER PRIMARY KEY CHECK(singleton=1),binding_sha TEXT NOT NULL,policy_sha TEXT NOT NULL,
        state_sha TEXT NOT NULL,nonce_sha TEXT NOT NULL,pkce_sha TEXT NOT NULL,browser_sha TEXT NOT NULL,expires_at INTEGER NOT NULL,
        phase TEXT NOT NULL CHECK(phase IN ('OPEN','CLAIMED','VERIFYING','VERIFIED')),session_sha TEXT,verified_until INTEGER,
        CHECK((phase='VERIFIED' AND session_sha IS NOT NULL AND verified_until IS NOT NULL) OR (phase!='VERIFIED' AND session_sha IS NULL AND verified_until IS NULL)))""")
        finally:c.close()
    def now(self):return int(self._clock())
    def _db(self):
        a=self._path.lstat();need(stat.S_ISREG(a.st_mode) and (a.st_dev,a.st_ino,a.st_uid,stat.S_IMODE(a.st_mode),a.st_nlink)==(*self._id,os.geteuid(),0o600,1))
        c=sqlite3.connect(self._path.as_uri()+"?mode=rw",uri=True,timeout=3,isolation_level="IMMEDIATE")
        c.execute("PRAGMA journal_mode=DELETE");c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA trusted_schema=OFF");c.execute("PRAGMA secure_delete=ON");return c
    def begin(self,browser):
        need(opaque(browser));state,nonce,pkce=token(),token(),token();until=min(self.now()+120,self.policy.expires_at);need(self.now()<until and len({browser,state,nonce,pkce})==4)
        f=lambda name,v:commitment(INITIAL,name,v)
        with self._lock:
            c=self._db()
            try:
                with c:
                    c.execute("BEGIN IMMEDIATE")
                    c.execute("INSERT INTO initial VALUES(1,?,?,?,?,?,?,?,'OPEN',NULL,NULL)",(self.policy.binding_sha,self.policy.identity_policy_sha,f("state",state),f("nonce",nonce),f("pkce",pkce),f("browser",browser),until))
                self._pending=(nonce,pkce)
            finally:c.close()
        return NativeInitial(state,nonce,base64.urlsafe_b64encode(sha256(pkce.encode("ascii")).digest()).decode("ascii").rstrip("="),until)
    def claim(self,browser,state):
        need(opaque(browser) and opaque(state));f=lambda name,v:commitment(INITIAL,name,v)
        with self._lock:
            pending=self._pending;need(pending is not None);c=self._db()
            try:
                with c:
                    c.execute("BEGIN IMMEDIATE")
                    row=c.execute("SELECT binding_sha,policy_sha,state_sha,nonce_sha,pkce_sha,browser_sha,expires_at,phase FROM initial WHERE singleton=1").fetchone()
                    need(row is not None and row==(self.policy.binding_sha,self.policy.identity_policy_sha,f("state",state),f("nonce",pending[0]),f("pkce",pending[1]),f("browser",browser),row[6],"OPEN") and self.now()<row[6])
                    need(c.execute("UPDATE initial SET phase='CLAIMED' WHERE singleton=1 AND phase='OPEN'").rowcount==1)
                self._pending=None
                return pending[0],pending[1],row[6]
            finally:c.close()
    def complete(self,value,*,nonce,until):
        """Commit verified session only when existing verifier has redeemed its
        nonce inside THIS transaction and returned the exact reviewed identity.
        No raw token, nonce, PKCE or cookie written to the database.
        """
        need(opaque(nonce) and type(until) is int and self.now()<until<=self.policy.expires_at)
        session=token();c=self._db()
        try:
            # Persist the single verification attempt before invoking the verifier.
            # A rejected token or process interruption cannot be retried.
            with c:
                c.execute("BEGIN IMMEDIATE")
                need(c.execute("UPDATE initial SET phase='VERIFYING' WHERE singleton=1 AND phase='CLAIMED' AND binding_sha=? AND policy_sha=? AND nonce_sha=? AND expires_at=? AND expires_at>?",(self.policy.binding_sha,self.policy.identity_policy_sha,commitment(INITIAL,"nonce",nonce),until,self.now())).rowcount==1)
            with c:
                c.execute("BEGIN IMMEDIATE")
                redeemed=False
                def redeem(candidate):
                    nonlocal redeemed
                    if redeemed or type(candidate) is not str or not hmac.compare_digest(candidate,nonce):return False
                    row=c.execute("SELECT phase,nonce_sha,expires_at,binding_sha,policy_sha FROM initial WHERE singleton=1").fetchone()
                    if row!=("VERIFYING",commitment(INITIAL,"nonce",nonce),until,self.policy.binding_sha,self.policy.identity_policy_sha) or self.now()>=until:return False
                    redeemed=True;return True
                identity=self.policy.verify(value,purpose=INITIAL,expected_nonce=nonce,redeem_nonce=redeem,clock=self._clock)
                need(redeemed and type(identity) is VerifiedIdentity and (identity.tenant,identity.subject,identity.mfa)==(self.policy.tenant,self.policy.reviewer_actor,True) and self.now()<until)
                need(c.execute("UPDATE initial SET phase='VERIFIED',session_sha=?,verified_until=? WHERE singleton=1 AND phase='VERIFYING'",(commitment(INITIAL,"session",session),until)).rowcount==1)
            return session
        finally:c.close()
    def current(self,session):
        if not opaque(session):return None
        c=self._db()
        try:row=c.execute("SELECT binding_sha,policy_sha,phase,session_sha,verified_until FROM initial WHERE singleton=1").fetchone()
        finally:c.close()
        if row and row==(self.policy.binding_sha,self.policy.identity_policy_sha,"VERIFIED",commitment(INITIAL,"session",session),row[4]) and self.now()<row[4]<=self.policy.expires_at:return VerifiedIdentity(self.policy.tenant,self.policy.reviewer_actor,True)
        return None
@dataclass(frozen=True,slots=True,repr=False)
class InitialIdentityObservation:
    binding_sha:str
    policy_sha:str
    session_sha:str
    nonce_sha:str
    expires_at:int
    # Observation only: exact same live trusted app/PG binding and independent
    # owner/current operator must be validated by the separate panel supervisor.
def observe_initial_identity(path,policy,session_sha,*,file_identity,now):
    """Root read-only witness of the actual separate native reviewer app.
    Root supervisor MUST independently verify same live owned app, source/image,
    mount, identity inode and browser witness before accepting this observation.
    No role, current scope, decision, enrollment or receipt is authorized here.
    """
    gate();need(os.geteuid()==0 and type(policy) is ReviewerPolicy and hex64(session_sha) and type(now) is int)
    p=Path(path);a=p.lstat()
    need(p.is_absolute() and p.name=="initial.sqlite" and p.parent.resolve()==p.parent and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(65534,65534,0o600,1) and (a.st_dev,a.st_ino)==file_identity)
    c=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=2)
    try:
        c.execute("PRAGMA query_only=ON")
        rows=c.execute("SELECT binding_sha,policy_sha,phase,session_sha,nonce_sha,verified_until,expires_at FROM initial").fetchall()
    finally:c.close()
    b=p.lstat();need((b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode,b.st_nlink)==(a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink))
    need(len(rows)==1);v=rows[0];need(v[:4]==(policy.binding_sha,policy.identity_policy_sha,"VERIFIED",session_sha) and hex64(v[4]) and type(v[5]) is int and type(v[6]) is int and now<v[5]<=v[6]<=policy.expires_at)
    return InitialIdentityObservation(v[0],v[1],v[3],v[4],v[5])
class ReviewerExchange:
    """Exactly one reviewer-only code exchange to the approved private issuer.
    Only reviewer secret is supplied; never the customer secret or ambient URL.
    """
    def __init__(self,identity,*,ca_pem,cert_pem,client_secret):
        gate();need(type(identity) is NativePrecursorApproval and type(client_secret) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",client_secret) is not None)
        v=identity.record();need(digest(ca_pem)==v["issuer_ca_sha"] and digest(cert_pem)==v["issuer_cert_sha"])
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_verify_locations(cadata=ca_pem.decode("ascii"));need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
        self._ctx=ctx;self._ip=v["issuer_ui_ip"];self._cert=digest(x509.load_pem_x509_certificate(cert_pem).public_bytes(Encoding.DER));self._secret=client_secret
    def exchange(self,code,pkce):
        need(type(code) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",code) is not None and opaque(pkce))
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
            body=urlencode(dict(grant_type="authorization_code",code=code,client_id=AUDIENCE,client_secret=self._secret,redirect_uri=CALLBACK,code_verifier=pkce)).encode("ascii")
            c.request("POST",TOKEN_PATH,body=body,headers={"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded","Cache-Control":"no-store","Connection":"close"})
            r=c.getresponse();need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip().lower()=="application/json")
            raw=r.read(65537);need(0<len(raw)<=65536)
            def unique(items):
                v={}
                for k,x in items:need(k not in v);v[k]=x
                return v
            data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique);need(type(data) is dict and type(data.get("id_token")) is str and 0<len(data["id_token"])<=16384 and type(data.get("token_type")) is str and data["token_type"].lower()=="bearer")
            return data["id_token"]
        finally:c.close()
@dataclass(frozen=True,slots=True,repr=False)
class Reply:
    status:int
    marker:str
    body:str=""
    location:str|None=None
    cookies:tuple=()
class ReviewerInitialApp:
    """Actual private initial login only; no review POST or local precursor.
    Durable product action and separate step-up are separately gated sources.
    """
    def __init__(self,store,exchange):
        gate();need(type(store) is InitialReviewerStore and type(exchange) is ReviewerExchange);self.store=store;self.exchange=exchange
    def handle(self,*,host,scheme,method,target,cookie_header="",body=b""):
        try:
            need(host==urlsplit(REVIEW_ORIGIN).hostname and scheme=="https" and method=="GET" and body==b"" and type(target) is str and len(target)<=4096 and target.startswith("/") and all(33<=ord(x)<127 for x in target))
            u=urlsplit(target);need(not u.scheme and not u.netloc and not u.fragment and self.store.now()<self.store.policy.expires_at);c=cookies(cookie_header)
            session=c.get(IDENTITY_COOKIE)
            if u.path=="/login" and not u.query:
                need(session is None);browser=token();a=self.store.begin(browser)
                location=AUTH+"?"+urlencode(dict(client_id=AUDIENCE,response_type="code",scope="openid",redirect_uri=CALLBACK,state=a.state,nonce=a.nonce,code_challenge=a.challenge,code_challenge_method="S256",acr_values="2",prompt="login",max_age="0"))
                return Reply(303,"REVIEWER_INITIAL_AUTH_REQUIRED",location=location,cookies=(cookie(BROWSER_COOKIE,browser,a.expires_at-self.store.now()),))
            if u.path==urlsplit(CALLBACK).path:
                need(session is None);q=callback_fields(u.query);nonce,pkce,until=self.store.claim(c.get(BROWSER_COOKIE),q["state"])
                value=self.exchange.exchange(q["code"],pkce);session=self.store.complete(value,nonce=nonce,until=until)
                need(type(self.store.current(session)) is VerifiedIdentity)
                return Reply(303,"REVIEWER_INITIAL_AUTHENTICATED",location=INITIAL_PAGE,cookies=(cookie(IDENTITY_COOKIE,session,until-self.store.now()),cookie(BROWSER_COOKIE,"",0)))
            if u.path==INITIAL_PAGE and not u.query:
                need(type(self.store.current(session)) is VerifiedIdentity)
                return Reply(200,"REVIEWER_INITIAL_IDENTITY_ONLY","<h1>Independent reviewer authenticated — no product decision</h1>")
            return Reply(404,"HOLD")
        except Exception:return Reply(403,"HOLD")

def load_protected_reviewer(*,native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha):
    """Exact independently approved readonly reviewer-only config.
    No business role material, customer secret, generic DSN or arbitrary callback.
    """
    from internal.runtime.current115_product_test_native_identity import parse_approval
    from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.asymmetric import padding
    gate();need(os.geteuid()!=0 and all(hex64(v) for v in (native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha)))
    root=Path("/run/smarton-product-test-reviewer-native");matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(root):matches.append(f[5].split(","))
    need(len(matches)==1 and matches[0].count("ro")==1 and "rw" not in matches[0])
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.fstat(d);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,os.getegid(),0o750))
        need(set(os.listdir(d))=={"native-approval.txt","binding.json","identity-approval.json","keys.json","issuer-ca.pem","issuer-cert.pem","reviewer-client-secret","ui-ca.pem","ui-cert.pem","ui-key.pem"})
        def rd(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(b));return raw
            finally:os.close(fd)
        now=int(time.time());native=parse_native(rd("native-approval.txt",4096),expected_sha=native_sha,now=now);identity=parse_approval(rd("identity-approval.json",16384),expected_sha=identity_sha,now=now)
        binding=parse_binding(rd("binding.json",16384),expected_sha=binding_sha,native=native,identity=identity,expected_native_policy_sha=native_policy_sha,expected_reviewer_policy_sha=reviewer_policy_sha,expected_scratch_sha=scratch_sha,now=now)
        keyraw=rd("keys.json",16384)
        def unique(items):
            v={}
            for k,x in items:need(k not in v);v[k]=x
            return v
        kv=json.loads(keyraw.decode("ascii"),object_pairs_hook=unique);need(type(kv) is dict and keyraw==canonical(kv) and 1<=len(kv)<=4)
        keys={}
        for kid,encoded in kv.items():
            der=base64.b64decode(encoded,validate=True);need(base64.b64encode(der).decode("ascii")==encoded);keys[kid]=load_der_public_key(der)
        policy=ReviewerPolicy.from_binding(binding,identity,keys,now=now)
        ca=rd("ui-ca.pem",65536);cert=rd("ui-cert.pem",65536);rd("ui-key.pem",65536);b=binding.record()
        need(digest(ca)==b["reviewer_ui_ca_sha"] and digest(cert)==b["reviewer_ui_cert_sha"])
        rootcert=x509.load_pem_x509_certificate(ca);leaf=x509.load_pem_x509_certificate(cert)
        need(rootcert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True and not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and leaf.issuer==rootcert.subject and leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)==[urlsplit(REVIEW_ORIGIN).hostname])
        rootcert.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
        exchange=ReviewerExchange(identity,ca_pem=rd("issuer-ca.pem",65536),cert_pem=rd("issuer-cert.pem",65536),client_secret=rd("reviewer-client-secret",120).decode("ascii"))
        store=InitialReviewerStore(Path("/run/smarton-product-test-reviewer-state/initial.sqlite"),policy)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(root/"ui-cert.pem",root/"ui-key.pem")
        return ReviewerInitialApp(store,exchange),ctx,binding
    finally:os.close(d)
def serve_private(**pins):
    from http.server import BaseHTTPRequestHandler,HTTPServer
    app,ctx,binding=load_protected_reviewer(**pins)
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
                need(self.command=="GET" and not self.single("Transfer-Encoding") and self.single("Content-Length") in (None,"0") and not any(x.lower().startswith("x-forwarded-") or x.lower() in ("forwarded","authorization","x-reviewer-actor","x-smarton-request-key") for x in self.headers))
                reply=app.handle(host=self.single("Host"),scheme="https",method=self.command,target=self.path,cookie_header=self.single("Cookie") or "")
                raw=reply.body.encode("utf-8");self.send_response(reply.status)
                for k,v in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(raw))),("Cache-Control","no-store"),("Referrer-Policy","same-origin"),("X-Content-Type-Options","nosniff"),("Content-Security-Policy","default-src 'none'; form-action 'self' "+AUTH+"; frame-ancestors 'none'"),("X-SMARTON-PRODUCT-TEST-STATE",reply.marker),("Connection","close")):self.send_header(k,v)
                if reply.location:
                    need(reply.location==INITIAL_PAGE or reply.location.startswith(AUTH+"?"));self.send_header("Location",reply.location)
                for v in reply.cookies:self.send_header("Set-Cookie",v)
                self.end_headers();self.wfile.write(raw)
            except Exception:pass
            self.close_connection=True
        do_GET=dispatch
    server=HTTPServer((binding.record()["reviewer_ui_ip"],443),Handler);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    try:server.serve_forever(poll_interval=.1)
    finally:server.server_close()
if __name__=="__main__":
    import sys
    try:
        fields=("native_sha","binding_sha","identity_sha","native_policy_sha","reviewer_policy_sha","scratch_sha")
        need(len(sys.argv)==len(fields)+1);serve_private(**dict(zip(fields,sys.argv[1:])))
    except Exception:raise SystemExit(78)
