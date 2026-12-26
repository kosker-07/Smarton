"""Source-only dedicated synthetic native reviewer HTTP composition.

No live service startup is permitted by this revision. Reviewer authentication
uses the separate verified fixed issuer/audience. The actual metadata action
and decision are delegated ONLY to the independently reviewed durable UI
repository and current scope, never to browser fields or login. Local durable
storage here is OIDC/session transaction state only, not metadata approval.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
from urllib.parse import urlsplit,parse_qs,urlencode
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler,HTTPServer
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from datetime import datetime,timezone
import base64,hmac,json,os,re,secrets,socket,sqlite3,ssl,stat,time,threading
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_metadata_reviewer_native_identity import (
    ReviewerBinding,ReviewerNativeIdentityVerifier,reviewer_authorization_url,
    ISSUER,CALLBACK,AUDIENCE,ACTION_PATH,CHOICES,INITIAL_AUTH,DECISION_STEP_UP,
)
from internal.runtime.current115_metadata_review_ui import NativeMetadataReviewUI
from internal.runtime.current115_metadata_application_repository import MetadataReviewerRepository,StoredReview

ROOT=Path(__file__).resolve().parents[2]
REVIEWED_LISTENER_PINS=(("internal/runtime/current115_metadata_reviewer_native_identity.py","4989ce737f96f71e48c5ab327cb7e21dd0b45a14"),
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
    ("docs/review/current115-reviewer-header-compatibility-correction-20261226.md","fccf90b555974e1c071d87f320adb23b283a7b57"),)  # independently reviewed successor required
UI_ORIGIN="https://metadata-reviewer.smarton.invalid"
UI_HOST="metadata-reviewer.smarton.invalid"
ISSUER_HOST="identity.metadata-reviewer.smarton.invalid"
CALLBACK_PATH="/review/oidc/callback"
TOKEN_PATH="/realms/smarton-metadata-reviewers-fixture/protocol/openid-connect/token"
INIT_COOKIE="__Host-smarton-metadata-reviewer-init"
SESSION_COOKIE="__Host-smarton-metadata-reviewer-fixture"
WAITING="Independent reviewer authenticated; awaiting independently opened metadata review."
class Hold(RuntimeError):pass
def need(ok):
    if ok is not True:raise Hold("metadata reviewer fixture listener HOLD")
def sha(raw):return sha256(raw).hexdigest()
def opaque(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",v) is not None
def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def now_s(clock):return int(clock())
def require_reviewed_listener():
    need(os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_LISTENER_PINS))
    for path,want in REVIEWED_LISTENER_PINS:
        raw=(ROOT/path).read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

@dataclass(frozen=True,slots=True,repr=False)
class AuthStart:
    purpose:str
    state:str
    nonce:str
    challenge:str

@dataclass(frozen=True,slots=True,repr=False)
class ClaimedAuth:
    purpose:str
    nonce:str
    verifier:str
    state_sha:str
    expires_at:int

class FixtureAuthTransactions:
    """Protected local durable OIDC/session state, never metadata action store.

    One initial and one step-up per disposable session. Raw state and cookie
    values are not persisted; short-lived server nonce/PKCE verifier are
    protected locally and erased on terminal transitions. No token/code is
    stored. Commit OPEN→EXCHANGING before token exchange, never retry ambiguity.
    """
    def __init__(self,path,*,clock=time.time):
        path=Path(path);need(path.is_absolute() and path.parent.resolve()==path.parent and not path.parent.is_symlink())
        st=path.parent.stat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
        self._path=path;self._clock=clock;f=path.stat();self._inode=(f.st_dev,f.st_ino)
        c=self._db()
        try:
            c.executescript("""CREATE TABLE auth_tx(purpose TEXT PRIMARY KEY CHECK(purpose IN ('INITIAL_AUTH','DECISION_STEP_UP')),state_sha TEXT UNIQUE NOT NULL,
              nonce_sha TEXT UNIQUE NOT NULL,nonce TEXT,verifier TEXT,binding_sha TEXT NOT NULL,expires_at INTEGER NOT NULL,phase TEXT NOT NULL
              CHECK(phase IN ('OPEN','EXCHANGING','CONSUMED','FAILED','REVIEW_RECORDED')));
              CREATE TABLE reviewer_session(singleton INTEGER PRIMARY KEY CHECK(singleton=1),cookie_sha TEXT UNIQUE NOT NULL,
                tenant TEXT NOT NULL,actor TEXT NOT NULL,expires_at INTEGER NOT NULL);""")
        finally:c.close()
    def _db(self):
        s=self._path.lstat();need(stat.S_ISREG(s.st_mode) and not self._path.is_symlink() and (s.st_dev,s.st_ino)==self._inode and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600)
        c=sqlite3.connect(self._path.as_uri()+"?mode=rw",uri=True,timeout=3,isolation_level="IMMEDIATE")
        c.execute("PRAGMA journal_mode=DELETE");c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA trusted_schema=OFF");c.execute("PRAGMA secure_delete=ON")
        return c
    def open(self,*,purpose,binding_token,nonce,expires_at):
        now=now_s(self._clock)
        need(purpose in (INITIAL_AUTH,DECISION_STEP_UP) and opaque(binding_token) and opaque(nonce) and type(expires_at) is int and now<expires_at<=now+300)
        state=secrets.token_urlsafe(32);verifier=secrets.token_urlsafe(48)
        challenge=base64.urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
        c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                if purpose==DECISION_STEP_UP:
                    row=c.execute("SELECT phase FROM auth_tx WHERE purpose='INITIAL_AUTH'").fetchone()
                    session=c.execute("SELECT cookie_sha,expires_at FROM reviewer_session WHERE singleton=1").fetchone()
                    need(row==("CONSUMED",) and session is not None and hmac.compare_digest(session[0],sha(binding_token.encode("ascii"))) and now<session[1] and expires_at<=session[1])
                c.execute("INSERT INTO auth_tx VALUES(?,?,?,?,?,?,?,'OPEN')",(purpose,sha(state.encode("ascii")),sha(nonce.encode("ascii")),nonce,verifier,sha(binding_token.encode("ascii")),expires_at))
        finally:c.close()
        return AuthStart(purpose,state,nonce,challenge)
    def claim(self,*,state,binding_token):
        need(opaque(state) and opaque(binding_token));digest=sha(state.encode("ascii"));now=now_s(self._clock);c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT purpose,nonce,verifier,binding_sha,expires_at,phase FROM auth_tx WHERE state_sha=?",(digest,)).fetchone()
                need(row is not None and row[5]=="OPEN" and now<row[4] and hmac.compare_digest(row[3],sha(binding_token.encode("ascii"))))
                need(c.execute("UPDATE auth_tx SET phase='EXCHANGING' WHERE state_sha=? AND phase='OPEN'",(digest,)).rowcount==1)
                return ClaimedAuth(row[0],row[1],row[2],digest,row[4])
        finally:c.close()
    def redeem_initial(self,purpose,nonce):
        """Only the actual initial native ID-token verifier calls this."""
        if purpose!=INITIAL_AUTH or not opaque(nonce):return False
        c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                return c.execute("UPDATE auth_tx SET phase='CONSUMED',nonce=NULL,verifier=NULL WHERE purpose='INITIAL_AUTH' AND phase='EXCHANGING' AND nonce_sha=? AND expires_at>?",(sha(nonce.encode("ascii")),now_s(self._clock))).rowcount==1
        finally:c.close()
    def make_session(self,identity,*,binding,expires_at):
        need(type(identity) is VerifiedIdentity and type(binding) is ReviewerBinding and (identity.tenant,identity.subject,identity.mfa)==(binding.tenant,binding.reviewer_actor,True))
        now=now_s(self._clock);need(type(expires_at) is int and now<expires_at<=now+300)
        token=secrets.token_urlsafe(32);c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                need(c.execute("SELECT phase FROM auth_tx WHERE purpose='INITIAL_AUTH'").fetchone()==("CONSUMED",))
                c.execute("INSERT INTO reviewer_session VALUES(1,?,?,?,?)",(sha(token.encode("ascii")),identity.tenant,identity.subject,expires_at))
        finally:c.close()
        return token
    def session(self,token):
        if not opaque(token):return None
        c=self._db()
        try:r=c.execute("SELECT tenant,actor,expires_at FROM reviewer_session WHERE cookie_sha=?",(sha(token.encode("ascii")),)).fetchone()
        finally:c.close()
        if r and now_s(self._clock)<r[2]:return VerifiedIdentity(r[0],r[1],True),r[2]
        return None
    def terminal(self,claim,*,recorded=False):
        """Local callback consumption only; recorded is a UI result, NOT a DB decision."""
        need(type(claim) is ClaimedAuth and type(recorded) is bool and (not recorded or claim.purpose==DECISION_STEP_UP))
        phase="REVIEW_RECORDED" if recorded else "FAILED";c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                return c.execute("UPDATE auth_tx SET phase=?,nonce=NULL,verifier=NULL WHERE state_sha=? AND purpose=? AND phase='EXCHANGING'",(phase,claim.state_sha,claim.purpose)).rowcount==1
        finally:c.close()

def cookies(value):
    if not value:return {}
    need(type(value) is str and len(value)<=512)
    out={}
    for term in value.split(";"):
        k,sep,v=term.strip().partition("=");need(sep=="=" and k in (INIT_COOKIE,SESSION_COOKIE) and k not in out and opaque(v));out[k]=v
    return out
def callback_query(query):
    """Bounded exact callback fields; no raw value logged."""
    need(type(query) is str and 0<len(query)<=4096)
    try:p=parse_qs(query,strict_parsing=True,keep_blank_values=True,max_num_fields=4,encoding="ascii",errors="strict")
    except Exception:raise Hold("callback scope unavailable") from None
    need(set(p) in ({"code","state","iss"},{"code","state","iss","session_state"}) and all(len(v)==1 for v in p.values()))
    code,state,iss=p["code"][0],p["state"][0],p["iss"][0]
    need(type(code) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",code) is not None and opaque(state) and iss==ISSUER)
    return code,state
def decision_form(raw):
    need(type(raw) is bytes and 0<len(raw)<=2048)
    try:p=parse_qs(raw.decode("ascii"),strict_parsing=True,keep_blank_values=True,max_num_fields=3,encoding="ascii",errors="strict")
    except Exception:raise Hold("review form unavailable") from None
    need(set(p)=={"state_token","csrf_token","choice"} and all(len(v)==1 for v in p.values()))
    v={k:x[0] for k,x in p.items()};need(opaque(v["state_token"]) and opaque(v["csrf_token"]) and v["choice"] in CHOICES)
    return v

class _FixedReviewerTLS(HTTPSConnection):
    def __init__(self,ip,context,cert_der_sha):
        super().__init__(ISSUER_HOST,443,context=context,timeout=5)
        self._ip=ip;self._cert_der_sha=cert_der_sha
    def connect(self):
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(self.timeout)
        try:
            s.connect((self._ip,443));self.sock=self._context.wrap_socket(s,server_hostname=ISSUER_HOST)
            need(sha(self.sock.getpeercert(binary_form=True))==self._cert_der_sha)
        except BaseException:
            if self.sock:self.sock.close()
            s.close();raise

class FixtureCodeExchange:
    """Only pinned private fixture issuer token endpoint, no DNS/proxy/redirect."""
    def __init__(self,*,issuer_ip,issuer_cidr,ca_pem,issuer_cert_pem,expected_ca_sha,expected_cert_sha,client_secret):
        require_reviewed_listener()
        ip=IPv4Address(issuer_ip);n=IPv4Network(issuer_cidr,strict=True)
        need(str(ip)==issuer_ip and ip in n and ip not in (n.network_address,n.broadcast_address) and any(n.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
        need(type(ca_pem) is bytes and 0<len(ca_pem)<=65536 and type(client_secret) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",client_secret) is not None)
        need(type(issuer_cert_pem) is bytes and hex64(expected_ca_sha) and hex64(expected_cert_sha) and sha(ca_pem)==expected_ca_sha and sha(issuer_cert_pem)==expected_cert_sha)
        cert=x509.load_pem_x509_certificate(issuer_cert_pem);self._cert_der_sha=sha(cert.public_bytes(Encoding.DER))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.check_hostname=True;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_verify_locations(cadata=ca_pem.decode("ascii"))
        self._ip=issuer_ip;self._ctx=ctx;self._secret=client_secret
    def exchange(self,code,claim):
        need(type(claim) is ClaimedAuth and type(code) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",code) is not None)
        body=urlencode({"grant_type":"authorization_code","client_id":AUDIENCE,"client_secret":self._secret,"redirect_uri":CALLBACK,"code_verifier":claim.verifier,"code":code}).encode("ascii")
        c=_FixedReviewerTLS(self._ip,self._ctx,self._cert_der_sha)
        try:
            c.request("POST",TOKEN_PATH,body=body,headers={"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json","Cache-Control":"no-store"})
            r=c.getresponse();need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip().lower()=="application/json")
            raw=r.read(65537);need(0<len(raw)<=65536)
            def unique(pairs):
                d={}
                for k,v in pairs:need(k not in d);d[k]=v
                return d
            v=json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
            need(type(v) is dict and type(v.get("id_token")) is str and 0<len(v["id_token"])<=16384 and v.get("token_type","").lower()=="bearer")
            return v["id_token"]
        finally:c.close()

@dataclass(frozen=True,slots=True,repr=False)
class CurrentReviewWitness:
    """Protected root registered-scope projection; actual SQL still authoritative."""
    root_scope_sha:str
    intent_sha:str
    identity_policy_sha:str
    nonce_sha:str
    reviewer_actor:str
    expires_at:int

@dataclass(frozen=True,slots=True,repr=False)
class RootBoundProjection:
    witness:CurrentReviewWitness
    file_sha:str

@dataclass(frozen=True,slots=True,repr=False)
class Reply:
    status:int
    state:str
    body:str=""
    location:str|None=None
    cookies:tuple=()

BIND_PURPOSE="SMARTON_CURRENT115_METADATA_REVIEWER_BIND_V1"
BIND_FIELDS=frozenset(("purpose","root_scope_sha","intent_sha","identity_policy_sha","nonce_sha","reviewer_actor","expires_at"))
def parse_root_bound_projection(raw):
    """Shape check only. Root file and actual registered scope verifier required.
    The server nonce is never in this projection, only its digest.
    """
    def pairs(items):
        d={}
        for k,v in items:need(k not in d);d[k]=v
        return d
    need(type(raw) is bytes and 0<len(raw)<=8192)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==BIND_FIELDS and raw==(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii"))
    need(v["purpose"]==BIND_PURPOSE)
    need(all(hex64(v[k]) for k in ("root_scope_sha","intent_sha","identity_policy_sha","nonce_sha")))
    need(type(v["reviewer_actor"]) is str and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v["reviewer_actor"])) and type(v["expires_at"]) is int)
    return RootBoundProjection(CurrentReviewWitness(*(v[k] for k in ("root_scope_sha","intent_sha","identity_policy_sha","nonce_sha","reviewer_actor","expires_at"))),sha(raw))

def read_root_bound_projection(path,*,digest_path,expected_gid):
    """Nonroot child reads root-owned readonly projection and separately
    delivered approved digest, not root FD/socket/SQL or browser input.
    """
    require_reviewed_listener()
    p=Path(path);q=Path(digest_path)
    need(p.is_absolute() and p.parent.resolve()==p.parent and q.parent==p.parent and p.name=="registered-review-bind.json" and q.name=="registered-review-bind.sha256")
    d=p.parent.lstat();need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,expected_gid,0o750))
    def read(x,limit):
        fd=os.open(x,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,expected_gid,0o440,1) and 0<a.st_size<=limit)
            raw=os.pread(fd,limit+1,0);z=os.fstat(fd)
            ident=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            need(len(raw)==a.st_size and ident(a)==ident(z));return raw
        finally:os.close(fd)
    expected=read(q,65)
    need(re.fullmatch(rb"[a-f0-9]{64}\n",expected) is not None)
    raw=read(p,8192)
    need(sha(raw)==expected.decode("ascii").strip())
    return parse_root_bound_projection(raw)

def registered_scope_current(*,projection,ui,binding,server_nonce,clock=time.time):
    """Exact legitimate service NEW read_review_challenge RPC current gate.
    Root peer approved/register/bind proof is independently produced before
    projection; child never receives root connection or arbitrary SQL.
    """
    try:
        need(type(projection) is RootBoundProjection and type(ui) is NativeMetadataReviewUI and type(binding) is ReviewerBinding)
        w=projection.witness;n=server_nonce;need(opaque(n))
        repo=ui._repository;need(type(repo) is MetadataReviewerRepository and repo.native_review_policy_sha==w.identity_policy_sha)
        need(w.reviewer_actor==binding.reviewer_actor and sha(n.encode("ascii"))==w.nonce_sha and now_s(clock)<w.expires_at)
        stored=repo._read_stored(n)
        need(type(stored) is StoredReview)
        c=stored.challenge;v=json.loads(stored.canonical_record.decode("ascii"))["intent"]
        need((c.tenant,c.customer_subject,c.reviewer_actor,c.owner_actor,c.operator_actor,c.worker_actor,c.launch_reviewer_actor,c.broker_actor)==
            (binding.tenant,binding.customer_subject,binding.reviewer_actor,binding.owner_actor,binding.operator_actor,binding.worker_actor,binding.launch_reviewer_actor,binding.proposed_broker_actor))
        need(v["configuration_reviewer_actor"]==binding.a15_reviewer_actor and c.intent_sha==w.intent_sha and c.nonce_sha==w.nonce_sha and c.identity_policy_sha==w.identity_policy_sha and sha(stored.canonical_record)==w.intent_sha)
        need(now_s(clock)<c.expires_at<=w.expires_at<=v["lease_until"])
        # Exact actual canonical intent digest commits native approval, request and scratch;
        # registered scope gate in the SQL RPC denies revoked/mismatched owner/challenge.
        need(v["attempt_state"]=="PRESEND" and v["launch_observed"] is True and v["budget_state"]=="HELD" and v["actual_broker_epoch"] is None and v["broker_binding_present"] is False and v["fixture_only"] is True)
        return True
    except Exception:return False

def _cookie(name,value,age):
    return name+"="+value+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+str(age)

class ReviewerFixtureHTTP:
    """Closed synthetic app boundary. No direct DB, no general route/authority."""
    def __init__(self,*,binding,keys,transactions,exchange,operator_until,server_nonce,clock=time.time):
        require_reviewed_listener()
        need(type(binding) is ReviewerBinding and type(transactions) is FixtureAuthTransactions and type(exchange) is FixtureCodeExchange and type(operator_until) is int and now_s(clock)<operator_until<=now_s(clock)+1800 and opaque(server_nonce))
        self._binding=binding;self._tx=transactions;self._exchange=exchange;self._clock=clock;self._until=operator_until;self._server_nonce=server_nonce
        self._identity=ReviewerNativeIdentityVerifier(binding=binding,keys=keys,redeem_nonce=transactions.redeem_initial,clock=clock)
        self._scope=None;self._bind_lock=threading.Lock()
    def bind_current_scope(self,*,projection,ui):
        # Trusted root host adapter independently verifies actual registration,
        # original current authority/owner/challenge, then root writes handoff.
        # Child also checks actual scoped service RPC; shape alone is denied.
        require_reviewed_listener();now=now_s(self._clock)
        with self._bind_lock:
            need(self._scope is None and type(projection) is RootBoundProjection and now<projection.witness.expires_at<=self._until and registered_scope_current(projection=projection,ui=ui,binding=self._binding,server_nonce=self._server_nonce,clock=self._clock))
            self._scope=(projection,ui)
    def _current_scope(self):
        need(self._scope is not None)
        projection,ui=self._scope
        need(registered_scope_current(projection=projection,ui=ui,binding=self._binding,server_nonce=self._server_nonce,clock=self._clock))
        return projection.witness,self._server_nonce,ui
    def handle(self,*,method,target,host,cookie="",origin=None,content_type=None,body=b""):
        """Only actual fixed decision path/callback. No generic auth route."""
        phase="request_host_target"
        try:
            need(host==UI_HOST and type(target) is str and target.startswith("/") and len(target)<=4096 and all(33<=ord(x)<127 for x in target))
            phase="request_target_parse"
            u=urlsplit(target);need(not u.scheme and not u.netloc and not u.fragment)
            phase="request_cookie_operator_expiry"
            c=cookies(cookie);now=now_s(self._clock);need(now<self._until)
            phase="request_session_lookup"
            session=self._tx.session(c.get(SESSION_COOKIE))
            if u.path==ACTION_PATH and method=="GET" and not u.query and not body:
                if session is None:
                    token=secrets.token_urlsafe(32)
                    a=self._tx.open(purpose=INITIAL_AUTH,binding_token=token,nonce=secrets.token_urlsafe(32),expires_at=min(self._until,now+120))
                    return Reply(303,"INITIAL_AUTH_REQUIRED",location=reviewer_authorization_url(purpose=a.purpose,server_state=a.state,server_nonce=a.nonce,pkce_challenge=a.challenge),cookies=(_cookie(INIT_COOKIE,token,min(120,self._until-now)),))
                if self._scope is None:return Reply(200,"AUTHENTICATED_WAITING_SCOPE","<p>"+WAITING+"</p>")
                w,n,ui=self._current_scope();need(now<w.expires_at)
                rr=ui.get_decision(path=ACTION_PATH,identity=session[0],server_nonce=n)
                return Reply(rr.status,rr.state,rr.html or "")
            if u.path==ACTION_PATH and method=="POST" and not u.query:
                phase="action_preconditions"
                need(session is not None and self._scope is not None and origin==UI_ORIGIN and content_type=="application/x-www-form-urlencoded")
                phase="action_current_scope"
                w,n,ui=self._current_scope();need(now<w.expires_at)
                phase="action_form_validation"
                form=decision_form(body)
                phase="action_durable_ui"
                rr=ui.post_decision(path=ACTION_PATH,identity=session[0],server_nonce=n,form=form)
                if rr.state!="STEP_UP_REQUIRED":return Reply(rr.status,rr.state,rr.html or "")
                # Actual UI recorded explicit action before this separate auth.
                phase="action_stepup_open"
                a=self._tx.open(purpose=DECISION_STEP_UP,binding_token=c[SESSION_COOKIE],nonce=n,expires_at=min(w.expires_at,session[1]))
                phase="action_stepup_redirect"
                return Reply(303,"STEP_UP_REQUIRED",location=reviewer_authorization_url(purpose=a.purpose,server_state=a.state,server_nonce=a.nonce,pkce_challenge=a.challenge))
            if u.path==CALLBACK_PATH and method=="GET" and not body:
                code,state=callback_query(u.query);token_binding=c.get(SESSION_COOKIE) if session is not None else c.get(INIT_COOKIE)
                claim=self._tx.claim(state=state,binding_token=token_binding)
                try:
                    if claim.purpose==INITIAL_AUTH:
                        need(session is None)
                        identity=self._identity.verify(self._exchange.exchange(code,claim),purpose=INITIAL_AUTH,expected_nonce=claim.nonce)
                        need(type(identity) is VerifiedIdentity)
                        until=min(self._until,now_s(self._clock)+300)
                        value=self._tx.make_session(identity,binding=self._binding,expires_at=until)
                        return Reply(303,"INITIAL_AUTHENTICATED",location=ACTION_PATH,cookies=(_cookie(SESSION_COOKIE,value,until-now_s(self._clock)),_cookie(INIT_COOKIE,"",0)))
                    need(claim.purpose==DECISION_STEP_UP and session is not None and self._scope is not None)
                    w,n,ui=self._current_scope();need(now_s(self._clock)<w.expires_at and claim.nonce==n and claim.expires_at<=w.expires_at)
                    rr=ui.complete_step_up(path=CALLBACK_PATH,token=self._exchange.exchange(code,claim),server_nonce=n)
                    # Actual independently reviewed repository is the ONLY
                    # decision authority; local callback status is not one.
                    recorded=rr.state=="METADATA_REVIEW_COMMITTED"
                    need(self._tx.terminal(claim,recorded=recorded))
                    return Reply(rr.status,rr.state,rr.html or "")
                except Exception:
                    self._tx.terminal(claim);raise
            return Reply(404,"HOLD")
        except Exception as error:
            # Local private disposable fixture log only; never print values, exception
            # detail, cookies, target, form, token or request body. No retry.
            if method=="POST" and target==ACTION_PATH:
                try:
                    category=phase
                    if phase=="action_preconditions":
                        if session is None:category="action_no_session"
                        elif self._scope is None:category="action_no_scope"
                        elif origin!=UI_ORIGIN:category=("action_origin_null" if origin=="null" else "action_origin_missing" if origin is None else "action_origin_mismatch")
                        elif content_type!="application/x-www-form-urlencoded":category="action_content_type_mismatch"
                    kind="guard" if type(error) is Hold else "exception"
                    print("REVIEWER_PRIVATE_POST_HOLD "+category+" "+kind,flush=True)
                except Exception:pass
            return Reply(403,"HOLD","<p>Metadata review unavailable. Do not retry automatically.</p>")

def serve_fixture(app,*,bind_ip,ui_cidr,cert_path,key_path,expected_ui_cert_sha):
    """Proposed fixed private fixture listener. No invocation from this source.
    Trusted independently reviewed scope supplies exact IP/CA/cert and root
    fixture approval; future operator owns process and bounded shutdown.
    """
    require_reviewed_listener();need(type(app) is ReviewerFixtureHTTP and hex64(expected_ui_cert_sha))
    ip=IPv4Address(bind_ip);n=IPv4Network(ui_cidr,strict=True)
    need(str(ip)==bind_ip and ip in n and ip not in (n.network_address,n.broadcast_address) and any(n.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    for path in (cert_path,key_path):
        p=Path(path);need(p.is_absolute() and p.exists() and p.resolve()==p and not p.is_symlink())
        st=p.stat();need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode) in (0o400,0o440) and 0<st.st_size<=65536)
    raw=Path(cert_path).read_bytes();need(sha(raw)==expected_ui_cert_sha)
    cert=x509.load_pem_x509_certificate(raw);san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    now=datetime.now(timezone.utc);need(san==[UI_HOST] and cert.not_valid_before_utc<=now<cert.not_valid_after_utc)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(str(cert_path),str(key_path))
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def setup(self):
            self.request.settimeout(8)
            super().setup()
        def log_message(self,*args):pass
        def log_request(self,*args):pass
        def log_error(self,*args):pass
        def _single(self,name):
            values=self.headers.get_all(name,[])
            need(len(values)<=1);return values[0] if values else None
        def _handle(self):
            try:
                need(self.command in ("GET","POST") and not self._single("Transfer-Encoding"))
                need(not any(h.lower().startswith("x-forwarded-") or h.lower() in ("forwarded","authorization","x-reviewer-actor") for h in self.headers))
                length=self._single("Content-Length")
                if self.command=="POST":
                    need(type(length) is str and re.fullmatch(r"[0-9]{1,4}",length) is not None and 0<int(length)<=2048)
                    body=self.rfile.read(int(length));need(len(body)==int(length))
                else:
                    need(length in (None,"0"));body=b""
                reply=app.handle(method=self.command,target=self.path,host=self._single("Host"),cookie=self._single("Cookie") or "",origin=self._single("Origin"),content_type=self._single("Content-Type"),body=body)
                need(type(reply) is Reply)
                raw=reply.body.encode("utf-8")
                self.send_response(reply.status)
                for k,v in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(raw))),("Cache-Control","no-store"),("Referrer-Policy","same-origin"),("X-Content-Type-Options","nosniff"),("Content-Security-Policy","default-src 'none'; form-action 'self' "+ISSUER+"/protocol/openid-connect/auth; frame-ancestors 'none'"),("X-SMARTON-REVIEW-STATE",reply.state),("Connection","close")):self.send_header(k,v)
                if reply.location:
                    need(reply.location==ACTION_PATH or reply.location.startswith(ISSUER+"/protocol/openid-connect/auth?"))
                    self.send_header("Location",reply.location)
                for value in reply.cookies:self.send_header("Set-Cookie",value)
                self.end_headers();self.wfile.write(raw)
                if self.command=="POST" and self.path==ACTION_PATH:
                    try:
                        redirect=("issuer_exact" if reply.location and reply.location.startswith(ISSUER+"/protocol/openid-connect/auth?") else "same_action" if reply.location==ACTION_PATH else "none" if reply.location is None else "other")
                        print("REVIEWER_PRIVATE_POST_RESPONSE "+redirect+" referrer_same_origin csp_exact_issuer_auth",flush=True)
                    except Exception:pass
            except Exception:
                # No code/state/nonce/token/request logs or exception detail.
                self.close_connection=True
                return
            self.close_connection=True
        do_GET=_handle
        do_POST=_handle
    server=HTTPServer((bind_ip,443),Handler);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    try:server.serve_forever(poll_interval=.1)
    finally:server.server_close()
