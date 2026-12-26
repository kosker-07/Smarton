"""Fixed private native product-test login and explicit precursor only.

No real customer account, business database, metadata action/receipt, claim,
enrollment, epoch, provider or publication. Local SQLite rows are synthetic
auth/session and explicit precursor evidence, never product consent authority.
"""
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit,parse_qs,urlencode
from http.client import HTTPSConnection
from pathlib import Path
import base64,hmac,json,os,re,secrets,socket,sqlite3,ssl,stat,time,threading,jwt
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_der_public_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding,_object,_REQUIRED
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CALLBACK
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,NativePrecursorApproval,activation_guard,need,digest,canonical,hex64
MODES={"customer":(CUSTOMER_ORIGIN,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,"/consent","customer_subject","customer_external_sub","CONSENT_PRECURSOR"),"reviewer":(REVIEW_ORIGIN,AUDIENCE,CALLBACK,"/review/decision","metadata_reviewer_actor","reviewer_external_sub","REVIEW_PRECURSOR")}
TOKEN_PATH=urlsplit(ISSUER).path+"/protocol/openid-connect/token"
AUTH=ISSUER+"/protocol/openid-connect/auth"
INIT="__Host-product-test-init";SESSION="__Host-product-test-session"
def opaque(v):return type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",v) is not None
def token():return secrets.token_urlsafe(32)
def sha(s):return digest(s.encode("ascii"))
def cookie(n,v,age):return n+"="+v+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+str(age)
def cookies(raw):
    if not raw:return {}
    need(type(raw) is str and len(raw)<=512);out={}
    for item in raw.split(";"):
        k,sep,v=item.strip().partition("=");need(sep=="=" and k in (INIT,SESSION) and k not in out and opaque(v));out[k]=v
    return out
def fields(raw,required,limit):
    need(type(raw) is str and 0<len(raw)<=limit)
    v=parse_qs(raw,strict_parsing=True,keep_blank_values=True,max_num_fields=len(required),encoding="ascii",errors="strict")
    need(set(v)==set(required) and all(len(x)==1 for x in v.values()))
    return {k:x[0] for k,x in v.items()}
@dataclass(frozen=True,slots=True,repr=False)
class Reply:
    status:int
    state:str
    body:str=""
    location:str|None=None
    cookies:tuple=()
class LocalPrecursorStore:
    """One new file; no business DB. Durable digest-only state, no code/JWT."""
    def __init__(self,path,*,clock=time.time):
        p=Path(path);s=p.parent.lstat();need(p.is_absolute() and p.parent.resolve()==p.parent and stat.S_ISDIR(s.st_mode) and (s.st_uid,stat.S_IMODE(s.st_mode))==(os.geteuid(),0o700))
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);a=os.fstat(fd);os.close(fd);self._id=(a.st_dev,a.st_ino);self._p=p;self._clock=clock
        c=self._db()
        try:c.executescript("""CREATE TABLE auth(mode TEXT PRIMARY KEY,state_sha TEXT UNIQUE,nonce_sha TEXT UNIQUE,pkce_sha TEXT,binding_sha TEXT,until_at INTEGER,phase TEXT CHECK(phase IN ('OPEN','CLAIMED','VERIFIED')));
        CREATE TABLE sessions(mode TEXT PRIMARY KEY,cookie_sha TEXT UNIQUE,actor TEXT,until_at INTEGER);
        CREATE TABLE form(mode TEXT PRIMARY KEY,state_sha TEXT UNIQUE,csrf_sha TEXT UNIQUE,session_sha TEXT,until_at INTEGER);
        CREATE TABLE precursor(mode TEXT PRIMARY KEY,actor TEXT,choice TEXT,action_sha TEXT UNIQUE,at INTEGER);""")
        finally:c.close()
        self._pending={};self._lock=threading.Lock()
    def _db(self):
        s=self._p.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode),s.st_nlink)==(*self._id,os.geteuid(),0o600,1))
        c=sqlite3.connect(self._p.as_uri()+"?mode=rw",uri=True,timeout=3,isolation_level="IMMEDIATE")
        c.execute("PRAGMA journal_mode=DELETE");c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA trusted_schema=OFF");c.execute("PRAGMA secure_delete=ON");return c
    def now(self):return int(self._clock())
    def begin(self,mode,binding,until):
        need(mode in MODES and opaque(binding) and self.now()<until<=self.now()+300)
        state,nonce,verifier=token(),token(),token();challenge=base64.urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
        with self._lock:
            c=self._db()
            try:
                with c:c.execute("BEGIN IMMEDIATE");c.execute("INSERT INTO auth VALUES(?,?,?,?,?,?,'OPEN')",(mode,sha(state),sha(nonce),sha(verifier),sha(binding),until))
                self._pending[mode]=(nonce,verifier)
            finally:c.close()
        return state,nonce,challenge
    def claim(self,mode,binding,state):
        need(mode in MODES and opaque(binding) and opaque(state));now=self.now()
        with self._lock:
            c=self._db()
            try:
                with c:
                    c.execute("BEGIN IMMEDIATE")
                    r=c.execute("SELECT state_sha,nonce_sha,pkce_sha,binding_sha,until_at,phase FROM auth WHERE mode=?",(mode,)).fetchone()
                    pending=self._pending.get(mode)
                    need(r is not None and pending is not None and r== (sha(state),sha(pending[0]),sha(pending[1]),sha(binding),r[4],"OPEN") and now<r[4])
                    need(c.execute("UPDATE auth SET phase='CLAIMED' WHERE mode=? AND phase='OPEN'",(mode,)).rowcount==1)
                del self._pending[mode]
                return pending[0],pending[1],r[4]
            finally:c.close()
    def redeem(self,mode,nonce):
        if not opaque(nonce):return False
        c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                return c.execute("UPDATE auth SET phase='VERIFIED' WHERE mode=? AND nonce_sha=? AND phase='CLAIMED' AND until_at>?",(mode,sha(nonce),self.now())).rowcount==1
        finally:c.close()
    def session(self,mode,identity,actor,tenant,until):
        need(type(identity) is VerifiedIdentity and (identity.tenant,identity.subject,identity.mfa)==(tenant,actor,True) and self.now()<until)
        value=token();c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE");need(c.execute("SELECT phase FROM auth WHERE mode=?",(mode,)).fetchone()==("VERIFIED",))
                c.execute("INSERT INTO sessions VALUES(?,?,?,?)",(mode,sha(value),actor,until))
        finally:c.close()
        return value
    def current(self,mode,value,actor):
        if not opaque(value):return None
        c=self._db()
        try:r=c.execute("SELECT actor,until_at FROM sessions WHERE mode=? AND cookie_sha=?",(mode,sha(value))).fetchone()
        finally:c.close()
        return r[1] if r and r[0]==actor and self.now()<r[1] else None
    def open_form(self,mode,session,actor):
        until=self.current(mode,session,actor);need(until is not None);state,csrf=token(),token();c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                need(c.execute("SELECT count(*) FROM precursor WHERE mode=?",(mode,)).fetchone()==(0,))
                c.execute("INSERT INTO form VALUES(?,?,?,?,?)",(mode,sha(state),sha(csrf),sha(session),until))
        finally:c.close()
        return state,csrf
    def consume(self,mode,session,actor,state,csrf,choice):
        need(mode in MODES and all(opaque(x) for x in (session,state,csrf)) and choice==MODES[mode][6])
        c=self._db()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE");now=self.now()
                sess=c.execute("SELECT actor,until_at FROM sessions WHERE mode=? AND cookie_sha=?",(mode,sha(session))).fetchone()
                r=c.execute("SELECT state_sha,csrf_sha,session_sha,until_at FROM form WHERE mode=?",(mode,)).fetchone()
                need(sess is not None and r is not None and sess[0]==actor and now<sess[1] and now<r[3]<=sess[1] and r[:3]==(sha(state),sha(csrf),sha(session)))
                if mode=="reviewer":need(c.execute("SELECT count(*) FROM precursor WHERE mode='customer'").fetchone()==(1,))
                c.execute("INSERT INTO precursor VALUES(?,?,?,?,?)",(mode,actor,choice,sha(state),now))
                need(c.execute("DELETE FROM form WHERE mode=?",(mode,)).rowcount==1)
            return True
        finally:c.close()
CALLBACK_PHASES=frozenset(("callback_validate","callback_claim","callback_exchange","callback_verifier_setup","callback_verify","callback_session","callback_redirect"))
EXCHANGE_PHASES=frozenset(("unobserved","input","tcp_connect","tls_handshake","leaf_pin","request","response","status_content_type","bounded_body","json_decode","id_token_shape","complete"))
TOKEN_CONTRACT_FIELDS=frozenset(("compact","header_rs256","key_known","required_all","auth_time_present","issuer_match","audience_match","azp_match","subject_match","nonce_match","acr_two","mfa_present","exact_pwd_mfa","time_types","time_fresh","signature_registered_claims"))
def token_contract(value,*,audience,subject,nonce,keys,now):
    """Non-authorizing local token-contract observation; no nonce redemption.
    Never return claims, key IDs, errors or token bytes. Existing verifier
    below independently performs its unchanged signature/nonce/identity gate.
    """
    out={k:False for k in TOKEN_CONTRACT_FIELDS}
    try:
        if type(value) is not str or len(value)>16384 or re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",value) is None:return out
        out["compact"]=True
        h,p,_=value.split(".");header=_object(h);raw=_object(p)
        out["header_rs256"]=set(header)<={"alg","kid","typ"} and header.get("alg")=="RS256" and ("typ" not in header or header["typ"]=="JWT")
        kid=header.get("kid");out["key_known"]=type(kid) is str and kid in keys
        out["required_all"]=all(k in raw for k in _REQUIRED);out["auth_time_present"]="auth_time" in raw
        out["issuer_match"]=raw.get("iss")==ISSUER
        aud=raw.get("aud");out["audience_match"]=aud==audience or type(aud) is list and aud==[audience]
        out["azp_match"]="azp" not in raw or raw["azp"]==audience
        out["subject_match"]=raw.get("sub")==subject;out["nonce_match"]=type(raw.get("nonce")) is str and hmac.compare_digest(raw["nonce"],nonce)
        out["acr_two"]=raw.get("acr")=="2"
        amr=raw.get("amr");out["mfa_present"]=type(amr) is list and "mfa" in amr;out["exact_pwd_mfa"]=type(amr) is list and len(amr)==2 and all(type(x) is str for x in amr) and set(amr)=={"pwd","mfa"}
        exp,iat,auth=(raw.get(k) for k in ("exp","iat","auth_time"));out["time_types"]=all(type(t) is int and 0<t<2**53 for t in (exp,iat,auth))
        out["time_fresh"]=out["time_types"] and auth<=iat<=now<exp and now-auth<=300 and exp-iat<=600 and now-iat<=600
        if out["header_rs256"] and out["key_known"]:
            try:out["signature_registered_claims"]=jwt.decode(value,keys[kid],algorithms=["RS256"],issuer=ISSUER,audience=audience,options={"require":list(_REQUIRED)})==raw
            except Exception:pass
    except Exception:pass
    return out
def callback_diagnostic():
    return {"phase":"callback_validate","exchange_phase":"unobserved","http_status":None,"tls_peer_verified":False,"leaf_pin_verified":False,"json_content_type":False,"bounded_body":False,"id_token_shape":False,"token_type_bearer":False,"claim_contract":None,"verified":False,"redeem_attempted":False,"redeemed":False}
class PinnedIssuerExchange:
    def __init__(self,approval,*,ca_pem,cert_pem,secrets_by_mode):
        activation_guard();need(type(approval) is NativePrecursorApproval and set(secrets_by_mode)==set(MODES))
        v=approval.record();need(digest(ca_pem)==v["issuer_ca_sha"] and digest(cert_pem)==v["issuer_cert_sha"] and all(type(s) is str and re.fullmatch(r"[A-Za-z0-9_-]{43,120}",s) is not None for s in secrets_by_mode.values()))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_verify_locations(cadata=ca_pem.decode("ascii"));need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
        self._ctx=ctx;self._ip=v["issuer_ui_ip"];self._cert=digest(x509.load_pem_x509_certificate(cert_pem).public_bytes(Encoding.DER));self._secrets=dict(secrets_by_mode)
    def exchange(self,mode,code,verifier,diagnostic=None):
        def mark(key,value):
            if diagnostic is not None:diagnostic[key]=value
        mark("exchange_phase","input");need(mode in MODES and type(code) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,2048}",code) is not None and opaque(verifier))
        origin,aud,callback,*_=MODES[mode];owner=self
        class Fixed(HTTPSConnection):
            def connect(self):
                mark("exchange_phase","tcp_connect");s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(5)
                try:
                    s.connect((owner._ip,443));mark("exchange_phase","tls_handshake");self.sock=owner._ctx.wrap_socket(s,server_hostname=urlsplit(ISSUER).hostname)
                    mark("tls_peer_verified",True);mark("exchange_phase","leaf_pin");need(digest(self.sock.getpeercert(binary_form=True))==owner._cert);mark("leaf_pin_verified",True)
                except BaseException:
                    if self.sock:self.sock.close()
                    s.close();raise
        c=Fixed(urlsplit(ISSUER).hostname,443,context=self._ctx,timeout=5)
        try:
            body=urlencode(dict(grant_type="authorization_code",code=code,client_id=aud,client_secret=self._secrets[mode],redirect_uri=callback,code_verifier=verifier)).encode("ascii")
            mark("exchange_phase","request");c.request("POST",TOKEN_PATH,body=body,headers={"Accept":"application/json","Content-Type":"application/x-www-form-urlencoded","Cache-Control":"no-store","Connection":"close"})
            mark("exchange_phase","response");r=c.getresponse();mark("http_status",r.status if type(r.status) is int and 100<=r.status<=599 else None)
            mark("exchange_phase","status_content_type");mark("json_content_type",r.getheader("Content-Type","").split(";")[0].strip().lower()=="application/json")
            need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip().lower()=="application/json")
            mark("exchange_phase","bounded_body");raw=r.read(65537);need(0<len(raw)<=65536);mark("bounded_body",True)
            def unique(items):
                o={}
                for k,v in items:need(k not in o);o[k]=v
                return o
            mark("exchange_phase","json_decode");data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique);mark("exchange_phase","id_token_shape");mark("token_type_bearer",type(data) is dict and type(data.get("token_type")) is str and data["token_type"].lower()=="bearer");need(type(data) is dict and type(data.get("id_token")) is str and 0<len(data["id_token"])<=16384)
            mark("id_token_shape",True);mark("exchange_phase","complete");return data["id_token"]
        finally:c.close()
class NativePrecursorApp:
    def __init__(self,approval,*,store,exchange,keys,expected_key_policy_sha):
        activation_guard();need(type(approval) is NativePrecursorApproval and type(store) is LocalPrecursorStore and type(exchange) is PinnedIssuerExchange and type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(v,RSAPublicKey) and v.key_size>=2048 for k,v in keys.items()))
        v=approval.record();policy={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":approval.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[v["customer_external_sub"],v["reviewer_external_sub"]],"public":{k:digest(kv.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,kv in keys.items()}}
        need(hex64(expected_key_policy_sha) and digest(canonical(policy))==expected_key_policy_sha)
        self._v=v;self._store=store;self._exchange=exchange;self._keys=dict(keys)
    def handle(self,*,host,method,target,cookie_header="",origin=None,content_type=None,body=b""):
        diagnostic=None
        try:
            mode=next(m for m,config in MODES.items() if urlsplit(config[0]).hostname==host)
            site,aud,callback,action,actor_key,external_key,choice=MODES[mode];actor=self._v["actors"][actor_key];now=self._store.now();need(now<self._v["expires_at"])
            need(type(target) is str and target.startswith("/") and len(target)<=4096 and all(33<=ord(x)<127 for x in target))
            u=urlsplit(target);need(not u.scheme and not u.netloc and not u.fragment);c=cookies(cookie_header)
            session=c.get(SESSION)
            if u.path=="/login" and method=="GET" and not u.query and not body:
                need(session is None);binding=token();until=min(self._v["expires_at"],now+120);state,nonce,challenge=self._store.begin(mode,binding,until)
                location=AUTH+"?"+urlencode(dict(client_id=aud,response_type="code",scope="openid",redirect_uri=callback,state=state,nonce=nonce,code_challenge=challenge,code_challenge_method="S256",acr_values="2",prompt="login",max_age="0"))
                return Reply(303,"INITIAL_NATIVE_LOGIN_REQUIRED",location=location,cookies=(cookie(INIT,binding,until-now),))
            if u.path==urlsplit(callback).path and method=="GET" and not body:
                diagnostic=callback_diagnostic();need(session is None);need(len(u.query)<=4096)
                try:q=fields(u.query,("code","state","iss","session_state"),4096)
                except Exception:q=fields(u.query,("code","state","iss"),4096)
                need(q["iss"]==ISSUER);diagnostic["phase"]="callback_claim";nonce,verifier,until=self._store.claim(mode,c.get(INIT),q["state"])
                diagnostic["phase"]="callback_exchange";value=self._exchange.exchange(mode,q["code"],verifier,diagnostic=diagnostic)
                diagnostic["claim_contract"]=token_contract(value,audience=aud,subject=self._v[external_key],nonce=nonce,keys=self._keys,now=self._store.now())
                diagnostic["phase"]="callback_verifier_setup"
                def redeem(n):
                    diagnostic["redeem_attempted"]=True
                    result=self._store.redeem(mode,n);diagnostic["redeemed"]=result is True;return result
                verifier_obj=OIDCIdentityVerifier(issuer=ISSUER,audience=aud,keys=self._keys,bindings={self._v[external_key]:SubjectBinding(self._v["tenant"],actor)},mfa_acr={"2"},redeem_nonce=redeem,clock=self._store._clock,max_auth_age=300,max_token_age=600)
                diagnostic["phase"]="callback_verify";identity=verifier_obj.verify(value,expected_nonce=nonce);diagnostic["verified"]=type(identity) is VerifiedIdentity;need(type(identity) is VerifiedIdentity)
                diagnostic["phase"]="callback_session";remaining=min(self._v["expires_at"],self._store.now()+300)
                session=self._store.session(mode,identity,actor,self._v["tenant"],remaining)
                diagnostic["phase"]="callback_redirect";return Reply(303,"NATIVE_IDENTITY_VERIFIED",location=action,cookies=(cookie(SESSION,session,remaining-self._store.now()),cookie(INIT,"",0)))
            if u.path==action and method=="GET" and not u.query and not body:
                need(self._store.current(mode,session,actor) is not None)
                state,csrf=self._store.open_form(mode,session,actor)
                return Reply(200,"EXPLICIT_PRECURSOR_REQUIRED",'<h1>Synthetic product test — no product authority</h1><form method="POST" action="'+action+'"><input type="hidden" name="state_token" value="'+state+'"><input type="hidden" name="csrf_token" value="'+csrf+'"><button name="choice" value="'+choice+'">Record explicit test precursor</button></form>')
            if u.path==action and method=="POST" and not u.query:
                need(origin==site and content_type=="application/x-www-form-urlencoded" and self._store.current(mode,session,actor) is not None and type(body) is bytes)
                q=fields(body.decode("ascii"),("state_token","csrf_token","choice"),2048)
                need(self._store.consume(mode,session,actor,q["state_token"],q["csrf_token"],q["choice"]))
                return Reply(200,"TEST_PRECURSOR_RECORDED_NO_AUTHORITY","<p>Explicit synthetic precursor recorded. No product consent receipt or provider authority.</p>")
            return Reply(404,"HOLD")
        except Exception:
            if diagnostic is not None:
                try:print("PRODUCT_TEST_NATIVE_CALLBACK_DIAGNOSTIC "+json.dumps(diagnostic,sort_keys=True),flush=True)
                except Exception:pass
            return Reply(403,"HOLD","<p>Test precursor unavailable. Do not retry automatically.</p>")

def load_protected_app(*,expected_approval_sha,expected_key_policy_sha):
    """Exact one-way root-approved read-only mount; no caller/HTTP config."""
    from internal.runtime.current115_product_test_native_identity import parse_approval
    activation_guard();need(os.geteuid()!=0 and hex64(expected_approval_sha) and hex64(expected_key_policy_sha))
    root=Path("/run/smarton-product-test-native-app")
    # Actual protected mount, not merely owner/mode: exact one ro record.
    records=[]
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        f=line.split(' ');need(len(f)>=10 and '-' in f and f.index('-')>=6 and len(f)==f.index('-')+4)
        if f[4]==str(root):records.append(f[5].split(','))
    need(len(records)==1 and records[0].count('ro')==1 and 'rw' not in records[0])
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s=os.fstat(d);need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,os.getegid(),0o750))
        need(set(os.listdir(d))=={"approval.json","keys.json","issuer-ca.pem","issuer-cert.pem","customer-client-secret","reviewer-client-secret","ui-cert.pem","ui-key.pem"})
        def rd(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);z=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(z));return raw
            finally:os.close(fd)
        approval=parse_approval(rd("approval.json",16384),expected_sha=expected_approval_sha,now=int(time.time()))
        keys_raw=rd("keys.json",16384)
        def pairs(items):
            out={}
            for k,v in items:need(k not in out);out[k]=v
            return out
        material=json.loads(keys_raw.decode("ascii"),object_pairs_hook=pairs);need(type(material) is dict and keys_raw==canonical(material) and 1<=len(material)<=4)
        keys={}
        for kid,encoded in material.items():
            der=base64.b64decode(encoded,validate=True);need(base64.b64encode(der).decode()==encoded)
            keys[kid]=load_der_public_key(der)
        ca=rd("issuer-ca.pem",65536);cert=rd("issuer-cert.pem",65536)
        secrets_by_mode={"customer":rd("customer-client-secret",120).decode("ascii"),"reviewer":rd("reviewer-client-secret",120).decode("ascii")}
        ui_cert=rd("ui-cert.pem",65536);rd("ui-key.pem",65536)
        need(digest(ui_cert)==approval.record()["ui_cert_sha"])
        leaf=x509.load_pem_x509_certificate(ui_cert);need(set(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))=={urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname})
        exchange=PinnedIssuerExchange(approval,ca_pem=ca,cert_pem=cert,secrets_by_mode=secrets_by_mode)
        store=LocalPrecursorStore(Path("/run/smarton-product-test-native-state/precursor.sqlite"))
        app=NativePrecursorApp(approval,store=store,exchange=exchange,keys=keys,expected_key_policy_sha=expected_key_policy_sha)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(root/"ui-cert.pem",root/"ui-key.pem")
        return app,ctx,approval
    finally:os.close(d)
def serve_private(*,expected_approval_sha,expected_key_policy_sha):
    """Only reviewed scratch invocation; no actual server under empty pins."""
    from http.server import BaseHTTPRequestHandler,HTTPServer
    app,ctx,approval=load_protected_app(expected_approval_sha=expected_approval_sha,expected_key_policy_sha=expected_key_policy_sha)
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def setup(self):self.request.settimeout(8);super().setup()
        def log_message(self,*args):pass
        def log_request(self,*args):pass
        def log_error(self,*args):pass
        def single(self,name):
            v=self.headers.get_all(name,[]);need(len(v)<=1);return v[0] if v else None
        def handle_request(self):
            try:
                need(self.command in ("GET","POST") and not self.single("Transfer-Encoding") and not any(k.lower().startswith("x-forwarded-") or k.lower() in ("forwarded","authorization","x-reviewer-actor") for k in self.headers))
                length=self.single("Content-Length")
                if self.command=="POST":
                    need(type(length) is str and re.fullmatch(r"[0-9]{1,4}",length) is not None and 0<int(length)<=2048);body=self.rfile.read(int(length));need(len(body)==int(length))
                else:need(length in (None,"0"));body=b""
                reply=app.handle(host=self.single("Host"),method=self.command,target=self.path,cookie_header=self.single("Cookie") or "",origin=self.single("Origin"),content_type=self.single("Content-Type"),body=body)
                raw=reply.body.encode("utf-8");self.send_response(reply.status)
                for k,v in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(raw))),("Cache-Control","no-store"),("Referrer-Policy","same-origin"),("X-Content-Type-Options","nosniff"),("Content-Security-Policy","default-src 'none'; form-action 'self' "+AUTH+"; frame-ancestors 'none'"),("X-SMARTON-PRODUCT-TEST-STATE",reply.state),("Connection","close")):self.send_header(k,v)
                if reply.location:
                    need(reply.location in ("/consent","/review/decision") or reply.location.startswith(AUTH+"?"));self.send_header("Location",reply.location)
                for value in reply.cookies:self.send_header("Set-Cookie",value)
                self.end_headers();self.wfile.write(raw)
            except Exception:pass
            self.close_connection=True
        do_GET=handle_request;do_POST=handle_request
    server=HTTPServer((approval.record()["app_ui_ip"],443),Handler);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    try:server.serve_forever(poll_interval=.1)
    finally:server.server_close()
if __name__=="__main__":
    try:
        import sys
        need(len(sys.argv)==3);serve_private(expected_approval_sha=sys.argv[1],expected_key_policy_sha=sys.argv[2])
    except Exception:raise SystemExit(78)
