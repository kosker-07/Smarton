"""Dormant distinct post-START fresh native customer session app.

No request/START/claim/launch/provider routes. The reviewed independent host
must mount exactly four archived auth roles on the existing business scratch,
prove old-session retirement, freshly enroll the customer identity in the new
issuer (not the old native app or preliminary reviewer-only process), and
retain protected same-live session witness custody. There is no enabled host.
"""
from dataclasses import dataclass
from hashlib import sha256
from threading import RLock
from urllib.parse import urlsplit,urlencode
import time,re,json,os,stat,base64
from pathlib import Path
from ipaddress import ip_network
from types import SimpleNamespace
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.runtime.railway_mtls_customer import verified_mtls_factory
from internal.runtime.current115_product_test_canonical_binding import DB_HOST
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.auth.oidc_callback import AuthorizationCoordinator,CallbackResult,_COOKIE
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,_digest as challenge_digest
from internal.auth.oidc_identity import SubjectBinding
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.contracts.service import Context
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_exchange import CustomerCodeExchange,Reply,AUTH,token,opaque,cookie,fields
from internal.runtime.current115_product_test_native_identity import NativePrecursorApproval,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE,CUSTOMER_ORIGIN
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,need,hexn

AUTH_ROLES=frozenset(("oidc_challenge_runtime","session_issuer","session_resolver","session_revoker"))
BIND="__Host-product-test-post-start-bind"
SESSION="__Host-product-test-post-start-session"
CURRENT="/post-start/session"
REVIEWED_FRESH_CUSTOMER_APP_PINS=()
AUTH_MOUNT=Path("/run/smarton-product-test-post-start-customer-auth")
MATERIAL_PURPOSE="SMARTON_PRODUCT_TEST_POST_START_FRESH_CUSTOMER_AUTH_V1"
TLS_FIELDS=("db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha")
CHALLENGE_DIGEST_FIELDS=("state","nonce","pkce","browser","provider")

def gate():
    # Separate future host, exact four-role material and independent native
    # observation not reviewed. Not the preliminary or old request gate.
    need(False)

def auth_route(*,host,scheme,method,target,body):
    """Only fixed authentication GET paths, never a request mutation."""
    need(host==urlsplit(CUSTOMER_ORIGIN).hostname and scheme=="https" and method=="GET")
    need(type(body) is bytes and not body and type(target) is str and target.startswith("/") and len(target)<=4096 and all(33<=ord(x)<127 for x in target))
    u=urlsplit(target);need(not u.scheme and not u.netloc and not u.fragment)
    if u.path==urlsplit(CUSTOMER_CALLBACK).path:return "callback",u.query
    need(not u.query and u.path in ("/login",CURRENT))
    return ("login" if u.path=="/login" else "current"),""

def _cookies(raw):
    if not raw:return {}
    need(type(raw) is str and len(raw)<=4096);out={}
    for term in raw.split(";"):
        k,sep,v=term.strip().partition("=");need(sep=="=" and k in (BIND,SESSION,_COOKIE) and k not in out)
        need((k==_COOKIE and re.fullmatch(r"[A-Za-z0-9_-]{1,1024}",v) is not None) or (k!=_COOKIE and opaque(v)));out[k]=v
    return out

def _h_text(value):
    return sha256(value.encode("ascii")).hexdigest()

def validate_fresh_scope(*,binding,phase1,identity,old_identity,native_policy_sha,keys,old_key_fingerprints,
                         old_tls_fingerprints,fresh_tls_fingerprints,old_public_until,expires_at,now):
    """Pure metadata comparison, never an independent signature/custody proof."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.binding_sha==binding.digest and phase1.execution_authorized is False)
    need(type(identity) is NativePrecursorApproval and hexn(native_policy_sha,64))
    b=binding.record();i=identity.record()
    need(type(old_identity) is NativePrecursorApproval and old_identity.digest==b["identity_approval_sha"])
    old=old_identity.record();need(i["identity_db_cluster"]!=old["identity_db_cluster"])
    new_nets=[ip_network(i[k]) for k in ("db_cidr","ui_cidr")]
    prior=[ip_network(old[k]) for k in ("db_cidr","ui_cidr")]+[ip_network(b["business_cidr"])]
    need(all(not x.overlaps(y) for x in new_nets for y in prior))
    need((i["tenant"],i["actors"])==(b["tenant"],b["actors"]) and identity.digest!=b["identity_approval_sha"] and native_policy_sha!=b["native_key_policy_sha"])
    need(len({i["customer_external_sub"],i["reviewer_external_sub"],b["customer_external_sub"],b["reviewer_external_sub"]})==4)
    need(type(now) is type(expires_at) is type(old_public_until) is int and now<expires_at<=min(old_public_until,i["expires_at"],phase1.deadline_us//1_000_000,now+120))
    need(type(keys) is dict and 1<=len(keys)<=4 and all(type(k) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",k) is not None and isinstance(x,RSAPublicKey) and x.key_size>=2048 for k,x in keys.items()))
    # The independently observed old issuer signing SPKI map must reconstruct
    # the historical native policy binding exactly; a changed kid/approval
    # alone does not mean new key material.
    need(type(old_key_fingerprints) is tuple and 1<=len(old_key_fingerprints)<=4 and all(type(x) is tuple and len(x)==2 and type(x[0]) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",x[0]) is not None and hexn(x[1],64) for x in old_key_fingerprints))
    old_public=dict(old_key_fingerprints);need(len(old_public)==len(old_key_fingerprints))
    old_policy={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":old_identity.digest,"issuer":ISSUER,
        "audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[old["customer_external_sub"],old["reviewer_external_sub"]],"public":old_public}
    need(digest(canonical(old_policy))==b["native_key_policy_sha"])
    # Both old and new TLS raw hashes must match their exact protected
    # native approvals, and independently observed certificate public-key
    # fingerprints must be disjoint too (even if encoding or leaf changed).
    def tls_fingerprints(values,approval):
        need(type(values) is tuple and len(values)==len(TLS_FIELDS) and all(type(x) is tuple and len(x)==3 and x[0] in TLS_FIELDS and hexn(x[1],64) and hexn(x[2],64) for x in values))
        need(tuple(x[0] for x in values)==TLS_FIELDS and all(x[1]==approval[x[0]] for x in values))
        return ({x[1] for x in values},{x[2] for x in values})
    old_raw,old_tls=tls_fingerprints(old_tls_fingerprints,old);new_raw,new_tls=tls_fingerprints(fresh_tls_fingerprints,i)
    need(old_raw.isdisjoint(new_raw) and old_tls.isdisjoint(new_tls))
    policy={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":ISSUER,
        "audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[i["customer_external_sub"],i["reviewer_external_sub"]],
        "public":{k:digest(x.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)) for k,x in keys.items()}}
    need(digest(canonical(policy))==native_policy_sha and (set(old_public.values())|old_tls).isdisjoint(set(policy["public"].values())|new_tls))
    return i

def parse_auth_material(raw,*,expected_sha,binding,phase1,identity,native_policy_sha,expires_at):
    """Exact staged role material comparison. No credential bytes or I/O."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.binding_sha==binding.digest and type(identity) is NativePrecursorApproval)
    need(type(raw) is bytes and 0<len(raw)<=16384 and hexn(expected_sha,64) and digest(raw)==expected_sha)
    def unique(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(type(v) is dict and set(v)=={"purpose","binding_sha","phase1_commitment","identity_approval_sha","native_policy_sha","expires_at","db_ca_sha","client_issuer_dn","roles"} and raw==canonical(v))
    need((v["purpose"],v["binding_sha"],v["phase1_commitment"],v["identity_approval_sha"],v["native_policy_sha"],v["expires_at"])==
         (MATERIAL_PURPOSE,binding.digest,phase1.commitment,identity.digest,native_policy_sha,expires_at))
    need(hexn(native_policy_sha,64) and type(expires_at) is int and hexn(v["db_ca_sha"],64))
    need(type(v["client_issuer_dn"]) is str and re.fullmatch(r"/?CN=[A-Za-z0-9_.-]{1,96}",v["client_issuer_dn"]) is not None)
    need(type(v["roles"]) is dict and set(v["roles"])==AUTH_ROLES)
    for role,m in v["roles"].items():need(type(m) is dict and set(m)=={"cert_sha","key_sha","password_sha"} and all(hexn(x,64) for x in m.values()))
    return v

def _auth_factories(*,binding,phase1,identity,native_policy_sha,expires_at,expected_material_sha):
    # Fixed separate mount, no requester/owner profile; reproduce the
    # previously tested archived role file/mTLS/session-user checks.
    gate();need(os.geteuid()!=0 and not any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_")) for k in os.environ))
    b=binding.record();need(b["business_db_host"]==DB_HOST and int(time.time())<expires_at)
    records=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(AUTH_MOUNT):records.append(f[5].split(","))
    need(len(records)==1 and records[0].count("ro")==1 and "rw" not in records[0])
    fd=os.open(AUTH_MOUNT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,os.getegid(),0o750))
        def rd(name,limit,uid,gid,mode):
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
            try:
                a=os.fstat(f);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(uid,gid,mode,1) and 0<a.st_size<=limit)
                raw=os.pread(f,limit+1,0);z=os.fstat(f)
                identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and identity(a)==identity(z));return raw
            finally:os.close(f)
        material=parse_auth_material(rd("role-material.json",16384,0,os.getegid(),0o440),expected_sha=expected_material_sha,
            binding=binding,phase1=phase1,identity=identity,native_policy_sha=native_policy_sha,expires_at=expires_at)
        need(digest(rd("db-ca.pem",65536,0,os.getegid(),0o440))==material["db_ca_sha"])
        need(set(os.listdir(fd))=={"role-material.json","db-ca.pem"}|{r+suffix for r in AUTH_ROLES for suffix in (".crt",".key",".password")})
        params={};serials={}
        for role in sorted(AUTH_ROLES):
            m=material["roles"][role]
            crt=rd(role+".crt",65536,os.geteuid(),os.getegid(),0o400)
            key=rd(role+".key",65536,os.geteuid(),os.getegid(),0o400)
            pw=rd(role+".password",120,os.geteuid(),os.getegid(),0o400)
            need((digest(crt),digest(key),digest(pw))==(m["cert_sha"],m["key_sha"],m["password_sha"]) and re.fullmatch(rb"[A-Za-z0-9_-]{43,120}",pw) is not None)
            cert=x509.load_pem_x509_certificate(crt);name=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            need(len(cert.subject)==1 and len(name)==1 and name[0].value==role and not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
            need(set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)=={ExtendedKeyUsageOID.CLIENT_AUTH})
            pkey=load_pem_private_key(key,password=None)
            spki=lambda x:x.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
            need(spki(pkey.public_key())==spki(cert.public_key()))
            serials[role]=cert.serial_number
            params[role]={"host":DB_HOST,"hostaddr":b["business_db_ip"],"port":"5432","dbname":"smarton","user":role,"password":pw.decode("ascii"),"sslmode":"verify-full",
                "sslrootcert":str(AUTH_MOUNT/"db-ca.pem"),"sslcert":str(AUTH_MOUNT/(role+".crt")),"sslkey":str(AUTH_MOUNT/(role+".key")),"connect_timeout":3}
    finally:os.close(fd)
    import psycopg
    cfg=SimpleNamespace(database="smarton",connections=params)
    actual=verified_mtls_factory(cfg,lambda c,r:(params[r],serials[r]),psycopg.connect)
    def factory(role):
        need(role in AUTH_ROLES)
        def open_exact():
            gate()
            # Cleanup must remain possible through the exact revoker after
            # expiry; no generic new auth session or challenge after expiry.
            need(role=="session_revoker" or int(time.time())<expires_at)
            db=actual(role)()
            try:
                db.autocommit=True
                row=db.execute("SELECT host(inet_server_addr()),s.ssl,s.issuer_dn,s.client_serial FROM pg_stat_ssl s WHERE pid=pg_backend_pid()").fetchone()
                need(row==(b["business_db_ip"],True,material["client_issuer_dn"],serials[role]))
                db.autocommit=False;return db
            except BaseException:db.close();raise
        return open_exact
    return factory

@dataclass(frozen=True,slots=True,repr=False)
class FreshCustomerCallbackMetadata:
    """Actual callback observation from app only; NOT independent DB witness."""
    binding_sha:str
    phase1_commitment:str
    identity_approval_sha:str
    issuer_policy_sha:str
    identity_sha:str
    nonce_sha:str
    session_digest_sha:str
    challenge_digests:tuple
    scope_until:int
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class FreshCustomerWitness:
    commitment:str
    identity_sha:str
    nonce_sha:str
    session_digest_sha:str
    expires_at:int
    execution_authorized:bool=False

class PostStartFreshCustomerApp:
    """Actual canonical OIDC/session adapters; default HOLD before all I/O.

    The host must independently validate the exact mounted auth roles,
    same original live PG scratch, fresh issuer/key policy and
    old-public cap before constructing these objects. None of these values
    are capabilities from a caller. No request repository or requester role.
    """
    def __init__(self,*,binding,phase1,identity,old_identity,native_policy_sha,keys,issuer_ca,issuer_cert,
                 customer_client_secret,cookie_key,expected_material_sha,old_key_fingerprints,
                 old_tls_fingerprints,fresh_tls_fingerprints,old_public_until,expires_at):
        gate()
        need(type(cookie_key) is bytes and len(cookie_key)==32)
        i=validate_fresh_scope(binding=binding,phase1=phase1,identity=identity,old_identity=old_identity,native_policy_sha=native_policy_sha,keys=keys,
            old_key_fingerprints=old_key_fingerprints,old_tls_fingerprints=old_tls_fingerprints,fresh_tls_fingerprints=fresh_tls_fingerprints,
            old_public_until=old_public_until,expires_at=expires_at,now=int(time.time()))
        # Compare the material actually used by this app against its exact
        # fresh independently observed TLS entries. Other native certificates
        # remain verified by the independent host, never inferred here.
        for name,pem in (("issuer_ca_sha",issuer_ca),("issuer_cert_sha",issuer_cert)):
            cert=x509.load_pem_x509_certificate(pem);spki=digest(cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
            need((name,digest(pem),spki) in fresh_tls_fingerprints)
        factory=_auth_factories(binding=binding,phase1=phase1,identity=identity,native_policy_sha=native_policy_sha,
            expires_at=expires_at,expected_material_sha=expected_material_sha)
        challenge=PostgresAuthorizationChallenges(factory("oidc_challenge_runtime"),expected_database="smarton")
        authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
        b=binding.record();need(challenge.ready() is True)
        exchange=CustomerCodeExchange(identity,native_policy_sha=native_policy_sha,ca_pem=issuer_ca,cert_pem=issuer_cert,client_secret=customer_client_secret)
        self._binding=binding;self._phase1=phase1;self._policy=native_policy_sha;self._identity_approval=identity.digest
        self._tenant=b["tenant"];self._subject=b["actors"]["customer_subject"];self._external=i["customer_external_sub"]
        self._authority=authority;self._until=expires_at;self._lock=RLock();self._pending=None;self._active_nonce=None;self._challenge_observed=None
        self._provider_ref=exchange.provider_ref
        self._attempted=False;self._issued_digest=None;self._issue_ceiling=None;self._observed_identity_sha=None;self._authenticated=False;self._retired=False
        self._coordinator=AuthorizationCoordinator(challenge,cookie_key=cookie_key,origin=CUSTOMER_ORIGIN,callback_path=urlsplit(CUSTOMER_CALLBACK).path,
            provider_ref=exchange.provider_ref,issuer=ISSUER,audience=CUSTOMER_AUDIENCE,keys=keys,
            bindings={self._external:SubjectBinding(self._tenant,self._subject)},mfa_acr={"2"},exchange=exchange,
            issue_session=self._issue,challenge_ttl=min(120,expires_at-int(time.time())),session_ttl=120,max_auth_age=300,max_token_age=300)

    def _live(self):
        gate();need(self._retired is False and int(time.time())<self._until)

    def _issue(self,verified,ttl):
        self._live()
        need(type(verified) is VerifiedIdentity and (verified.tenant,verified.subject,verified.mfa)==(self._tenant,self._subject,True))
        need(self._attempted is True and hexn(self._active_nonce,64) and self._issued_digest is None)
        now=int(time.time());need(type(ttl) is int and 1<=ttl<=120 and now<self._until)
        ttl=min(ttl,self._until-now);session=self._authority.issue(verified,ttl)
        need(opaque(session));d=_digest(session);need(type(d) is bytes and len(d)==32)
        # Requested TTL is a local upper bound only. The DB uses its own
        # clock; this is NOT an independently observed session expiry.
        self._issued_digest=d;self._issue_ceiling=now+ttl
        return session

    def _context(self,d):
        need(type(d) is bytes and len(d)==32)
        ctx=self._authority.verify_digest(d)
        need(type(ctx) is Context and (ctx.tenant,ctx.subject,ctx.mfa)==(self._tenant,self._subject,True))
        # Archived resolver eligibility remains True for the original
        # customer policy. Do not misrepresent it as False or as an app
        # permission: this profile has no requester role, submit route,
        # request repository, or consumer of that eligibility.
        need(ctx.can_submit is True)
        return ctx

    def _observe_authenticated_session(self,session):
        self._live()
        d=_digest(session);need(type(d) is bytes and d==self._issued_digest and int(time.time())<self._issue_ceiling<=self._until)
        self._context(d)
        # The verified OIDC coordinator supplied the actual identity to _issue.
        # Independent host must reobserve the live native browser/issuer and
        # actual PG session expiry, not accept this digest as authority alone.
        identity_sha=digest(canonical(dict(purpose="SMARTON_POST_START_CUSTOMER_CALLBACK_V1",approval_sha=self._identity_approval,
            policy_sha=self._policy,tenant=self._tenant,customer_subject=self._subject,external_sub=self._external,
            nonce_sha=self._active_nonce,mfa=True)))
        # Authentication observation only; no signed-session commitment or
        # FreshCustomerWitness until exact actual DB expiry is observed.
        self._observed_identity_sha=identity_sha;self._authenticated=True

    def handle(self,*,host,scheme,method,target,cookie_header="",origin=None,content_type=None,body=b""):
        self._live()
        with self._lock:
            claimed_callback=False
            try:
                self._live();route,query=auth_route(host=host,scheme=scheme,method=method,target=target,body=body)
                c=_cookies(cookie_header);session=c.get(SESSION)
                if route=="login":
                    need(session is None and self._pending is None and self._attempted is False and self._issued_digest is None)
                    browser_binding=token();start=self._coordinator.begin(browser_binding=browser_binding,request_origin=CUSTOMER_ORIGIN)
                    need(start is not None and start.redirect_uri==CUSTOMER_CALLBACK and all(opaque(x) for x in (start.state,start.nonce,start.code_challenge)))
                    # Match exact archived PG challenge digest domains. The
                    # plain nonce SHA is kept separately for native proof.
                    pkce=base64.urlsafe_b64decode(start.code_challenge+"=");need(len(pkce)==32)
                    digests=(challenge_digest("state",start.state).hex(),challenge_digest("nonce",start.nonce).hex(),pkce.hex(),
                        challenge_digest("browser",browser_binding).hex(),challenge_digest("provider",self._provider_ref).hex())
                    self._pending=(_h_text(browser_binding),_h_text(start.nonce),digests)
                    location=AUTH+"?"+urlencode(dict(client_id=CUSTOMER_AUDIENCE,response_type="code",scope="openid",redirect_uri=CUSTOMER_CALLBACK,
                        state=start.state,nonce=start.nonce,code_challenge=start.code_challenge,code_challenge_method="S256",acr_values="2",prompt="login",max_age="0"))
                    return Reply(303,"FRESH_CUSTOMER_LOGIN_REQUIRED",location=location,cookies=(cookie(BIND,browser_binding,min(120,self._until-int(time.time()))),start.set_cookie))
                if route=="callback":
                    need(session is None and self._pending is not None and self._attempted is False and opaque(c.get(BIND)) and _h_text(c[BIND])==self._pending[0])
                    self._attempted=True;claimed_callback=True;self._active_nonce=self._pending[1];self._challenge_observed=self._pending[2];self._pending=None
                    try:q=fields(query,("code","state","iss","session_state"),4096)
                    except Exception:q=fields(query,("code","state","iss"),4096)
                    need(q["iss"]==ISSUER)
                    result=self._coordinator.callback(browser_binding=c[BIND],request_origin=CUSTOMER_ORIGIN,cookie_value=c.get(_COOKIE),state=q["state"],code=q["code"])
                    need(type(result) is CallbackResult and opaque(result.session_token))
                    self._observe_authenticated_session(result.session_token)
                    remaining=self._issue_ceiling-int(time.time());need(remaining>0)
                    return Reply(303,"FRESH_CUSTOMER_AUTHENTICATED",location=CURRENT,
                        cookies=(cookie(SESSION,result.session_token,remaining),cookie(BIND,"",0),result.clear_cookie))
                need(self._authenticated is True and opaque(session) and _digest(session)==self._issued_digest and int(time.time())<self._issue_ceiling)
                self._context(self._issued_digest)
                return Reply(200,"FRESH_CUSTOMER_SESSION_ONLY","<p>Identity verified. No request or strategy operation is authorized.</p>")
            except Exception:
                # An attempted callback is never retried. Retain exact
                # digest for cleanup if revocation cannot be confirmed.
                if claimed_callback and self._issued_digest is not None:self.retire()
                return Reply(403,"HOLD")

    def protected_callback_metadata(self):
        """Same-process protected observer only; no HTTP or raw digest export."""
        self._live()
        with self._lock:
            need(self._authenticated is True and hexn(self._observed_identity_sha,64) and hexn(self._active_nonce,64) and type(self._challenge_observed) is tuple and len(self._challenge_observed)==5)
            self._context(self._issued_digest)
            return FreshCustomerCallbackMetadata(self._binding.digest,self._phase1.commitment,self._identity_approval,self._policy,
                self._observed_identity_sha,self._active_nonce,sha256(self._issued_digest).hexdigest(),self._challenge_observed,self._until)

    def protected_witness(self):
        """Fixed in-process trusted host only; never an HTTP handler.

        The native resolver exposes Context, not actual stored DB expiry.
        Independent protected same-live DB observation of the exact current
        active session row/expiry is missing. Never turn the requested TTL
        or host clock into a signed witness; do not return any witness yet.
        Future observer must verify actual DB expiry, exact digest and
        original scope and build the hash-only commitment independently.
        """
        gate();need(False)

    def retire(self):
        """Exact known session cleanup; no expiry extension or new session."""
        gate()
        with self._lock:
            self._retired=True;self._pending=None;self._active_nonce=None;self._challenge_observed=None;self._observed_identity_sha=None;self._authenticated=False
            if self._issued_digest is not None:
                need(self._authority.revoke_digest(self._issued_digest) is True)
                self._issued_digest=None
            return True
