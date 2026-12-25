"""Separate customer-only credential enrollment service (review-only).
No model, owner, queue, account-selection or provider execution routes.
"""
import hmac
import hashlib
import ipaddress
import json
import os
import re
import ssl
import stat
from contextlib import closing
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from internal.auth.session import _digest
from internal.contracts.http_boundary import _decode_body, _path, _SPOOF, BadInput
from internal.contracts.service import Context, Response
from internal.vault.customer_keys import VaultAdminRepository, VaultCipher, VaultSessionBinding, ProviderMode

ORIGIN="https://smarton.4you-tech.com"
HOST=ORIGIN[8:]
DB_HOST="smarton-customer-db.railway.internal"
DB_NAME="smarton"
GATE="SMARTON_KEY_ENROLLMENT_ENABLE"
DIR=Path("/run/secrets/smarton-key-enrollment")
COOKIE="__Host-smarton-browser-session"
PREFIX="/customer/keys/"
AUTH_HEADER="HTTP_X_SMARTON_KEY_VIEW"
CSRF_HEADER="HTTP_X_SMARTON_KEY_CSRF"
PEER_MARK="smarton.key_enrollment.private_peer"
MAX=2**53-1
ROUTES={PREFIX+"status":"status",PREFIX+"rotate":"rotate",PREFIX+"cap":"cap",PREFIX+"revoke":"revoke"}
PAGES={PREFIX:("index.html","text/html; charset=utf-8"),PREFIX+"app.mjs":("app.mjs","text/javascript; charset=utf-8"),PREFIX+"style.css":("style.css","text/css; charset=utf-8")}
PUBLIC_NAMES=frozenset(("vault_generation","vault_admin_write","vault_admin_status","vault_enrollment_binding"))
PIN_SHA={"vault_admin_active":"d1880456b9b0dab55d138fe7ebbb944a7090d5f7f049af7443958fe2a9d7c24a","vault_generation":"ce28a8a5c85ee8c76265e4896cbf5fa83f7a429200ca1cddf93b540b305da9e1","vault_admin_write":"45b12a9dbd804310e2a030d2b65e9605411ca4cf6a0b1a133f9eba755f686503","vault_admin_status":"ad60ffa4325499259e09b58449f64b87c138c5273ddc023d27fb485204e5c2b7","vault_enrollment_binding":"4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3"}
_HEX=re.compile(r"[a-f0-9]{64}",re.ASCII)
_NAME=re.compile(r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]{1,128}",re.ASCII)
_VALUE=re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c\x5b-\x5d\x7e-\x7e]{0,2048}",re.ASCII)
_VERSION=re.compile(r"[A-Za-z0-9_-]{1,64}",re.ASCII)

def _fail():
    raise ValueError("customer enrollment unavailable")

def _json(value):
    return json.dumps(value,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")

def _unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):_fail()
    return result

def _scope_text(s):
    return type(s) is str and 1<=len(s)<=256 and s.strip() and all(ord(c)>=32 and not 127<=ord(c)<=159 for c in s)

@dataclass(frozen=True,slots=True,repr=False)
class Scope:
    tenant:str
    subject:str
    version:str
    bind:str
    gateway_sha:str

    @classmethod
    def from_bytes(cls, raw):
        d=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique)
        if type(d) is not dict or set(d)!={"tenant","subject","masterKeyVersion","privateBind","gatewayCertificateSha256"}:_fail()
        t,s,v,b,g=(d[k] for k in ("tenant","subject","masterKeyVersion","privateBind","gatewayCertificateSha256"))
        if not _scope_text(t) or not _scope_text(s) or type(v) is not str or not _VERSION.fullmatch(v) or type(g) is not str or not _HEX.fullmatch(g) or type(b) is not str:_fail()
        ip=ipaddress.IPv4Address(b)
        if str(ip)!=b or not any(ip in ipaddress.IPv4Network(net) for net in ("127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):_fail()
        return cls(t,s,v,b,g)

def _protected_dir(directory):
    st=directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode) not in (0o700,0o750):_fail()

def _read(directory,name,maximum):
    _protected_dir(directory)
    fd=os.open(directory/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode) not in (0o400,0o440) or not 0<st.st_size<=maximum:_fail()
        data=os.read(fd,maximum+1)
        if len(data)!=st.st_size:_fail()
        return data
    finally:os.close(fd)

def _cert_serial(cert_bytes,key_bytes):
    cert=x509.load_pem_x509_certificate(cert_bytes)
    name=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cert.subject)!=1 or len(name)!=1 or name[0].value!="vault_writer":_fail()
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:_fail()
    if set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)!={ExtendedKeyUsageOID.CLIENT_AUTH}:_fail()
    key=serialization.load_pem_private_key(key_bytes,password=None)
    spki=lambda k:k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(key.public_key())!=spki(cert.public_key()):_fail()
    return cert.serial_number

def _exact_catalog(db, serial):
    actual=db.execute("""SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial,
      NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
      has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
      FROM pg_roles r,pg_stat_ssl s WHERE r.rolname=current_user AND s.pid=pg_backend_pid()""").fetchone()
    if (actual is None or actual[:4]!=(DB_NAME,"vault_writer","vault_writer",True)
        or actual[4] not in ("CN=vault_writer","/CN=vault_writer") or actual[5:]!=(serial,True,True,True)):_fail()
    rows=db.execute("""SELECT p.proname,p.prosrc,p.prosecdef,p.provolatile,pg_get_userbyid(p.proowner),
      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
      has_function_privilege(current_user,p.oid,'EXECUTE'),
      NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND NOT(p.proname<>'vault_admin_active'
          AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='vault_writer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1'
      AND (p.proname='vault_admin_active' OR has_function_privilege(current_user,p.oid,'EXECUTE'))""").fetchall()
    if len(rows)!=len(PIN_SHA) or set(row[0] for row in rows)!=set(PIN_SHA):_fail()
    for n,body,definer,vol,owner,search,granted,acl in rows:
        if (hashlib.sha256(body.encode()).hexdigest()!=PIN_SHA[n] or definer!=(n in PUBLIC_NAMES)
             or vol!="v" or owner!="snapshot_owner" or search is not True or granted!=(n in PUBLIC_NAMES) or acl is not True):_fail()
    if db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f') AND
       (has_any_column_privilege(current_user,c.oid,'SELECT') OR has_any_column_privilege(current_user,c.oid,'INSERT')
        OR has_any_column_privilege(current_user,c.oid,'UPDATE') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
        OR has_table_privilege(current_user,c.oid,'DELETE') OR has_table_privilege(current_user,c.oid,'TRUNCATE')
        OR has_table_privilege(current_user,c.oid,'TRIGGER')))""").fetchone()!=(True,):_fail()

class BindingRepository:
    """Only digest + fixed root-provisioned subject. No session minting."""
    def __init__(self, connect, scope):
        if not callable(connect) or type(scope) is not Scope:_fail()
        self.connect=connect;self.scope=scope
    def read(self,binding):
        d=_digest(binding)
        if d is None:return None
        with closing(self.connect()) as db:
            with db.transaction():
                db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='3s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                rows=db.execute("SELECT * FROM snapshot_v1.vault_enrollment_binding(%s,%s,%s)",(self.scope.tenant,self.scope.subject,d)).fetchall()
                if not rows:return None
                if len(rows)!=1:_fail()
                g,s=rows[0]
                if type(g) is not int or not 1<=g<=MAX or type(s) is not bytes or len(s)!=32:_fail()
                return VaultSessionBinding(d,g,s)

def _cookie(raw):
    if raw is None:return None
    if type(raw) is not str or not 1<=len(raw)<=4096:raise BadInput()
    seen={}
    for part in raw.split(";"):
        name,sep,value=part.strip(" ").partition("=")
        if not sep or not _NAME.fullmatch(name) or name in seen or any(ord(c)<33 or ord(c)>126 or c in '"\\,;' for c in value):raise BadInput()
        if len(value)>2048:raise BadInput()
        seen[name]=value
    b=seen.get(COOKIE)
    if b is not None and _digest(b) is None:raise BadInput()
    return b

def _reply(start,status,body=None,media="application/json; charset=utf-8"):
    if body is None:body=b"{}"
    start(f"{status} {HTTPStatus(status).phrase}",[
        ("Content-Type",media),("Content-Length",str(len(body))),("Cache-Control","no-store, private"),("Pragma","no-cache"),
        ("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),("Referrer-Policy","no-referrer"),
        ("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"),
        ("Permissions-Policy","camera=(), microphone=(), geolocation=()"),("Cross-Origin-Resource-Policy","same-origin")])
    return [body]

class EnrollmentApplication:
    def __init__(self, repo, vault, scope, view_key):
        if type(repo) is not BindingRepository or type(vault) is not VaultAdminRepository or type(scope) is not Scope or type(view_key) is not bytes or len(view_key)!=32:_fail()
        self.repo=repo;self.vault=vault;self.scope=scope;self.view_key=view_key
        self.pages={}
        root=Path(__file__).resolve().parents[2]/"web/customer-key-enrollment"
        for path,(file,media) in PAGES.items():
            raw=(root/file).read_bytes()
            if not 0<len(raw)<=32768:_fail()
            self.pages[path]=(raw,media)
    def _view(self,b):
        return hmac.digest(self.view_key,b"smarton-key-enrollment-v1\0"+_json([self.scope.tenant,self.scope.subject,
            b.binding_digest.hex(),b.generation,b.session_digest.hex()]),"sha256").hex()
    def __call__(self,env,start):
        def reply(status,value=None,media="application/json; charset=utf-8"):
            return _reply(start,status,_json(value) if value is not None else None,media)
        try:
            if (env.get(PEER_MARK) is not True or env.get("HTTP_HOST")!=HOST or env.get("wsgi.url_scheme")!="https"
              or any(k in env for k in (*_SPOOF,"HTTP_FORWARDED","HTTP_AUTHORIZATION")) or any(k.startswith("HTTP_X_FORWARDED_") for k in env)):return reply(403)
            path=_path(env);method=env.get("REQUEST_METHOD")
            if path not in ROUTES and path not in PAGES:return reply(404)
            op=ROUTES.get(path)
            if method!=("POST" if op in ("rotate","cap","revoke") else "GET"):return reply(405)
            origin=env.get("HTTP_ORIGIN");site=env.get("HTTP_SEC_FETCH_SITE")
            if method=="POST":
                if origin!=ORIGIN or site!="same-origin" or env.get(CSRF_HEADER)!="1":return reply(403)
            elif origin not in (None,ORIGIN) or site not in (None,"same-origin","none"):return reply(403)
            if any(k.startswith("HTTP_X_SMARTON_") and k not in (AUTH_HEADER,CSRF_HEADER) for k in env):return reply(400)
            token=_cookie(env.get("HTTP_COOKIE"))
            binding=self.repo.read(token) if token else None
            if binding is None:return reply(403)
            if path in PAGES:
                if _decode_body(env,method) is not None:return reply(400)
                raw,media=self.pages[path];return _reply(start,200,raw,media)
            tag=self._view(binding)
            body=_decode_body(env,method)
            if method=="POST":
                t=env.get(AUTH_HEADER)
                if type(t) is not str or not _HEX.fullmatch(t) or not hmac.compare_digest(t,tag):return reply(409)
                if op in ("rotate","cap"):
                    fields={"monthlyCapMinor","consent"}|({"apiKey"} if op=="rotate" else set())
                    if type(body) is not dict or set(body)!=fields or body["consent"] is not True or type(body["monthlyCapMinor"]) is not int or not 1<=body["monthlyCapMinor"]<=MAX:return reply(400)
                    body=dict(body);body.pop("consent")
                elif body!={"confirmRevoke":True} or type(body.get("confirmRevoke")) is not bool:return reply(400)
                else:body={}
            ctx=Context(self.scope.tenant,self.scope.subject,True)
            # MFA was independently verified by canonical vault_admin_active,
            # not asserted from HTTP; canonical repository rechecks atomically.
            result=self.vault.handle(ctx,op,body,binding)
            if type(result) is not Response or result.status not in (200,400,403,503):return reply(503)
            if result.status!=200:return reply(result.status)
            current=self.repo.read(token)
            if current!=binding:return reply(503)  # possible committed write; never declare retry safe
            d=result.body
            if op=="status":
                if (type(d) is not dict or set(d)!={"deliveryAuthorized","configured","monthlyCapMinor"} or d["deliveryAuthorized"] is not True
                  or type(d["configured"]) is not bool or (d["monthlyCapMinor"] is not None and (type(d["monthlyCapMinor"]) is not int or not 1<=d["monthlyCapMinor"]<=MAX))
                  or (not d["configured"] and d["monthlyCapMinor"] is not None)):return reply(503)
                return reply(200,{"configured":d["configured"],"monthlyCapMinor":d["monthlyCapMinor"],"viewTag":tag})
            if type(d) is not dict or set(d)!={"configured"} or type(d["configured"]) is not bool:return reply(503)
            return reply(200,{"configured":d["configured"]})
        except BadInput:return reply(400)
        except Exception:return reply(503)

def create_service(environ,directory=DIR):
    """Actual dedicated process composition, no fallback, no runtime schema writes."""
    if os.geteuid()==0 or environ.get(GATE)!="1" or any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_","SMARTON_DB_")) for k in environ):_fail()
    if any(k.startswith("SMARTON_") and k!=GATE for k in environ):_fail()
    scope=Scope.from_bytes(_read(directory,"scope.json",4096))
    password=_read(directory,"db-password",256).decode("ascii")
    if not 32<=len(password)<=256 or any(ord(c)<33 or ord(c)>126 for c in password):_fail()
    master=_read(directory,"master.key",32);view=_read(directory,"view.key",32)
    if len(master)!=32 or len(view)!=32 or master==view:_fail()
    serial=_cert_serial(_read(directory,"db-client.pem",65536),_read(directory,"db-client.key",65536))
    for file in ("db-ca.pem","gateway-ca.pem","server.pem","server.key"):_read(directory,file,65536)
    if len({master,view,password.encode()})!=3:_fail()
    import psycopg
    def connect():
        db=psycopg.connect(host=DB_HOST,port=5432,dbname=DB_NAME,user="vault_writer",password=password,sslmode="verify-full",connect_timeout=4,
           sslrootcert=str(directory/"db-ca.pem"),sslcert=str(directory/"db-client.pem"),sslkey=str(directory/"db-client.key"),application_name="smarton-key-enrollment",autocommit=True)
        try:
            _exact_catalog(db,serial)
            db.autocommit=False
            return db
        except BaseException:
            db.close()
            raise
    with closing(connect()):pass
    cipher=VaultCipher(lambda v:master if v==scope.version else None,scope.version)
    app=EnrollmentApplication(BindingRepository(connect,scope),VaultAdminRepository(connect,cipher,
            expected_database=DB_NAME,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True),scope,view)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_2;tls.verify_mode=ssl.CERT_REQUIRED
    tls.load_verify_locations(cafile=str(directory/"gateway-ca.pem"))
    tls.load_cert_chain(str(directory/"server.pem"),str(directory/"server.key"))
    return scope,app,tls

class PrivateServer(WSGIServer):
    def __init__(self,scope,app,tls):
        self.scope=scope;self.tls=tls
        super().__init__((scope.bind,8444),PrivateHandler)
        self.set_app(app)
    def get_request(self):
        sock,addr=super().get_request()
        try:
            sock.settimeout(8)
            wire=self.tls.wrap_socket(sock,server_side=True)
            if not hmac.compare_digest(hashlib.sha256(wire.getpeercert(binary_form=True)).hexdigest(),self.scope.gateway_sha):
                wire.close();raise OSError("private peer denied")
            return wire,addr
        except Exception:
            sock.close()
            raise OSError("private peer denied") from None
    def handle_error(self,request,address):pass

class _Quiet:
    def write(self,text):return len(text)
    def flush(self):pass

class PrivateHandler(WSGIRequestHandler):
    def log_message(self,*args):pass
    def get_stderr(self):return _Quiet()
    def send_error(self,code,message=None,explain=None):
        self.close_connection=True
        self.send_response_only(code)
        self.send_header("Content-Length","0")
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.end_headers()
    def parse_request(self):
        if not super().parse_request():return False
        if self.path not in PAGES and self.path not in ROUTES:
            self.send_error(404);return False
        for name in ("Host","Origin","Cookie","Content-Length","Content-Type","Transfer-Encoding","X-SMARTON-Key-View","X-SMARTON-Key-CSRF","Sec-Fetch-Site","Authorization"):
            if len(self.headers.get_all(name,[]))>1:self.send_error(400);return False
        if "Transfer-Encoding" in self.headers:self.send_error(400);return False
        return True
    def get_environ(self):
        env=super().get_environ()
        # Wsgiref reconstructs wsgi.url_scheme from HTTPS CGI metadata.
        # Derive it only from the actual already-authenticated private socket,
        # not arbitrary HTTP/forwarded headers.
        if (type(self.server) is PrivateServer and isinstance(self.connection,ssl.SSLSocket)
            and hmac.compare_digest(hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest(),self.server.scope.gateway_sha)):
            env[PEER_MARK]=True
            env["HTTPS"]="on"
        return env

def main():
    try:
        scope,app,tls=create_service(os.environ)
        with PrivateServer(scope,app,tls) as server:server.serve_forever()
    except Exception:raise SystemExit("SMARTon private key enrollment unavailable") from None

if __name__=="__main__":main()
