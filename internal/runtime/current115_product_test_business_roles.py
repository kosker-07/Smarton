"""Closed exact five-role mTLS customer test capability; no owner/worker access."""
from pathlib import Path
from types import SimpleNamespace
from contextlib import closing
import json,os,re,stat
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key,Encoding,PublicFormat
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.runtime.railway_mtls_customer import verified_mtls_factory
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding,ROLES,DB_HOST,gate,need,digest,canonical,hex64
MOUNT=Path("/run/smarton-product-test-business-role")
ROLE_MATERIAL_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ROLE_MATERIAL_V1"
ROLE_START_STAGES=frozenset(("role_guard","role_mount","role_directory","role_material","role_files","role_certificates","role_driver","role_connection_proof","role_factory_ready"))
_role_start_stage="role_guard"
def role_start_stage():return _role_start_stage
ROLE_SESSION_STAGES=frozenset(("uncalled","base_open","exact_autocommit","exact_query","exact_compared","ready"))
_role_session={"role":None,"stage":"uncalled","match":None}
def role_session_diagnostic():return dict(_role_session)
def reset_role_session_diagnostic():
    global _role_session
    _role_session={"role":None,"stage":"uncalled","match":None}
def _trace_role_session(role,stage,match=None):
    global _role_session
    if role in ROLES and stage in ROLE_SESSION_STAGES:_role_session={"role":role,"stage":stage,"match":match}
def _role_session_match(row,expected):
    # Observe only the four already required comparisons. The original tuple
    # equality below still makes the decision.
    try:
        if type(row) is tuple and len(row)==4:return dict(zip(("server","ssl","issuer","serial"),(bool(a==b) for a,b in zip(row,expected))))
    except Exception:pass
    return None
def _trace_role_start(stage):
    global _role_start_stage
    if stage in ROLE_START_STAGES:_role_start_stage=stage
def parse_material(raw,*,expected_sha,binding):
    need(type(binding) is ProductTestCanonicalBinding and type(raw) is bytes and 0<len(raw)<=16384 and hex64(expected_sha) and digest(raw)==expected_sha)
    def unique(items):
        d={}
        for k,v in items:need(k not in d);d[k]=v
        return d
    v=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    need(type(v) is dict and set(v)=={"purpose","binding_sha","db_ca_sha","client_issuer_dn","roles"} and raw==canonical(v) and v["purpose"]==ROLE_MATERIAL_PURPOSE and v["binding_sha"]==binding.digest and hex64(v["db_ca_sha"]))
    need(type(v["client_issuer_dn"]) is str and re.fullmatch(r"/?CN=[A-Za-z0-9_.-]{1,96}",v["client_issuer_dn"]) is not None)
    need(type(v["roles"]) is dict and set(v["roles"])==ROLES)
    for role,m in v["roles"].items():need(type(m) is dict and set(m)=={"cert_sha","key_sha","password_sha"} and all(hex64(x) for x in m.values()))
    return v
def role_factories(binding,*,expected_material_sha):
    """Actual test-only construction remains HOLD until reviewed source pins.
    Exact protected endpoint and credentials; no generic DSN or caller role.
    """
    _trace_role_start("role_guard")
    gate();need(os.geteuid()!=0 and type(binding) is ProductTestCanonicalBinding and not any(k.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_")) for k in os.environ))
    v=binding.record();need(v["business_db_host"]==DB_HOST)
    _trace_role_start("role_mount")
    records=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(MOUNT):records.append(f[5].split(","))
    need(len(records)==1 and records[0].count("ro")==1 and "rw" not in records[0])
    _trace_role_start("role_directory")
    d=os.open(MOUNT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        s=os.fstat(d);need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,os.getegid(),0o750))
        def rd(name,limit,uid,gid,mode):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(uid,gid,mode,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);z=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(z));return raw
            finally:os.close(fd)
        _trace_role_start("role_material")
        material=parse_material(rd("role-material.json",16384,0,os.getegid(),0o440),expected_sha=expected_material_sha,binding=binding)
        need(digest(rd("db-ca.pem",65536,0,os.getegid(),0o440))==material["db_ca_sha"])
        _trace_role_start("role_files")
        need(set(os.listdir(d))=={"role-material.json","db-ca.pem"}|{r+suffix for r in ROLES for suffix in (".crt",".key",".password")})
        _trace_role_start("role_certificates")
        params={};serials={}
        for role in sorted(ROLES):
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
            params[role]={"host":DB_HOST,"hostaddr":v["business_db_ip"],"port":"5432","dbname":"smarton","user":role,"password":pw.decode("ascii"),"sslmode":"verify-full","sslrootcert":str(MOUNT/"db-ca.pem"),"sslcert":str(MOUNT/(role+".crt")),"sslkey":str(MOUNT/(role+".key")),"connect_timeout":3}
    finally:os.close(d)
    _trace_role_start("role_driver")
    import psycopg
    cfg=SimpleNamespace(database="smarton",connections=params)
    _trace_role_start("role_connection_proof")
    actual=verified_mtls_factory(cfg,lambda c,r:(params[r],serials[r]),psycopg.connect)
    def factory(role):
        need(role in ROLES)
        def open_exact():
            _trace_role_session(role,"base_open")
            db=actual(role)()
            try:
                _trace_role_session(role,"exact_autocommit")
                db.autocommit=True
                _trace_role_session(role,"exact_query")
                row=db.execute("SELECT host(inet_server_addr()),s.ssl,s.issuer_dn,s.client_serial FROM pg_stat_ssl s WHERE pid=pg_backend_pid()").fetchone()
                _trace_role_session(role,"exact_compared",_role_session_match(row,(v["business_db_ip"],True,material["client_issuer_dn"],serials[role])))
                need(row==(v["business_db_ip"],True,material["client_issuer_dn"],serials[role]))
                db.autocommit=False
                _trace_role_session(role,"ready",{"server":True,"ssl":True,"issuer":True,"serial":True})
                return db
            except BaseException:db.close();raise
        return open_exact
    _trace_role_start("role_factory_ready")
    return factory
