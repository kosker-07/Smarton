"""Actual fixed fresh continued product-test host (source HOLD).

Only independently verified protected current native/customer/owner and host
scope may construct this host. It owns same live app witness, exact reviewer
initial observation, fixed protected local peer socket, phase TLS config and
root-only credential custody. Panel owns canonical role mutations/retirement.
No provider, allocation, enrollment, receipt, transport or production.
"""
from contextlib import ExitStack,contextmanager
from contextvars import ContextVar
from functools import wraps
from dataclasses import dataclass
from datetime import datetime,timezone,timedelta
from hashlib import sha1,sha256
from pathlib import Path
import fcntl,json,os,re,shutil,signal,stat,subprocess,sys,time
import psycopg
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat,load_pem_private_key
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES,ProductTestOwnerCurrentPermission
from tests.deploy.current115_product_test_owner_current_panel import PhaseRoleMaterial,ProductTestOwnerCurrentPanel
from tests.deploy.current115_product_test_operator_prestage import PreparedOperatorStage,verify_prepared_operator_stage
from tests.deploy.current115_product_test_business_entitlement import load_entitlement_from_signed_current_decision,verify_actual_entitlement_rows
from tests.deploy.current115_product_test_live_owner_current_continuation import verify_owner_current_permission_fds
from tests.deploy.current115_product_test_continued_runtime_profile import INITIAL,START,A01,START_CN,A01_CN,SERVER_CN,pure_projection,PhaseProjection
from tests.deploy import current115_product_test_continued_phase_host as h
from tests.deploy.current115_product_test_continued_session_witness import parse_witness,parse_witness_diagnostic,WITNESS_STAGES
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,observe_initial_identity
from tests.deploy.current115_product_test_business_scratch import read_request,read_only,business_catalog,BUSINESS_LABEL
from tests.deploy.current115_product_test_native_scratch import inspect_resource,no_ports,remove_labeled,cmd
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_CONTINUED_HOST_PINS=(
    ("tests/deploy/current115_product_test_continued_phase_host.py","db14bc31511bd40db426840e44abe0cfc45bea6b"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","23513584e6ee79e76590ef66114200d9fbbd5321"),
    ("tests/deploy/current115_product_test_private_phase_relay.py","d226da82b03bbac15d6ed6218978ec279e0c16ee"),
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_peer_root_operator.py","192592a6c2d679b149c7a029b253caefc367191e"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_reviewer_native.py","fd33527f87cc88ee961146f8095a233d235db168"),
    ("internal/runtime/current115_product_test_canonical_binding.py","57a67e7b2b406ca751d762984d65f80fa03e3e49"),
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_operator_prestage.py","bfce4863c06c5ba0a956becc5bcf5b526cb4f90b"),
    ("tests/deploy/current115_product_test_business_entitlement.py","72fc3d293979da08df0d374de9e6f705c9afcf49"),
)
LOCAL=frozenset(("smarton_admin","snapshot_owner","snapshot_seed"))
ROOT_MAP=b"product_test_business_local postgres smarton_admin\nproduct_test_business_local root smarton_admin\n"
def need(ok):
    if ok is not True:raise ValueError("continued product-test host HOLD")
def sha(raw):return sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def gate():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_CONTINUED_HOST_PINS))
    for path,want in REVIEWED_CONTINUED_HOST_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
def protected_bytes(path,maximum=262144):
    p=Path(path);a=p.lstat();need(p.is_absolute() and p.resolve()==p and stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=maximum)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        b=os.fstat(fd);raw=os.pread(fd,maximum+1,0);c=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(ident(a)==ident(b)==ident(c) and len(raw)==a.st_size);return raw
    finally:os.close(fd)
def private_write(path,raw):
    p=Path(path);need(p.is_absolute() and p.parent.resolve()==p.parent and type(raw) is bytes and 0<len(raw)<=1048576)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
def catalogue_query():
    """Fixed root read-only catalog digest query, not row/request data.
    Preserve namespace/function/table/column/policy/index/trigger ACL/body,
    role memberships and database ACL before/after exact role retirement.
    No verifier/password bytes exported.
    """
    sql="""WITH objects AS (
    SELECT 'schema:'||n.nspname k,jsonb_build_array(n.nspname,pg_get_userbyid(n.nspowner),n.nspacl) v FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'
    UNION ALL SELECT 'proc:'||p.oid::text,jsonb_build_array(n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(p.proowner),p.proacl,p.proconfig,p.prokind,p.prosecdef,p.provolatile,p.prosrc,p.probin) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'
    UNION ALL SELECT 'relation:'||c.oid::text,jsonb_build_array(n.nspname,c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relacl,c.relrowsecurity,c.relforcerowsecurity) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'
    UNION ALL SELECT 'column:'||a.attrelid::text||':'||a.attnum::text,jsonb_build_array(a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attacl,a.attgenerated,a.attidentity) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND a.attnum>0 AND NOT a.attisdropped
    UNION ALL SELECT 'policy:'||p.oid::text,jsonb_build_array(p.polrelid,p.polname,p.polcmd,p.polpermissive,p.polroles,pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid)) FROM pg_policy p
    UNION ALL SELECT 'index:'||i.indexrelid::text,jsonb_build_array(pg_get_indexdef(i.indexrelid),i.indisvalid,i.indisunique) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'
    UNION ALL SELECT 'trigger:'||t.oid::text,jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'
    UNION ALL SELECT 'membership:'||m.roleid::text||':'||m.member::text||':'||m.grantor::text,jsonb_build_array(m.roleid,m.member,m.grantor,m.admin_option,m.inherit_option,m.set_option) FROM pg_auth_members m
    UNION ALL SELECT 'database:'||d.datname,jsonb_build_array(d.datname,pg_get_userbyid(d.datdba),d.datacl) FROM pg_database d WHERE d.datname='smarton')
    SELECT encode(sha256(convert_to(string_agg(k||'|'||v::text,E'\\n' ORDER BY k),'UTF8')),'hex') FROM objects"""
    return sql
def catalogue_fingerprint(runtime):
    value=read_only(runtime,catalogue_query());need(re.fullmatch(r"[a-f0-9]{64}",value) is not None);return value
@dataclass(frozen=True,slots=True,repr=False)
class PhasePki:
    directory:Path
    client_policy:dict
    material:dict
    roles:dict
def prepare_phase_pki(directory,*,binding,scratch,server_ca,customer_ca,customer_crl,start_ip,a01_ip):
    """Root private disposable phase CA generation only; no DB login or grant.
    Issue exactly fixed current role leaves, then delete all CA signing keys
    (never written to disk); no renewal/reissue.
    """
    gate();need(type(binding) is ProductTestCanonicalBinding and type(scratch) is dict)
    root=Path(directory);need(root.is_absolute() and not root.exists());root.mkdir(mode=0o700)
    now=datetime.now(timezone.utc);expires=now+timedelta(minutes=10)
    server=protected_bytes(server_ca);customer=protected_bytes(customer_ca);crl=protected_bytes(customer_crl)
    private_write(root/"server-ca.pem",server)
    roles={};material={"server_ca":server,"customer_ca":customer,"customer_crl":crl,"customer_ca_sha":sha(customer)}
    for phase,cn,names in ((START,START_CN,START_ROLES),(A01,A01_CN,A01_ROLES)):
        sub=root/phase.lower();sub.mkdir(mode=0o700);key=rsa.generate_private_key(public_exponent=65537,key_size=2048);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
        ca=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(seconds=5)).not_valid_after(expires).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,None,None),critical=True).sign(key,hashes.SHA256())
        rev=x509.CertificateRevocationListBuilder().issuer_name(name).last_update(now-timedelta(seconds=5)).next_update(expires).sign(key,hashes.SHA256())
        ca_bytes=ca.public_bytes(Encoding.PEM);crl_bytes=rev.public_bytes(Encoding.PEM)
        private_write(sub/"ca.pem",ca_bytes);private_write(sub/"crl.pem",crl_bytes);material[phase.lower()+"_ca"]=ca_bytes;material[phase.lower()+"_crl"]=crl_bytes
        for role in sorted(names):
            private=rsa.generate_private_key(public_exponent=65537,key_size=2048);leafname=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,role)])
            leaf=x509.CertificateBuilder().subject_name(leafname).issuer_name(name).public_key(private.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(seconds=5)).not_valid_after(expires).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.KeyUsage(True,False,True,False,False,False,False,None,None),critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False).sign(key,hashes.SHA256())
            cert=sub/(role+".pem");secret=sub/(role+".key");private_write(cert,leaf.public_bytes(Encoding.PEM));private_write(secret,private.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()));del private
            roles[role]=PhaseRoleMaterial(role,cert,secret,root/"server-ca.pem",start_ip if phase==START else a01_ip,scratch["db_ip"],"/CN="+cn,leaf.serial_number)
        del key
    policy=dict(start_client_ip=start_ip,a01_client_ip=a01_ip,server_ca_sha=sha(server),start_client_ca_sha=sha(material["start_ca"]),a01_client_ca_sha=sha(material["a01_ca"]))
    pure_projection(phase=INITIAL,binding=binding,scratch=scratch,client_policy=policy,now=int(time.time()),**material)
    return PhasePki(root,policy,material,roles)
@dataclass(frozen=True,slots=True,repr=False)
class SignedFiles:
    approval:Path
    signature:Path
    public:Path
    approval_sha:str
    public_sha:str
    authorizer:str
    @contextmanager
    def fds(self):
        with ExitStack() as stack:
            values=[]
            for p in (self.approval,self.signature,self.public):
                fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);stack.callback(os.close,fd);values.append(fd)
            yield values
@dataclass(frozen=True,slots=True,repr=False)
class LiveContext:
    binding:ProductTestCanonicalBinding
    scratch:dict
    source_archive:Path
    runtime_name:str
    customer_id:str
    customer_image:str
    customer_pins:tuple
    session_digest:bytes
    reviewer_id:str
    reviewer_image:str
    reviewer_state:Path
    reviewer_inode:tuple
    reviewer_policy:ReviewerPolicy
    reviewer_session_sha:str
    phase_pki:PhasePki
    owner:SignedFiles
    host:SignedFiles
    lock_fd:int
    socket_dir:Path
    baseline:list
    browser_password:str
    work:Path
PEER_PUBLISH=h.PUBLISH.replace("pg_hba.conf|client-ca.pem|client-crl.pem","pg_hba.conf|pg_ident.conf")
def _peer_bytes(project,role):
    need(type(project) is PhaseProjection and role in LOCAL)
    initial=b"local smarton smarton_admin peer map=product_test_business_local\n"
    need(project.hba.startswith(initial))
    local=("local smarton "+role+" peer map=product_test_business_local\n").encode("ascii")
    ident=ROOT_MAP if role=="smarton_admin" else ("product_test_business_local root "+role+"\n").encode("ascii")
    return local+project.hba[len(initial):],ident
OWNER_HOST_STAGES={
    "live_scope":frozenset(("scope_binding","scope_signature","scope_target")),
    "customer_witness":frozenset(("customer_scope","customer_container","customer_topology","customer_exec","customer_exec_can_submit_false","customer_parse"))|frozenset("customer_exec_"+x for x in WITNESS_STAGES),
    "reviewer_identity":frozenset(("reviewer_scope","reviewer_container","reviewer_topology","reviewer_mount","reviewer_observe","reviewer_match")),
    "peer_identity":frozenset(("peer_scope","peer_current_scope","peer_profile","peer_readback","peer_write","peer_reload_verify","peer_rollback","peer_check")),
    "phase_publish":frozenset(("phase_scope","phase_apply")),
    "role_material":frozenset(("material_scope","material_identity","material_issuer","material_certificate","material_validity","material_signature","material_key")),
    "root_operator":frozenset(("operator_scope","operator_material","operator_prestage_verify","operator_protected_input","operator_process","operator_result","operator_retire")),
}
OWNER_HOST_CATEGORY=frozenset(("value_error","os_error","timeout","database_error","other"))
_OWNER_HOST_FIRST=ContextVar("owner_host_first",default=None)
_OWNER_HOST_STAGE=ContextVar("owner_host_stage",default=None)
def validate_owner_host_diagnostic(v):
    return type(v) is dict and set(v)=={"operation","stage","category"} and type(v["operation"]) is str and v["operation"] in OWNER_HOST_STAGES and type(v["stage"]) is str and v["stage"] in OWNER_HOST_STAGES[v["operation"]] and type(v["category"]) is str and v["category"] in OWNER_HOST_CATEGORY
def reset_owner_host_diagnostic():_OWNER_HOST_FIRST.set(None)
def consume_owner_host_diagnostic():
    v=_OWNER_HOST_FIRST.get();_OWNER_HOST_FIRST.set(None)
    return v if validate_owner_host_diagnostic(v) else None
def _owner_host_mark(stage):_OWNER_HOST_STAGE.set(stage)
def _owner_host_category(exc):
    if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):return "timeout"
    if isinstance(exc,psycopg.Error):return "database_error"
    if isinstance(exc,ValueError):return "value_error"
    if isinstance(exc,OSError):return "os_error"
    return "other"
def _owner_host_observe(operation,initial):
    def decorate(f):
        @wraps(f)
        def observed(*args,**kwargs):
            token=_OWNER_HOST_STAGE.set(initial)
            try:return f(*args,**kwargs)
            except Exception as exc:
                v={"operation":operation,"stage":_OWNER_HOST_STAGE.get(),"category":_owner_host_category(exc)}
                # Retirement or secondary failures must not replace the first
                # actual escaping host failure. No new operations or retries.
                if _OWNER_HOST_FIRST.get() is None and validate_owner_host_diagnostic(v):_OWNER_HOST_FIRST.set(v)
                raise
            finally:_OWNER_HOST_STAGE.reset(token)
        return observed
    return decorate
def _customer_witness_exec(container_id,pins):
    # Same one-shot exact owned app command, timeout and stdout predicate as
    # phase_host._run; only classify the already captured child on failure.
    p=subprocess.run(("docker","exec","-u","65534:65534",container_id,"/usr/bin/python3","-I","/deployment/current115-product-test-continued-session-witness.py",*pins),input=None,capture_output=True,timeout=10)
    if p.returncode!=0:
        observed=parse_witness_diagnostic(p.stderr)
        if observed is not None:
            flags=observed["context"]
            if observed["stage"]=="context_exact" and type(flags) is dict and flags["can_submit_true"] is False and all(v is True for k,v in flags.items() if k!="can_submit_true"):_owner_host_mark("customer_exec_can_submit_false")
            else:_owner_host_mark("customer_exec_"+observed["stage"])
    need(p.returncode==0 and len(p.stdout)<=2048)
    return p.stdout
class ProductTestContinuedHost:
    """Only exact independently signed same-live fresh native continuation."""
    def __init__(self,live,operator_stage):
        gate();need(type(operator_stage) is PreparedOperatorStage and type(live) is LiveContext and type(live.binding) is ProductTestCanonicalBinding and type(live.phase_pki) is PhasePki and type(live.session_digest) is bytes and len(live.session_digest)==32)
        self._l=live;self._operator_stage=operator_stage;self.binding=live.binding;self.client_policy=dict(live.phase_pki.client_policy);self.socket_dir=live.socket_dir;self._panel=None;self._peer="initial";self._phase=INITIAL;self._retired=False
        self._permission=self.verify_owner_current_permission(live.binding,live.scratch,live.session_digest)
        verify_prepared_operator_stage(operator_stage,work=live.work,start_peer_ip=self.client_policy["start_client_ip"],db_ip=live.scratch["db_ip"],private_cidr=live.scratch["private_cidr"],issuer_dn="/CN="+START_CN)
        with live.host.fds() as (a,s,p):
            self._host=h.protected_host_approval(approval_fd=a,signature_fd=s,public_fd=p,expected_sha=live.host.approval_sha,expected_public_sha=live.host.public_sha,binding=live.binding,scratch=live.scratch,expected_permission_sha=live.owner.approval_sha,expected_authorizer=live.owner.authorizer,client_policy=self.client_policy,now=int(time.time()))
        need(live.host.public_sha==live.owner.public_sha and live.host.authorizer==live.owner.authorizer and live.socket_dir==Path(self._host.record()["socket_mount"]["path"]) and (live.customer_id,live.customer_image)==(self._host.record()["peers"]["customer"]["container_id"],self._host.record()["peers"]["customer"]["image_id"]))
        h._lock(live.lock_fd,live.binding,self._host)
        need(h.verify_live_host(self._host,live.binding,live.scratch,live.source_archive)==live.runtime_name)
        self._initial=pure_projection(phase=INITIAL,binding=live.binding,scratch=live.scratch,client_policy=self.client_policy,now=int(time.time()),**live.phase_pki.material);self._project=self._initial
        need(h._hashes(h._projection_parts(self._initial))==self._host.record()["initial_hashes"] and h._read_config(live.scratch["target_container_id"])==h._projection_parts(self._initial))
        h._baseline(self._host,live.baseline);need(h.temporary_role_state(live.runtime_name)==live.baseline and self.catalogue_current())
    def attach_panel(self,panel):
        gate();need(type(panel) is ProductTestOwnerCurrentPanel and self._panel is None and panel.host is self);self._panel=panel
    def verify_owner_current_permission(self,binding,scratch,digest):
        need(binding==self._l.binding and scratch==self._l.scratch and digest==self._l.session_digest)
        f=self._l.owner
        with f.fds() as (a,s,p):
            return verify_owner_current_permission_fds(approval_fd=a,signature_fd=s,public_fd=p,expected_sha=f.approval_sha,expected_public_sha=f.public_sha,binding=binding,scratch=scratch,session_digest=digest,expected_authorizer=f.authorizer,expected_client_policy=self.client_policy,now=int(time.time()))
    def _target(self):
        l=self._l;s=l.scratch;r=inspect_resource("container",l.runtime_name);need(r is not None and r["Id"]==s["target_container_id"] and r["Image"]==s["target_image_id"] and r["State"]["Running"] is True and r["Config"]["Labels"].get(BUSINESS_LABEL)==self._host.record()["scratch_token"]);no_ports(r)
        need(set(r["NetworkSettings"]["Networks"])=={s["network_name"]} and r["NetworkSettings"]["Networks"][s["network_name"]]["IPAddress"]==s["db_ip"]);return s["target_container_id"]
    @_owner_host_observe("live_scope","scope_binding")
    def verify_live_scope(self,binding,scratch,permission,session_digest):
        gate();need(not self._retired and binding==self._l.binding and scratch==self._l.scratch and permission==self._permission and session_digest==self._l.session_digest and int(time.time())<min(permission.expires_at,self._host.record()["expires_at"]))
        _owner_host_mark("scope_signature")
        need(self.verify_owner_current_permission(binding,scratch,session_digest)==permission);_owner_host_mark("scope_target");self._target()
        # Full immutable archive/socket/peer/catalog verification occurs at
        # construction and each protected phase application/retirement.
        return True
    def verify_business_entitlement_before_start(self,binding):
        gate();need(binding==self.binding and self.verify_live_scope(binding,self._l.scratch,self._permission,self._l.session_digest) is True)
        l=self._l
        entitlement=load_entitlement_from_signed_current_decision(work=l.work,binding=binding,scratch=l.scratch,session_digest=l.session_digest,expected_signer_public_sha=l.owner.public_sha,expected_authorizer=l.owner.authorizer,expected_permission_until=self._permission.expires_at,now=int(time.time()))
        return verify_actual_entitlement_rows(l.runtime_name,binding,entitlement) is True
    def verify_fresh_queued(self,binding):
        need(binding==self.binding)
        return read_request(self._l.runtime_name,binding,1)
    def catalogue_current(self):return catalogue_fingerprint(self._l.runtime_name)==self._host.record()["catalogue_sha"]
    def catalogue_retired(self):return self.catalogue_current()
    @_owner_host_observe("customer_witness","customer_scope")
    def customer_session_witness(self,key,digest):
        l=self._l;b=l.binding.record();need(key==b["request_key"] and digest==l.session_digest)
        _owner_host_mark("customer_container")
        app=inspect_resource("container","smarton-product-business-"+self._host.record()["scratch_token"]+"-customer");need(app is not None and app["Id"]==l.customer_id and app["Image"]==l.customer_image and app["State"]["Running"] is True and app["Config"]["Labels"].get(BUSINESS_LABEL)==self._host.record()["scratch_token"]);no_ports(app)
        _owner_host_mark("customer_topology")
        need(app["Config"]["User"]=="65534:65534" and app["HostConfig"]["ReadonlyRootfs"] is True and app["NetworkSettings"]["Networks"][l.scratch["network_name"]]["IPAddress"]==b["customer_business_ip"])
        _owner_host_mark("customer_exec");raw=_customer_witness_exec(l.customer_id,l.customer_pins)
        _owner_host_mark("customer_parse");d,c=parse_witness(raw,binding=l.binding,expected_digest=digest,now=int(time.time()));need(d==digest);return c
    @_owner_host_observe("reviewer_identity","reviewer_scope")
    def verified_reviewer_identity(self,binding):
        l=self._l;b=binding.record();need(binding==l.binding and l.reviewer_policy.binding_sha==binding.digest)
        _owner_host_mark("reviewer_container")
        app=inspect_resource("container","smarton-product-business-"+self._host.record()["scratch_token"]+"-reviewer");need(app is not None and app["Id"]==l.reviewer_id and app["Image"]==l.reviewer_image and app["State"]["Running"] is True and app["Config"]["Labels"].get(BUSINESS_LABEL)==self._host.record()["scratch_token"]);no_ports(app)
        _owner_host_mark("reviewer_topology")
        need(app["Config"]["User"]=="65534:65534" and app["HostConfig"]["ReadonlyRootfs"] is True and len(app["NetworkSettings"]["Networks"])==1 and next(iter(app["NetworkSettings"]["Networks"].values()))["IPAddress"]==b["reviewer_ui_ip"])
        _owner_host_mark("reviewer_mount")
        mounts=[x for x in app["Mounts"] if x["Destination"]=="/run/smarton-product-test-reviewer-state"];need(len(mounts)==1 and mounts[0]["Type"]=="bind" and mounts[0]["Source"]==str(l.reviewer_state.parent) and mounts[0]["RW"] is True)
        _owner_host_mark("reviewer_observe")
        observed=observe_initial_identity(l.reviewer_state,l.reviewer_policy,l.reviewer_session_sha,file_identity=l.reviewer_inode,now=int(time.time()))
        _owner_host_mark("reviewer_match")
        need((observed.binding_sha,observed.policy_sha,observed.session_sha)==(binding.digest,b["product_identity_policy_sha"],l.reviewer_session_sha))
        return VerifiedIdentity(b["tenant"],b["actors"]["metadata_reviewer_actor"],True)
    def _peer_check(self,role):
        c=psycopg.connect(host=str(self.socket_dir),port=5432,dbname="smarton",user=role,connect_timeout=3)
        try:need(c.execute("SELECT current_user,session_user,current_database(),inet_client_addr() IS NULL").fetchone()==(role,role,"smarton",True));c.rollback()
        finally:c.close()
    def _peer_read(self):
        target=self._target();raw=h._docker_exec(target,"0","sh","-ec",'p="'+h.DIR+'/pg_ident.conf"; test -f "$p" && test ! -L "$p" && test "$(stat -c "%u:%g:%a:%h" "$p")" = "$(id -u postgres):$(id -g postgres):400:1" && cat "$p"',limit=2048)
        return h._read_config(target)["pg_hba.conf"],raw
    def _peer_write(self,old,new,role):
        _owner_host_mark("peer_readback")
        target=self._target();need(self._peer_read()==old)
        def publish(parts):
            for name,raw in (("pg_ident.conf",parts[1]),("pg_hba.conf",parts[0])):h._docker_exec(target,"0","sh","-ec",PEER_PUBLISH,"sh",name,data=raw)
            need(self._peer_read()==parts);h._docker_exec(target,"postgres","pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
        def proof(actor):
            if actor=="initial":
                try:
                    self._peer_check("smarton_admin")
                except psycopg.Error:
                    need(read_only(self._l.runtime_name,"SELECT (current_user='smarton_admin' AND session_user='smarton_admin' AND inet_client_addr() IS NULL)::text")=="true");return
                need(False)
            else:self._peer_check(actor)
        def wait(actor):
            until=time.monotonic()+4
            while time.monotonic()<until:
                try:proof(actor);return
                except (psycopg.Error,ValueError):time.sleep(.05)
            need(False)
        try:_owner_host_mark("peer_write");publish(new);_owner_host_mark("peer_reload_verify");wait(role)
        except BaseException:
            failed_stage=_OWNER_HOST_STAGE.get()
            try:_owner_host_mark("peer_rollback");publish(old);wait(self._peer)
            except BaseException:raise RuntimeError("private peer restoration HOLD; retire isolated scratch") from None
            _owner_host_mark(failed_stage);raise
    @_owner_host_observe("peer_identity","peer_scope")
    def peer_admin_identity(self,role):
        gate();need(role in LOCAL and not self._retired)
        _owner_host_mark("peer_current_scope")
        if role!="smarton_admin":need(self.verify_live_scope(self.binding,self._l.scratch,self._permission,self._l.session_digest))
        _owner_host_mark("peer_profile")
        old=(self._project.hba,h.INITIAL_IDENT) if self._peer=="initial" else _peer_bytes(self._project,self._peer)
        new=_peer_bytes(self._project,role)
        if old!=new:self._peer_write(old,new,role);self._peer=role
        else:_owner_host_mark("peer_readback");need(self._peer_read()==new);_owner_host_mark("peer_check");self._peer_check(role)
        return True
    @_owner_host_observe("phase_publish","phase_scope")
    def publish_phase(self,phase):
        gate();need(self._peer=="smarton_admin" and self._panel is not None and phase in (START,A01))
        _owner_host_mark("phase_apply")
        l=self._l
        with l.host.fds() as (ha,hs,hp),l.owner.fds() as (oa,osig,op):
            desired=h.apply_forward_phase(panel=self._panel,binding=l.binding,scratch=l.scratch,source_archive=l.source_archive,phase=phase,previous_phase=self._phase,host_approval_fd=ha,host_signature_fd=hs,host_public_fd=hp,expected_host_sha=l.host.approval_sha,owner_approval_fd=oa,owner_signature_fd=osig,owner_public_fd=op,expected_permission_sha=l.owner.approval_sha,expected_public_sha=l.owner.public_sha,expected_authorizer=l.owner.authorizer,session_digest=l.session_digest,client_policy=self.client_policy,phase_material=l.phase_pki.material,baseline=l.baseline,lock_fd=l.lock_fd)
        self._project=desired;self._phase=phase;return True
    def verify_phase(self,phase):
        return phase==self._phase and self._peer=="smarton_admin" and h._read_config(self._target())==h._projection_parts(self._project) and self._peer_read()==_peer_bytes(self._project,"smarton_admin")
    @_owner_host_observe("role_material","material_scope")
    def role_material(self,role):
        gate();need(role in self._project.permitted_roles and role in self._l.phase_pki.roles and self.verify_phase(self._phase))
        _owner_host_mark("material_identity")
        m=self._l.phase_pki.roles[role];need(type(m) is PhaseRoleMaterial and m.role==role)
        _owner_host_mark("material_issuer")
        k="start" if role in START_ROLES else "a01";ca=x509.load_pem_x509_certificate(self._l.phase_pki.material[k+"_ca"]);cert=x509.load_pem_x509_certificate(protected_bytes(m.certificate));key=load_pem_private_key(protected_bytes(m.private_key),password=None)
        need(m.client_issuer_dn=="/CN="+(START_CN if k=="start" else A01_CN))
        _owner_host_mark("material_certificate")
        need(sha(self._l.phase_pki.material[k+"_ca"])==self.client_policy[k+"_client_ca_sha"] and cert.issuer==ca.subject and cert.serial_number==m.client_serial and len(cert.subject)==1 and cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value==role and not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)=={ExtendedKeyUsageOID.CLIENT_AUTH})
        _owner_host_mark("material_validity")
        at=datetime.now(timezone.utc);need(cert.not_valid_before_utc<=at<cert.not_valid_after_utc)
        _owner_host_mark("material_signature")
        ca.public_key().verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),cert.signature_hash_algorithm)
        _owner_host_mark("material_key")
        spki=lambda pub:pub.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        need(spki(key.public_key())==spki(cert.public_key()) and sha(protected_bytes(m.server_ca))==self.client_policy["server_ca_sha"])
        return m
    def existing_browser_password(self):
        need(self._phase==A01 and type(self._l.browser_password) is str and len(self._l.browser_password)>=32);return self._l.browser_password
    @_owner_host_observe("root_operator","operator_scope")
    def run_root_operator(self,mode,key,variant,password,material,expires_at):
        gate();need(mode in ("start","round") and variant in ("normal","wrong_uid") and key==self.binding.record()["request_key"] and type(material) is PhaseRoleMaterial and type(password) is str and 0<int(time.time())<expires_at<=self._permission.expires_at)
        _owner_host_mark("operator_material")
        role="customer_strategy_starter" if mode=="start" else "customer_strategy_dispatcher";need(material==self.role_material(role))
        _owner_host_mark("operator_prestage_verify")
        script=verify_prepared_operator_stage(self._operator_stage,work=self._l.work,start_peer_ip=material.relay_ip,db_ip=material.db_ip,private_cidr=self._l.scratch["private_cidr"],issuer_dn=material.client_issuer_dn)
        _owner_host_mark("operator_protected_input")
        plan=dict(purpose="product-test-strategy-operator-once-v1",mode=mode,subject=self.binding.record()["actors"]["customer_subject"],expires_at=expires_at)
        if mode=="start":plan.update(request_key=key,minutes=240)
        else:plan.update(tenant=self.binding.record()["tenant"])
        data=canonical(dict(fixture="disposable-product-test-strategy-operator-mtls-v1",plan=plan,variant=variant,password=password,ca=protected_bytes(material.server_ca).decode("ascii"),cert=protected_bytes(material.certificate).decode("ascii"),key=protected_bytes(material.private_key).decode("ascii")))
        _owner_host_mark("operator_process")
        q=subprocess.Popen([sys.executable,"-B",str(script)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env={**os.environ,"SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"})
        try:out,_=q.communicate(data,timeout=min(90,max(1,expires_at-int(time.time()))))
        except BaseException:
            if q.poll() is None:os.killpg(q.pid,signal.SIGKILL);q.wait()
            raise
        _owner_host_mark("operator_result")
        need(q.returncode==0 and len(out)<=4096);v=json.loads(out);need(type(v) is dict and v.get("actual_root_fd_process") is True and v.get("outcome") in ("HOLD","REFUSED","STARTED","ALREADY"))
        return v["outcome"]
    def restore_customer_only_phase(self):
        gate();l=self._l
        if self._peer!="initial":
            old=_peer_bytes(self._project,self._peer);new=(self._project.hba,h.INITIAL_IDENT);self._peer_write(old,new,"initial");self._peer="initial"
        with l.host.fds() as (a,s,p):
            need(h.retire_host_phase(binding=l.binding,scratch=l.scratch,source_archive=l.source_archive,host_approval_fd=a,host_signature_fd=s,host_public_fd=p,expected_host_sha=l.host.approval_sha,expected_permission_sha=l.owner.approval_sha,expected_public_sha=l.owner.public_sha,expected_authorizer=l.owner.authorizer,client_policy=self.client_policy,baseline=l.baseline,initial=self._initial,lock_fd=l.lock_fd))
        self._project=self._initial;self._phase=INITIAL
        record=self._host.record()
        for name in ("start","a01"):
            peer=record["peers"][name];actual=inspect_resource("container",peer["name"])
            if actual is not None:
                need(actual["Id"]==peer["container_id"] and actual["Image"]==peer["image_id"] and actual["Config"]["Labels"].get(BUSINESS_LABEL)==record["scratch_token"])
                remove_labeled(cmd,"container",peer["name"],BUSINESS_LABEL,record["scratch_token"])
            need(inspect_resource("container",peer["name"]) is None)
        root=l.phase_pki.directory;need(root==l.work/"continued-phase-pki" and root.is_dir() and root.resolve()==root and root.stat().st_uid==0 and stat.S_IMODE(root.stat().st_mode)==0o700)
        shutil.rmtree(root);need(not root.exists())
        self._retired=True;return True
    def verify_retirement(self):
        need(self._retired and self._peer=="initial" and self._peer_read()==(self._initial.hba,h.INITIAL_IDENT) and h._read_config(self._target())==h._projection_parts(self._initial) and h.temporary_role_state(self._l.runtime_name)==self._l.baseline and self.catalogue_retired() and not self._l.phase_pki.directory.exists())
        record=self._host.record();need(all(inspect_resource("container",record["peers"][k]["name"]) is None for k in ("start","a01")))
        try:self._peer_check("smarton_admin")
        except psycopg.Error:return read_only(self._l.runtime_name,"SELECT (current_user='smarton_admin' AND session_user='smarton_admin' AND inet_client_addr() IS NULL)::text")=="true"
        return False
def secrets_name():
    import secrets
    return secrets.token_hex(8)
