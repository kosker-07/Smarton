"""Fixed current115 product-test owner/current panel (source-only HOLD).

Only a separately reviewed exact continued host may construct it. Existing
canonical owner/seed roles enroll the independently authorized actors,
existing archived service roles get temporary synthetic test login/CONNECT,
and all phase sessions/credentials/config are retired on every exit.
No new role, table grant, provider, receipt, epoch or production route.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha1,sha256
from pathlib import Path
from threading import RLock
from ipaddress import IPv4Address
import os,secrets,stat,time
import psycopg
from psycopg import sql
from cryptography import x509
from internal.contracts.service import Context
from internal.auth.session import VerifiedIdentity
from tests.deploy.current115_product_test_owner_current_diagnostic import mark_owner,owner_position,restore_owner_position,begin_root_operator,finish_root_operator
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_owner_current_bridge import (
 START_ROLES,A01_ROLES,PRODUCT_DB_HOST,ProductTestOwnerCurrentPermission,ProductTestCurrentCapsule
)
ROOT=Path(__file__).resolve().parents[2]
HOST_PATH="tests/deploy/current115_product_test_continued_host.py"
REVIEWED_PANEL_PINS=(
    ("tests/deploy/current115_product_test_continued_host.py","ebfc1bf976a923aca097839bd96740cb94e3344c"),
    ("tests/deploy/current115_product_test_owner_current_bridge.py","9cfa5148828cb7314e9f93490e5e8e5442317041"),
    ("tests/deploy/current115_product_test_owner_current_adapter_manifest.json","a18a7817228f2e5724bc5f4fa1c9b32de803765d"),
    ("tests/deploy/current115_product_test_continued_session_witness.py","a3be074f0eedd1950575d8a999750388e160cfd0"),
    ("tests/deploy/current115_product_test_continued_runtime_profile.py","a958cdfe957bc2e252b474ca6e5d97c48d43c372"),
    ("internal/auth/session.py","b53c9eb44eaa599cbaa09bb0bee10a950baf2958"),
    ("internal/contracts/service.py","08cce87e8f005abb21d04cae9fb2b81cf8b1b02b"),
    ("tests/deploy/current115_product_test_owner_current_diagnostic.py","faf754f695f07d7d441f554a3d799d0c6db48b7e"),
    ("tests/deploy/current115_product_test_continued_diagnostic.py","e6bc3d2abf4a64c574919a2d728b5f44ee703cfe"),
)
BROWSER="browser_session_runtime"
TEMP_ROLES=(START_ROLES|A01_ROLES)-{BROWSER}
LOCAL_ROLES=frozenset(("smarton_admin","snapshot_owner","snapshot_seed"))
ROLE_SQL="""SELECT a.rolcanlogin,a.rolpassword IS NULL,
 has_database_privilege(a.oid,'smarton','CONNECT'),a.rolsuper,a.rolcreaterole,
 a.rolcreatedb,a.rolreplication,a.rolbypassrls,a.rolinherit,r.rolconfig,
 encode(sha256(convert_to(coalesce(a.rolpassword,''),'UTF8')),'hex')
 FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid WHERE a.rolname=%s"""
# Same exact role fields, with the role name added solely to prove complete
# ordered membership. No additional privilege, no state retained across
# phases; all baseline predicates are checked before any mutation.
ROLE_VECTOR_SQL=ROLE_SQL.replace("SELECT a.rolcanlogin","SELECT a.rolname,a.rolcanlogin",1).replace("WHERE a.rolname=%s","WHERE a.rolname=ANY(%s::name[]) ORDER BY a.rolname",1)
def need(ok):
    if ok is not True:raise ValueError("product-test current panel HOLD")
def exact_original_role_vector(vector):
    roles=sorted(TEMP_ROLES|{"snapshot_seed","snapshot_owner",BROWSER})
    need(type(vector) is list and len(vector)==len(roles) and all(type(row) is tuple and len(row)==12 for row in vector) and [row[0] for row in vector]==roles)
    return vector

def digest_file(path):
    need(type(path) is Path or isinstance(path,Path))
    a=path.lstat();need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1))
    raw=path.read_bytes();b=path.lstat()
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
    return sha256(raw).hexdigest()
def panel_guard():
    need(os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes")
    need(bool(REVIEWED_PANEL_PINS) and HOST_PATH in {p for p,_ in REVIEWED_PANEL_PINS})
    for p,w in REVIEWED_PANEL_PINS:
        f=ROOT/p;need(f.is_file() and not f.is_symlink());raw=f.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==w)
    from tests.deploy.current115_product_test_continued_host import ProductTestContinuedHost
    return ProductTestContinuedHost
@dataclass(frozen=True,slots=True,repr=False)
class PhaseRoleMaterial:
    role:str
    certificate:Path
    private_key:Path
    server_ca:Path
    relay_ip:str
    db_ip:str
    client_issuer_dn:str
    client_serial:int
class ProductTestOwnerCurrentPanel:
    def __init__(self,host,binding,scratch,session_digest,permission,check):
        need(type(host) is panel_guard() and type(binding) is ProductTestCanonicalBinding and type(permission) is ProductTestOwnerCurrentPermission)
        need(type(session_digest) is bytes and len(session_digest)==32 and callable(check))
        self.host=host;self.product_test_binding=binding;self._scratch=scratch;self._session=session_digest
        self._permission=permission;self.check=check;self.pg=self;self.cmd=None
        v=binding.record();self.tenant=v["tenant"];self.subject=v["actors"]["customer_subject"];self.other_tenant="synthetic-never-authorized-negative-tenant"
        need(self.tenant!=self.other_tenant and permission.binding_sha==binding.digest and permission.request_key==v["request_key"])
        self.ROLES={r:"private-local-peer-only" for r in LOCAL_ROLES}
        self._lock=RLock();self._active=set();self._passwords={};self._initial={};self._touched=set();self._browser_backends=set();self._prepared=False;self._phase=None;self._retired=False
        need(self.verify_live_product_test_continuation_context(binding,scratch,session_digest) is True)
        need(host.catalogue_current() is True)
    def _live(self):
        previous=owner_position();mark_owner("owner_panel_live_scope")
        need(not self._retired and time.time()<self._permission.expires_at<=self.product_test_binding.record()["expires_at"])
        need(self.host.verify_live_scope(self.product_test_binding,self._scratch,self._permission,self._session) is True)
        restore_owner_position(previous)
    def verify_live_product_test_continuation_context(self,binding,scratch,session_digest):
        mark_owner("owner_panel_queued")
        need(binding==self.product_test_binding and scratch==self._scratch and session_digest==self._session)
        self._live();return self.host.verify_fresh_queued(binding) is True
    def verify_fresh_product_test_queued_binding(self):
        self._live();mark_owner("owner_panel_queued");need(self.host.verify_fresh_queued(self.product_test_binding) is True);return self.product_test_binding
    def verify_product_test_owner_current_permission(self):
        self._live();mark_owner("owner_panel_permission");need(self.host.verify_owner_current_permission(self.product_test_binding,self._scratch,self._session)==self._permission);return self._permission
    def verify_fresh_product_test_customer_session_digest(self,key):
        mark_owner("owner_panel_customer_session")
        need(key==self._permission.request_key)
        self.verify_fresh_product_test_customer_session_context(key,self._session);return self._session
    def verify_fresh_product_test_customer_session(self,key):
        """One fresh private witness returns both already-verified values.
        Never cache the result across START, a phase change or any write.
        """
        d=self._session
        need(type(d) is bytes and len(d)==32)
        return d,self.verify_fresh_product_test_customer_session_context(key,d)
    def verify_fresh_product_test_customer_session_context(self,key,digest):
        self._live();mark_owner("owner_panel_customer_session");need(key==self._permission.request_key and digest==self._session)
        context=self.host.customer_session_witness(key,digest)
        need(type(context) is Context and context==Context(self.tenant,self.subject,True,True));return context
    def verify_fresh_product_test_reviewer_identity_before_claim(self,binding):
        self._live();mark_owner("owner_panel_reviewer");need(binding==self.product_test_binding)
        x=self.host.verified_reviewer_identity(binding)
        need(type(x) is VerifiedIdentity and (x.tenant,x.subject,x.mfa)==(self.tenant,binding.record()["actors"]["metadata_reviewer_actor"],True));return x
    def _local(self,role):
        previous=owner_position();mark_owner("owner_panel_local_peer",role)
        need(role in LOCAL_ROLES and self.host.peer_admin_identity(role) is True)
        mark_owner("owner_panel_local_connect",role)
        c=psycopg.connect(host=str(self.host.socket_dir),port=5432,dbname="smarton",user=role,connect_timeout=3)
        try:
            mark_owner("owner_panel_local_identity",role)
            need(c.execute("SELECT current_user,session_user,current_database(),inet_client_addr() IS NULL").fetchone()==(role,role,"smarton",True));c.commit();restore_owner_position(previous);return c
        except BaseException:c.close();raise
    @contextmanager
    def admin_connect(self,dbname):
        need(dbname=="smarton")
        with self._lock:
            with self._local("smarton_admin") as c:yield c
    def admin(self,statement,args=()):
        # Internal fixed reviewed bridge statements, not a customer/API SQL route.
        with self.admin_connect("smarton") as c:return c.execute(statement,args).fetchall()
    @contextmanager
    def connect(self,role,password=None):
        need(role in LOCAL_ROLES and (password is None or password==self.ROLES[role]))
        self._live()
        with self._lock:
            try:
                with self._local(role) as c:yield c
            finally:need(self.host.peer_admin_identity("smarton_admin") is True)
    def _state(self,role):
        need(role in TEMP_ROLES|LOCAL_ROLES|{BROWSER})
        rows=self.admin(ROLE_SQL,(role,));need(len(rows)==1);return rows[0]
    def _prepare_local_and_original_roles(self):
        mark_owner("owner_panel_baseline_gate")
        need(not self._prepared and self.host.catalogue_current() is True)
        baseline={};roles=sorted(TEMP_ROLES|{"snapshot_seed","snapshot_owner",BROWSER})
        # All exact role predicates and actual password count, same live
        # authenticated root transaction, before any LOGIN/CONNECT mutation.
        mark_owner("owner_panel_baseline_role")
        with self.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            vector=exact_original_role_vector(c.execute(ROLE_VECTOR_SQL,(roles,)).fetchall())
            for row in vector:
                role=row[0];old=tuple(row[1:]);baseline[role]=old
                mark_owner("owner_panel_baseline_flags", role)
                need(not any(old[3:8]))
                if role==BROWSER:
                    # Existing archived core customer role. NO LOGIN, CONNECT,
                    # verifier/password or configuration mutation at any point.
                    mark_owner("owner_panel_baseline_browser", role)
                    need(old[0] and not old[1] and old[2] and not old[8])
                elif role in TEMP_ROLES:mark_owner("owner_panel_baseline_temp",role);need(old[1] and not old[2] and not old[8])
                else:mark_owner("owner_panel_baseline_local",role);need(old[1])
            mark_owner("owner_panel_baseline_count")
            need(c.execute("SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL").fetchall()==[(19,)])
        self._initial=baseline
        self._touched.update(("snapshot_owner","snapshot_seed"))
        with self.admin_connect("smarton") as c:
            for role in ("snapshot_owner","snapshot_seed"):
                mark_owner("owner_panel_local_grant", role)
                old=self._initial[role]
                if not old[0]:c.execute(sql.SQL("ALTER ROLE {} LOGIN").format(sql.Identifier(role)))
                if not old[2]:c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
        self._prepared=True
    def _enroll_exact_approved_actors(self):
        mark_owner("owner_panel_enroll_scope")
        self._live();need(self.verify_product_test_owner_current_permission()==self._permission)
        a=self.product_test_binding.record()["actors"];t=self.tenant
        rows=[(a["operator_actor"],"customer_strategy_operator"),(a["worker_actor"],"artifact_producer_A01"),
              (a["configuration_reviewer_actor"],"artifact_reviewer_A15"),(a["launch_reviewer_actor"],"customer_strategy_launch_approver")]
        # Adjacent fixed read-only enrollment checks share the same live
        # authenticated root peer; separate actual seed/owner writes unchanged.
        with self.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            mark_owner("owner_panel_enroll_policy")
            need(c.execute("SELECT duty,actor,active FROM snapshot_v1.customer_strategy_principal WHERE tenant_id=%s ORDER BY duty",(t,)).fetchall()==[("POLICY",a["owner_actor"],True)])
            mark_owner("owner_panel_enroll_owner_membership")
            need(c.execute("SELECT subject,member_role,active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=%s",(t,a["owner_actor"])).fetchall()==[(a["owner_actor"],"customer_strategy_owner",True)])
            mark_owner("owner_panel_enroll_other_memberships")
            need(len({x[0] for x in rows})==4 and c.execute("SELECT count(*) FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=ANY(%s)",(t,[x[0] for x in rows])).fetchall()==[(0,)])
        # Exactly original archived fixture's tenant-scoped seed/owner
        # enrollment primitives; not request/queue/attempt/history insertion.
        mark_owner("owner_panel_enroll_seed", "snapshot_seed")
        with self.connect("snapshot_seed") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            for actor,role in rows:c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(t,actor,role))
        mark_owner("owner_panel_enroll_owner", "snapshot_owner")
        with self.connect("snapshot_owner") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('START',%s,%s)",(t,a["operator_actor"]))
        mark_owner("owner_panel_enroll_verify")
        with self.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            need(c.execute("SELECT duty,actor,active FROM snapshot_v1.customer_strategy_principal WHERE tenant_id=%s ORDER BY duty",(t,)).fetchall()==[("POLICY",a["owner_actor"],True),("START",a["operator_actor"],True)])
            need(c.execute("SELECT subject,member_role,active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=ANY(%s) ORDER BY subject",(t,[x[0] for x in rows])).fetchall()==sorted((x,y,True) for x,y in rows))
    def _activate_phase(self,phase,roles):
        mark_owner("owner_panel_phase_entry")
        self._live();need(phase in ("START","A01") and roles==(START_ROLES if phase=="START" else A01_ROLES))
        need(self._phase==(None if phase=="START" else "START") and not self._active.intersection(roles))
        if phase=="START":self._prepare_local_and_original_roles();self._enroll_exact_approved_actors()
        mark_owner("owner_panel_phase_publish")
        need(self.host.publish_phase(phase) is True and self.host.verify_phase(phase) is True)
        self._touched.update(roles-{BROWSER})
        with self.admin_connect("smarton") as c:
            for role in sorted(roles-{BROWSER}):
                mark_owner("owner_panel_phase_role_grant", role)
                need(self._initial[role][1] and not self._initial[role][2])
                password="fixture_"+secrets.token_hex(32);self._passwords[role]=password
                c.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
                c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
        if BROWSER in roles:
            mark_owner("owner_panel_browser_password", BROWSER)
            password=self.host.existing_browser_password();need(type(password) is str and len(password)>=32);self._passwords[BROWSER]=password
            need(self._state(BROWSER)==self._initial[BROWSER])
        self._active.update(roles);self._phase=phase
        for role in sorted(roles):
            with self.tls(role):pass
            self.check("product_test_current_actual_independent_mtls_"+role,True)
    def activate_product_test_start_roles(self,roles):
        need(type(roles) is frozenset and roles==START_ROLES);self._activate_phase("START",roles)
    def activate_product_test_A01_roles(self,roles):
        need(type(roles) is frozenset and roles==A01_ROLES);self._activate_phase("A01",roles)
    def _material(self,role):
        need(role in self._active and role in START_ROLES|A01_ROLES and self.host.verify_phase(self._phase) is True)
        m=self.host.role_material(role);need(type(m) is PhaseRoleMaterial and m.role==role)
        policy=self.host.client_policy;start=role in START_ROLES
        need(m.relay_ip==policy["start_client_ip" if start else "a01_client_ip"] and m.db_ip==self._scratch["db_ip"])
        need(digest_file(m.server_ca)==policy["server_ca_sha"])
        digest_file(m.certificate);digest_file(m.private_key)
        cert=x509.load_pem_x509_certificate(m.certificate.read_bytes())
        need(cert.serial_number==m.client_serial and len(cert.subject)==1 and cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value==role)
        return m
    def tls(self,role):
        mark_owner("owner_panel_role_mtls", role)
        self._live();m=self._material(role)
        p=self._passwords[role]
        c=psycopg.connect(host=PRODUCT_DB_HOST,hostaddr=m.relay_ip,port=5432,dbname="smarton",user=role,password=p,
            sslmode="verify-full",sslrootcert=str(m.server_ca),sslcert=str(m.certificate),sslkey=str(m.private_key),connect_timeout=5)
        try:
            result=c.execute("""SELECT current_database(),current_user,session_user,ssl,client_dn,issuer_dn,client_serial,
                 host(inet_client_addr()),host(inet_server_addr()) FROM pg_stat_ssl WHERE pid=pg_backend_pid()""").fetchone()
            need(result in [("smarton",role,role,True,dn,m.client_issuer_dn,m.client_serial,m.relay_ip,m.db_ip) for dn in ("CN="+role,"/CN="+role)])
            if role==BROWSER:
                own=c.execute("SELECT pid,backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()").fetchone();need(own is not None)
                self._browser_backends.add((own[0],own[1],m.relay_ip))
            if role=="role_attempt_runtime":c.execute("SET jit=off")
            c.commit();return c
        except BaseException:c.close();raise
    def invoke(self,role,statement,args=()):
        with self.tls(role) as c:return c.execute(statement,args).fetchone()[0]
    def verify_business_entitlement_before_start(self,binding):
        # New continued-only exact read-only proof, same current owner scope.
        self._live();mark_owner("owner_panel_business_entitlement")
        need(binding==self.product_test_binding)
        return self.host.verify_business_entitlement_before_start(binding) is True
    def invoke_product_test_root_operator(self,mode,key,variant="normal"):
        self._live();need(mode in ("start","round") and key==self._permission.request_key and variant in ("normal","wrong_uid"))
        role="customer_strategy_starter" if mode=="start" else "customer_strategy_dispatcher"
        previous=owner_position();begin_root_operator(mode,variant,previous[0],self._permission.expires_at)
        mark_owner("owner_panel_root_operator", role)
        m=self._material(role)
        outcome=self.host.run_root_operator(mode,key,variant,self._passwords[role],m,self._permission.expires_at)
        finish_root_operator(outcome,self._permission.expires_at)
        # A normal returned fixed outcome is not necessarily STARTED. Restore
        # the exact caller's check stage before its unchanged equality test.
        restore_owner_position(previous)
        return outcome
    def verify_original_product_test_current_capsule(self,binding,capsule):
        mark_owner("owner_panel_capsule")
        self._live();need(binding==self.product_test_binding and type(capsule) is ProductTestCurrentCapsule and capsule.execution_authorized is False)
        a=capsule.authority;need(capsule.repository.current(a.key)==a and a.key.lease_generation==1 and time.time()+8<a.lease_until)
        return self.admin("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")==[(0,0,0,0)]
    def retire_product_test_owner_current_roles(self):
        # Expiry-independent, do not re-open or renew original lease. Restore
        # even after partial activation; never retire existing browser login.
        if self._retired:return
        errors=[]
        try:
            if self._initial:
                with self.admin_connect("smarton") as c:
                    for pid,started,ip in self._browser_backends:
                        c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid=%s AND backend_start=%s AND usename=%s AND host(client_addr)=%s AND pid<>pg_backend_pid()",(pid,started,BROWSER,ip))
                    for role in sorted(self._touched):
                        old=self._initial[role];need(role!=BROWSER)
                        if role in TEMP_ROLES:
                            c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename=%s AND pid<>pg_backend_pid()",(role,))
                        if not old[2]:c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(role)))
                        if role in TEMP_ROLES:c.execute(sql.SQL("ALTER ROLE {} "+("LOGIN" if old[0] else "NOLOGIN")+" PASSWORD NULL").format(sql.Identifier(role)))
                        elif not old[0]:c.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))
                for role,old in self._initial.items():need(self._state(role)==old)
                need(self.admin("SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")==[(19,)])
        except BaseException:errors.append("role")
        finally:
            self._passwords.clear();self._active.clear();self._browser_backends.clear()
            try:need(self.host.restore_customer_only_phase() is True)
            except BaseException:errors.append("phase")
            self._retired=not errors
        need(not errors)
    def verify_product_test_owner_current_retirement(self):
        return self._retired and not self._passwords and not self._active and self.host.verify_retirement() is True and self.host.catalogue_retired() is True
