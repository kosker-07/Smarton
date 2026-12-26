"""Review-only signed native current115 QUEUED -> exact independent A01 CLAIM.
The actual reader stack remains stopped and unchanged. A verified physical
scratch clone gets a distinct gated local-peer/mTLS activation profile. No
provider send/launch, network outside private fixture, actual customer or host.
"""
from contextlib import contextmanager
import hashlib,json,os,re,secrets,shutil,socket,subprocess,sys,time
from pathlib import Path
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
from customer_current115_native_backup_restore_ci import backup_file,restore_file,verified_record,stopped_cluster,digest as archive_digest
from customer_current115_native_restart_ci import wait_for

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/postgres"))
DBHOST="smarton-customer-db.railway.internal"
IMAGE="smarton-prospective115-a01-claim-review:exact"
SOCKET="/run/smarton-a01-claim-local"
PRIVATE="/run/smarton-prospective115-a01-volatile/private"
ACTIVATION="/run/smarton-prospective115-a01-claim-review"
OLD_ROLES=frozenset(("a13_customer_reader","browser_session_runtime","connector_audit","connector_reader","customer_budget_reader","customer_strategy_requester","ga4_customer_reader","ga4_report_reader","gm_customer_draft_reader","gm_final_status_reader","gm_readiness_reader","oidc_challenge_runtime","profile_reader","queue_reviewer","queue_runtime","session_issuer","session_resolver","session_revoker","snapshot_reader"))
LIMIT="customer_strategy_limit_admin"
START=frozenset(("customer_strategy_starter","customer_strategy_dispatcher",LIMIT))
A01=frozenset(("a01_source_approver","a01_source_importer","a01_plan_reader","a01_source_reader","a01_hold_writer","vault_admin_issuer","vault_writer","owner_spend_approver","role_attempt_runtime","customer_strategy_manifest_gate"))
NETWORK_ROLES=OLD_ROLES|START|A01
LOCAL_ROLES=frozenset(("smarton_admin","snapshot_owner","snapshot_seed"))
POS="tests/deploy/customer_strategy_signed_a01_measured_positive_review_ci.py"
POS_BLOB="5160d13408d7d38c5e001c46c3cc44645ef7e00a"
OP="tests/postgres/customer_strategy_operator_root_fixture.py"
OP_BLOB="507e74ca7f14045b234cd6a82482c3cdfedb9910"
def guard():
    assert os.geteuid()==0 and (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("SMARTON_CURRENT115_SIGNED_A01_CLAIM_FIXTURE_ONLY"))==("true","kosker-07/Smarton","yes")
def h(raw):return hashlib.sha256(raw if type(raw) is bytes else raw.encode()).hexdigest()
def exact(path,blob):
    raw=(ROOT/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob
    return raw.decode()
def swap(code,a,b):
    assert code.count(a)==1
    return code.replace(a,b,1)
def inspect(cmd,n):return json.loads(cmd("docker","inspect",n))[0]
def source_volume(d):
    out=[m["Name"] for m in d["Mounts"] if m["Type"]=="volume" and m["Destination"]=="/var/lib/postgresql/data"]
    assert len(out)==1
    return out[0]
def clean_write(path,raw,mode=0o400,gid=0):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw)
        os.fchown(fd,0,gid);os.fchmod(fd,mode)
    finally:os.close(fd)
class Panel:
    """Actual local peer custody and exact mTLS clients, never remote admin."""
    def __init__(self,cmd,check,container,socketdir,ip,cidr,server,client,issue,passwords,tenant,subject,other_tenant,other_subject):
        self.cmd=cmd;self.check=check;self.container=container;self.socketdir=socketdir;self.ip=ip;self.cidr=cidr;self.server=server;self.client=client;self.issue=issue
        self.passwords=dict(passwords);self.tenant=tenant;self.subject=subject;self.other_tenant=other_tenant;self.other_subject=other_subject
        self.pg=self;self.ROLES={r:"local-peer-only" for r in LOCAL_ROLES}
        self.local_actor="smarton_admin";self.role_original={};self.jit_original=None
    def local(self,actor):
        assert actor in LOCAL_ROLES
        c=psycopg.connect(host=str(self.socketdir),port=5432,dbname="smarton",user=actor,connect_timeout=3)
        row=c.execute("SELECT current_user,session_user,inet_client_addr() IS NULL").fetchone()
        assert row==(actor,actor,True)
        c.commit();return c
    def switch(self,actor):
        assert actor in LOCAL_ROLES
        if actor==self.local_actor:return
        hba="local smarton "+actor+" peer map=smarton_a01_claim_peer\nlocal all all reject\nhostssl smarton "+",".join(sorted(NETWORK_ROLES))+" "+self.cidr+" scram-sha-256 clientcert=verify-full\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"
        ident="smarton_a01_claim_peer root "+actor+"\n"
        for name,raw in (("pg_hba.conf",hba),("pg_ident.conf",ident)):
            # Only the exact private scratch path and enumerated actor.
            self.cmd("docker","exec","-i",self.container,"sh","-ec","umask 077; cat > "+PRIVATE+"/"+name+".new; chown postgres:postgres "+PRIVATE+"/"+name+".new; chmod 0400 "+PRIVATE+"/"+name+".new; mv "+PRIVATE+"/"+name+".new "+PRIVATE+"/"+name,data=raw.encode())
        self.cmd("docker","exec","-u","postgres",self.container,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
        for _ in range(90):
            try:
                with self.local(actor):pass
                break
            except psycopg.Error:time.sleep(.1)
        else:raise AssertionError("exact_review_operator_peer_transition")
        self.local_actor=actor
    @contextmanager
    def connect(self,role,_password=None):
        assert role in LOCAL_ROLES
        self.switch(role)
        try:
            with self.local(role) as c:yield c
        finally:self.switch("smarton_admin")
    @contextmanager
    def admin_connect(self,dbname):
        assert dbname=="smarton" and self.local_actor=="smarton_admin"
        with self.local("smarton_admin") as c:yield c
    def admin(self,q,args=()):
        with self.admin_connect("smarton") as c:return c.execute(q,args).fetchall()
    def cert_pair(self,role):
        assert role in NETWORK_ROLES
        p=(self.client/(role+".pem"),self.client/(role+".key"))
        assert all(x.is_file() and not x.is_symlink() for x in p)
        return p
    def tls(self,role):
        cert,key=self.cert_pair(role)
        return psycopg.connect(host=DBHOST,hostaddr=self.ip,port=5432,dbname="smarton",user=role,password=self.passwords[role],sslmode="verify-full",sslrootcert=str(self.server/"ca.pem"),sslcert=str(cert),sslkey=str(key),connect_timeout=5)
    def invoke(self,role,statement,args=()):
        with self.tls(role) as c:
            res=c.execute(statement,args).fetchone()[0];c.commit();return res
    def role_state(self,role):
        return self.admin("SELECT a.rolcanlogin,a.rolpassword IS NULL,has_database_privilege(a.oid,'smarton','CONNECT'),a.rolsuper,a.rolcreaterole,a.rolcreatedb,a.rolreplication,a.rolbypassrls,r.rolconfig FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid WHERE a.rolname=%s",(role,))[0]
    def activate(self,roles):
        assert set(roles).issubset(START|A01)
        for role in sorted(roles):
            old=self.role_state(role);assert old[1:8]==(True,False,False,False,False,False,False)
            assert role not in self.role_original;self.role_original[role]=old
            assert not (self.client/(role+".pem")).exists()
            self.issue(self.client,role)
        with self.admin_connect("smarton") as c:
            for role in sorted(roles):
                pw="fixture_"+secrets.token_hex(32);self.passwords[role]=pw
                c.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role),sql.Literal(pw)))
                c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
        for role in sorted(roles):
            with self.tls(role) as c:
                actual=c.execute("SELECT current_user,session_user,current_database(),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()
            self.check("bridge_role_"+role+"_actual_independent_mtls",actual==(role,role,"smarton",True))
    def allow_peer(self,role):
        assert role in {"snapshot_owner","snapshot_seed"}
        old=self.role_state(role);self.role_original[role]=old
        assert old[1] is True
        with self.admin_connect("smarton") as c:
            c.execute(sql.SQL("ALTER ROLE {} LOGIN").format(sql.Identifier(role)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
    def retire(self):
        with self.admin_connect("smarton") as c:
            if self.jit_original is not None:
                old=self.jit_original
                if "jit" in old:c.execute(sql.SQL("ALTER ROLE role_attempt_runtime SET jit TO {}").format(sql.Literal(old["jit"])))
                else:c.execute("ALTER ROLE role_attempt_runtime RESET jit")
            for role in sorted(self.role_original):
                if role=="snapshot_owner":continue
                old=self.role_original[role]
                if not old[2]:c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(role)))
                c.execute(sql.SQL("ALTER ROLE {} "+("LOGIN" if old[0] else "NOLOGIN")+" PASSWORD NULL").format(sql.Identifier(role)))
            # Owner is intentionally left local-only until terminal admin audit.
            old=self.role_original.get("snapshot_owner")
            if old is not None and not old[2]:c.execute("REVOKE CONNECT ON DATABASE smarton FROM snapshot_owner")
        self.check("bridge_all_temporary_network_roles_retired",self.admin("SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(START|A01),))==[(len(START|A01),)])
        self.check("bridge_exact_nineteen_reader_passwords_restored",self.admin("SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")==[(19,)])
        if self.jit_original is not None:self.check("bridge_exact_worker_JIT_configuration_restored",dict(v.split("=",1) for v in (self.role_state("role_attempt_runtime")[8] or []))==self.jit_original)
        with self.admin_connect("smarton") as c:
            c.execute("ALTER ROLE snapshot_owner NOLOGIN")
            c.execute("ALTER ROLE smarton_admin NOLOGIN")
            c.commit()
def operator(panel,mode,key,variant="normal"):
    role="customer_strategy_starter" if mode=="start" else "customer_strategy_dispatcher"
    plan={"purpose":"customer-strategy-operator-once-v1","mode":mode,"subject":panel.subject,"expires_at":int(time.time())+180}
    if mode=="start":plan.update(request_key=key,minutes=240)
    else:plan.update(tenant=panel.tenant)
    cert,private=panel.cert_pair(role)
    data={"fixture":"disposable-strategy-operator-mtls-v1","plan":plan,"variant":variant,"password":panel.passwords[role],"ca":(panel.server/"ca.pem").read_text(),"cert":cert.read_text(),"key":private.read_text()}
    result=json.loads(panel.cmd("sudo","-n",sys.executable,"-B",str(ROOT/OP),data=json.dumps(data).encode(),timeout=90))
    assert result["actual_root_fd_process"] is True
    return result["outcome"]
def run_start(panel,key,check):
    t,s=panel.tenant,panel.subject;actor="synthetic-strategy-operator"
    panel.allow_peer("snapshot_seed");panel.allow_peer("snapshot_owner");panel.activate(START)
    with panel.connect("snapshot_seed") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_operator',true)",(t,actor));c.commit()
    with panel.connect("snapshot_owner") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('START',%s,%s)",(t,actor));c.commit()
    check("bridge_wrong_operator_OS_identity_refused",operator(panel,"start",key,"wrong_uid")=="HOLD")
    check("bridge_start_without_independent_owner_window_refused",operator(panel,"start",key)=="REFUSED")
    check("bridge_actual_independent_policy_window",panel.invoke(LIMIT,"SELECT snapshot_v1.set_customer_strategy_run_window(240,clock_timestamp()+interval '1 day')")==1)
    check("bridge_actual_signed_root_START",operator(panel,"start",key)=="STARTED")
    check("bridge_duplicate_START_closed",operator(panel,"start",key)=="ALREADY")
    check("bridge_actual_independent_round",operator(panel,"round",key)=="STARTED")
    check("bridge_exact_five_planned_zero_generation",panel.admin("""SELECT x.stage,q.state,q.generation FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key) WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.stage""",(t,s,key))==[(n,"PLANNED",0) for n in ("A01","A02","A13","A14","GM")])
def measured_claim(panel,key,check):
    """Reuse exact reviewed positive source through its durable CLAIM only."""
    source=exact(POS,POS_BLOB)
    # Historical role membership fixture also provisions later reviewers,
    # broker/launch/evidence; this review ends before those and omits them.
    source=swap(source,'''        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A01',true),(%s,%s,'artifact_reviewer_A15',true),(%s,%s,'customer_strategy_launch_approver',true),(%s,%s,'customer_strategy_transport_broker',true)",(t,worker,t,reviewer,t,"synthetic-independent-A01-launch",t,"synthetic-independent-A01-broker"))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_evidence',true)",(t,"synthetic-independent-A01-evidence"))''','''        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A01',true),(%s,%s,'artifact_reviewer_A15',true)",(t,worker,t,reviewer))''')
    source=swap(source,'''    retire_roles(panel)
    print(json.dumps({"actual_signed_A01_independent_acceptance":True,"actual_fixture_tls_calls":1,"actual_A01_accepted":True,"provider_calls":0,"production":False,"passed":len(CHECKS),"failed":0,"checks":CHECKS},sort_keys=True),flush=True)''','''    # Claim only. The root review retires all temporary roles after the terminal audit.''')
    boundary="    # Actual independent launch review of this immutable signed plan."
    assert source.count(boundary)==1
    source=source[:source.index(boundary)]+'''    check("bridge_claim_exact_original_manifest_unchanged",panel.admin("SELECT envelope FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,key)),[(envelope,)])
    check("bridge_claim_exact_no_launch_dispatch_usage",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)"),[(0,0,0,0)])
    check("bridge_claim_held_zero_settled",panel.admin("""SELECT r.amount,o.state,b.held,b.settled FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o USING(tenant_id,request_key)
      JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key='synthetic-A01-hold'""",(t,)),[(1,"HELD",1,0)])
'''
    ns={"__name__":"current115_signed_A01_claim_only","__file__":str(ROOT/POS)}
    exec(compile(source,ns["__file__"],"exec"),ns)
    ns["connect"]=lambda _panel,role:panel.tls(role)
    ns["ROLES"]=A01;ns["secrets_material"]=secrets.token_bytes(32)
    def open_roles(_panel,_cmd):
        panel.activate(A01)
        with panel.admin_connect("smarton") as c:
            panel.jit_original=dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()[0] or []))
            c.execute("ALTER ROLE role_attempt_runtime SET jit=off")
        ns["STATE"]["jit_original"]=panel.jit_original
    ns["open_roles"]=open_roles
    # Prior signed fixture model plans are metadata-only for later stages;
    # no fabricated authorization or accepted parent history is installed.
    envelope={}
    from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
    for stage in ("A01","A02","A13","A14","GM"):
        d=lambda x:h("unbound-current115:"+stage+":"+x)
        cfg=OpenAIReviewedConfiguration(panel.tenant,"openai","gpt-4.1-mini",d("tokenizer"),d("pricing"),4096,256,1,1,int(time.time())+1800)
        envelope[stage]={"provider":"openai","model":cfg.model,"config_sha":cfg.commitment(),"credential_ref":"ref-unbound-fixture-"+stage,"credential_generation":1,"source_version_sha":d("unattested"),"purpose":"strategy-draft:"+stage,"cap_micro":1000}
    ns["before_manifest"](panel,key,envelope,panel.cmd)
    with panel.tls(LIMIT) as c:
        check("bridge_actual_independent_manifest_exact_A01",c.execute("SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '30 minutes',50000,%s)",(panel.subject,key,Jsonb(envelope))).fetchone()==(True,));c.commit()
    ns["after_manifest"](panel,key,envelope,panel.cmd)
    checks=ns["CHECKS"]
    check("bridge_actual_reviewed_A01_claim_helpers_all_unique",len(checks)==len(set(checks)) and {"claim_actual_lease_generation","claim_actual_durable_attempt","claim_claimed_worker_no_ciphertext","bridge_claim_exact_no_launch_dispatch_usage"}.issubset(set(checks)))
    print(json.dumps({"actual_current115_native_signed_A01_canonical_claim":True,"checks":checks,"passed":len(checks),"failed":0,"actual_fixture_only":True,"external_provider_calls":0,"production":False},sort_keys=True),flush=True)
    return ns["STATE"]["j"]

ROUTE_PINS={
 "snapshot_v1.manifest_transport_identity(text,text,text)":"e8b6f8f83124612d1d674f3d5cb78fe6d09aab115dd9f4fb74a8937c68d98511",
 "snapshot_v1.manifest_transport_catalog()":"e5b02e670dae09f91cb1c271e3c763e93400b9489b2107fc322d8f60451b3524",
 "snapshot_v1.manifest_launch_prerequisites()":"09b553d4af5a71afae9106a5b66eedac2bfc37e8a658faab237319763f5296fd",
 "snapshot_v1.broker_metadata_prerequisites()":"2f4f8619f9bc6ff7dffb7692438aecb2f9056e1ae82254a85ea47c8e69efe51e",
}
def route_proof(panel,check,label):
    for sig,want in ROUTE_PINS.items():
        check("bridge_"+label+"_exact_"+sig,panel.admin("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,))==[(want,)])
    check("bridge_"+label+"_A01_existing_runtime_pins_and_seams",panel.admin("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams()")==[(True,True)])
def bridge(*,root,cmd,check,info,names,rid,volume,runtime_project,server,client,issue,creds,request_sha):
    guard()
    assert re.fullmatch(r"[a-f0-9]{64}",request_sha)
    assert names==["stack-customer-identity-db","stack-consent-identity-db","stack-customer-issuer","stack-consent-issuer","stack-identity-edge","stack-reader","stack-customer-https"]
    origin=inspect(cmd,rid);originals=[info(n) for n in names]
    ids=[origin["Id"],*[x["Id"] for x in originals]]
    check("bridge_exact_original_eight_private_running_stack",len(set(ids))==8 and source_volume(origin)==volume and all(x["Config"]["Labels"]["com.docker.compose.project"]==runtime_project and x["State"]["Running"] and not x["HostConfig"]["PortBindings"] for x in [origin,*originals]))
    source_root=Path(next(m["Source"] for m in origin["Mounts"] if m["Destination"]=="/run/smarton-prospective115-runtime" and m["RW"] is False))
    approvals=(source_root/"approval.txt").read_text().splitlines()
    assert len(approvals)==5 and approvals[0]=="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
    for n in reversed(originals):cmd("docker","stop",n["Id"])
    cmd("docker","stop",origin["Id"])
    check("bridge_original_source_completely_stopped",all(not inspect(cmd,i)["State"]["Running"] for i in ids))
    check("bridge_original_exact_cluster_stopped",stopped_cluster(origin["Image"],volume)==approvals[1])
    # A clone, never a write to the accepted reader-only source.
    token=secrets.token_hex(5);prefix=runtime_project+"-a01-"+token;target=prefix+"-db";net=prefix+"-net";target_volume=prefix+"-data"
    assert re.fullmatch(r"[a-z0-9][a-z0-9_-]+",prefix)
    work=root/("a01-claim-"+token);work.mkdir(mode=0o700)
    custody=work/"source.tar";digest,manifest=backup_file(origin["Image"],volume,custody)
    record={"purpose":"native_signed_business_claim","source":volume,"image":origin["Image"],"cluster":approvals[1],"archive":custody,"sha256":digest,"manifest":manifest}
    check("bridge_source_archive_exact_verified_private",verified_record(record,record["purpose"],digest))
    volume_created=network_created=container_created=False
    old_hosts=None
    try:
        assert subprocess.run(["docker","volume","inspect",target_volume],capture_output=True).returncode!=0
        assert subprocess.run(["docker","network","inspect",net],capture_output=True).returncode!=0
        assert subprocess.run(["docker","inspect",target],capture_output=True).returncode!=0
        cmd("docker","volume","create","--label","smarton.scratch.a01="+token,target_volume);volume_created=True
        restore_file(record,record["purpose"],digest,target_volume)
        repacked=work/"clone-check.tar";_,clone_manifest=backup_file(origin["Image"],target_volume,repacked);repacked.unlink()
        check("bridge_target_is_exact_new_physical_clone",target_volume!=volume and clone_manifest==manifest and stopped_cluster(origin["Image"],target_volume)==approvals[1])
        cmd("docker","network","create","--internal","--label","smarton.scratch.a01="+token,net);network_created=True
        netinfo=json.loads(cmd("docker","network","inspect",net))[0]
        cidr=netinfo["IPAM"]["Config"][0]["Subnet"]
        check("bridge_distinct_private_activation_network",netinfo["Internal"] is True and cidr!=approvals[4])
        mount=work/"activation";mount.mkdir(mode=0o700)
        for f in ("server.pem","server.key","server-ca.pem","client-ca.pem","client-crl.pem"):
            clean_write(mount/f,(source_root/f).read_bytes())
        approval="\n".join([*approvals[:4],cidr,request_sha,str(int(time.time())+1200),"SMARTON_CURRENT115_SIGNED_A01_CLAIM_DISPOSABLE_V1"])+"\n"
        clean_write(mount/"approval.txt",approval.encode())
        sock=work/"peer";sock.mkdir(mode=0o700);os.chown(sock,70,70)
        assert len(str(sock).encode())+16<108
        cmd("docker","build","-q","-t",IMAGE,str(ROOT/"deploy/smarton/customer-prospective115-a01-claim-review"))
        gate=["-e","GITHUB_ACTIONS=true","-e","SMARTON_CURRENT115_SIGNED_A01_CLAIM_FIXTURE_ONLY=yes","-e","SMARTON_PROSPECTIVE115_A01_CLAIM_REVIEW_ENABLE=1","-e","PGDATA=/var/lib/postgresql/data/pgdata"]
        wrong=subprocess.run(["docker","run","--rm","--network","none","--read-only",*gate,"-e","SMARTON_PROSPECTIVE115_A01_CLAIM_APPROVAL_SHA256="+"0"*64,"--mount","type=bind,source="+str(mount)+",target="+ACTIVATION+",readonly","--mount","type=volume,source="+target_volume+",target=/var/lib/postgresql/data,readonly,volume-nocopy",IMAGE],capture_output=True,timeout=25)
        check("bridge_wrong_review_approval_refused_readonly",wrong.returncode==78 and b"[stage=approval]" in wrong.stderr)
        cmd("docker","run","-d","--name",target,"--label","smarton.scratch.a01="+token,"--network",net,"--network-alias",DBHOST,*gate,"-e","SMARTON_PROSPECTIVE115_A01_CLAIM_APPROVAL_SHA256="+h(approval),"--tmpfs","/run/smarton-prospective115-a01-volatile:uid=0,gid=70,mode=0710,noexec,nosuid,nodev,size=1048576","--mount","type=bind,source="+str(mount)+",target="+ACTIVATION+",readonly","--mount","type=bind,source="+str(sock)+",target="+SOCKET,"--mount","type=volume,source="+target_volume+",target=/var/lib/postgresql/data,volume-nocopy",IMAGE);container_created=True
        def target_ready():
            d=inspect(cmd,target)
            if not d["State"]["Running"]:
                p=subprocess.run(["docker","logs",target],capture_output=True,timeout=10)
                tags=re.findall(rb"SMARTon prospective115 A01 claim activation HOLD \[stage=([a-z-]+)\]",p.stdout+p.stderr)
                print(json.dumps({"bridge_activation_exit":d["State"]["ExitCode"],"hold_stage":tags[-1].decode() if tags else "unclassified"}),flush=True)
                raise AssertionError("bridge_activation_gate_exit")
            try:
                with psycopg.connect(host=str(sock),port=5432,dbname="smarton",user="smarton_admin",connect_timeout=2) as c:
                    return c.execute("SELECT current_user,inet_client_addr() IS NULL").fetchone()==("smarton_admin",True)
            except psycopg.Error:return False
        wait_for(target_ready,"bridge_exact_local_peer_ready",attempts=150,interval=.2)
        d=inspect(cmd,target);ip=d["NetworkSettings"]["Networks"][net]["IPAddress"]
        check("bridge_target_private_only_no_remote_admin_port",not d["HostConfig"]["PortBindings"] and source_volume(d)==target_volume and len(d["NetworkSettings"]["Networks"])==1 and all(not inspect(cmd,i)["State"]["Running"] for i in ids))
        panel=Panel(cmd,check,d["Id"],sock,ip,cidr,server,client,issue,creds["passwords"],"fixture-tenant-a","fixture-person","fixture-tenant-b","fixture-other-person")
        rows=panel.admin("SELECT tenant_id,subject,request_key FROM snapshot_v1.customer_strategy_request")
        assert len(rows)==1 and rows[0][:2]==(panel.tenant,panel.subject)
        key=rows[0][2]
        check("bridge_exact_native_browser_request_commitment_from_clone",h(key)==request_sha and re.fullmatch(r"[a-f0-9]{48}",key) is not None)
        check("bridge_initial_zero_claim_or_provider_rows",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_run),(SELECT count(*) FROM snapshot_v1.queue_job),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")==[(0,0,0,0,0)])
        route_proof(panel,check,"before")
        # Only the disposable hosted runner's local alias; no external name
        # resolution or host/DNS action. Restore exact original bytes.
        hosts=Path("/etc/hosts");old_hosts=hosts.read_bytes()
        assert not any(DBHOST in line.split("#",1)[0].split() for line in old_hosts.decode().splitlines())
        hosts.write_bytes(old_hosts+("" if old_hosts.endswith(b"\n") else "\n").encode()+(ip+" "+DBHOST+"\n").encode())
        check("bridge_operator_local_alias_exact_private_target",{x[4][0] for x in socket.getaddrinfo(DBHOST,5432,type=socket.SOCK_STREAM)}=={ip})
        exact(OP,OP_BLOB)
        run_start(panel,key,check)
        job=measured_claim(panel,key,check)
        assert type(job) is str and re.fullmatch(r"[a-f0-9]{48}",job)
        route_proof(panel,check,"after")
        check("bridge_only_actual_A01_RUNNING_others_PLANNED",panel.admin("""SELECT x.stage,q.state,q.generation FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key) WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.stage""",(panel.tenant,panel.subject,key))==[("A01","RUNNING",1),("A02","PLANNED",0),("A13","PLANNED",0),("A14","PLANNED",0),("GM","PLANNED",0)])
        check("bridge_no_other_provider_or_launch_rows",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE state='CLAIMED'),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")==[(1,1,1,0,0,0,0)])
        panel.retire()
        cmd("docker","stop",target)
        check("bridge_target_stopped_exact_cluster",stopped_cluster(origin["Image"],target_volume)==approvals[1])
        audit="SELECT CASE WHEN (SELECT count(*)=1 FROM snapshot_v1.customer_strategy_request WHERE encode(sha256(convert_to(request_key,'UTF8')),'hex')='"+request_sha+"') AND (SELECT count(*)=1 FROM snapshot_v1.role_attempt WHERE state='CLAIMED' AND job_id='"+job+"') AND (SELECT count(*)=0 FROM snapshot_v1.production_dispatch) AND (SELECT count(*)=0 FROM snapshot_v1.production_usage_receipt) AND (SELECT count(*)=0 FROM snapshot_v1.manifest_launch_approval) AND (SELECT count(*)=19 FROM pg_authid WHERE rolpassword IS NOT NULL) AND (SELECT count(*)=2 FROM pg_authid WHERE rolname IN ('smarton_admin','snapshot_owner') AND NOT rolcanlogin) THEN 'BRIDGE_AUDIT_OK' ELSE 'BRIDGE_AUDIT_DENY' END AS bridge_result;"
        out=cmd("docker","run","--rm","-i","--network","none","-v",target_volume+":/var/lib/postgresql/data","--entrypoint","/bin/sh",IMAGE,"-ec","su-exec postgres postgres --single -D /var/lib/postgresql/data/pgdata -c log_statement=none -c log_min_error_statement=panic smarton",data=(audit+"\n").encode())
        check("bridge_final_stopped_claim_exact_no_provider_and_local_operator_retired",b'bridge_result = "BRIDGE_AUDIT_OK"' in out)
        check("bridge_original_source_still_offline_unchanged_archive",all(not inspect(cmd,i)["State"]["Running"] for i in ids) and archive_digest(custody)==digest)
        print(json.dumps({"actual_current115_native_signed_request_clone_A01_claim":True,"actual_independent_START":True,"actual_canonical_A01_CLAIMED":True,"source_still_offline":True,"temporary_roles_retired":True,"provider_calls":0,"dispatch":0,"usage":0,"production":False}),flush=True)
    finally:
        if old_hosts is not None:Path("/etc/hosts").write_bytes(old_hosts)
        if container_created:
            d=inspect(cmd,target);assert d["Config"]["Labels"]["smarton.scratch.a01"]==token
            cmd("docker","rm","-f",target)
        if volume_created:
            d=json.loads(cmd("docker","volume","inspect",target_volume))[0];assert d["Labels"]["smarton.scratch.a01"]==token
            cmd("docker","volume","rm",target_volume)
        if network_created:
            d=json.loads(cmd("docker","network","inspect",net))[0];assert d["Labels"]["smarton.scratch.a01"]==token
            cmd("docker","network","rm",net)
        shutil.rmtree(work)
