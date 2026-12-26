"""New customer-only canonical QUEUED scratch supervisor. Source HOLD.
Exact archived installer only; original source stopped/unchanged, fresh
physical clone and reserved final TLS container, independent owner-policy
operator. No START/manifest/hold/claim/receipt/provider. Fresh native identity
only, no previous precursor action or session reuse.
"""
from pathlib import Path
from dataclasses import asdict
import base64,hashlib,json,os,pwd,re,secrets,select,shutil,sqlite3,stat,subprocess,sys,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from cryptography import x509
from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding,need,canonical,digest,SCOPE,PLAN,PURPOSE,DB_HOST,ROLES
from internal.runtime.current115_product_test_business_roles import ROLE_MATERIAL_PURPOSE
from current115_product_test_business_scratch import failure_category,ERROR_CATEGORIES,ERRNO_CATEGORIES,POLICY_DIAGNOSTIC_STAGES,guard,ROOT,BUSINESS_LABEL,SCHEMA,business_catalog,read_request,verify_operator_packet,apply_customer_only_policy,sha_scratch,read_only,verify_runtime_live
from current115_product_test_business_identity_only import fresh_identity_only,retire_identity
from current115_product_test_native_scratch import cmd,mkdir,write,protected_read,mount,wait,network_pairs,check_cert,cert_pair,inspect_resource,remove_labeled,no_ports
from customer_current115_native_backup_restore_ci import backup_file,restore_file,verified_record,stopped_cluster,digest as archive_digest
from current115_native_reviewer_e2e_host import preauth_network_stability,terminate_browser_group
from current115_product_test_canonical_customer_browser_child import PHASES
from internal.runtime.current115_product_test_profile import CUSTOMER_ORIGIN
from urllib.parse import urlsplit
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
class Scratch:
    def __init__(self,root):
        guard();self.token=secrets.token_hex(6);self.prefix="smarton-product-business-"+self.token;self.work=mkdir(root/self.prefix);self.browser_dir=Path("/tmp")/(self.prefix+"-browser");self.reserved=[];self.identity=None;self.browser=None;self.browser_created=False;self.stage="init";self.browser_last_line=b""
    def reserve(self,kind,name):need(inspect_resource(kind,name) is None);self.reserved.append((kind,name))
    def owned(self,kind,name):
        r=inspect_resource(kind,name);need(r is not None);l=r["Config"]["Labels"] if kind in ("image","container") else r["Labels"];need(l.get(BUSINESS_LABEL)==self.token);return r
    def create(self,name,args,start=True):
        self.reserve("container",name);cmd("docker","run" if start else "create",*(["-d"] if start else []),"--name",name,"--label",BUSINESS_LABEL+"="+self.token,*args);r=self.owned("container",name);no_ports(r);return r
    def build(self,name,dockerfile,context):
        self.reserve("image",name);cmd("docker","build","-q","--pull=false","--label",BUSINESS_LABEL+"="+self.token,"-f",str(ROOT/dockerfile),"-t",name,str(context),timeout=300);return self.owned("image",name)["Id"]
    def cleanup(self):
        failed=False
        try:terminate_browser_group(self.browser)
        except Exception:failed=True
        if self.browser is not None:
            for f in (self.browser.stdin,self.browser.stdout):
                if f is not None:f.close()
        order=[x for k in ("container","volume","network","image") for x in reversed(self.reserved) if x[0]==k]
        for kind,name in order:
            try:remove_labeled(cmd,kind,name,BUSINESS_LABEL,self.token)
            except Exception:failed=True
        if self.identity is not None:
            try:retire_identity(self.identity["resource"])
            except Exception:failed=True
        for created,path in ((self.browser_created,self.browser_dir),(True,self.work)):
            if created:
                try:need(path.name.startswith(self.prefix) and path.is_dir() and not path.is_symlink());shutil.rmtree(path);need(not path.exists())
                except Exception:failed=True
        need(not failed);print(json.dumps({"product_test_customer_business_cleanup":True,"production":False,"providerCalls":0},sort_keys=True),flush=True)
def pki(root):
    # Same separate server CA and client CA/CRL recipe as exact prior runtime,
    # only new test business DNS and exactly five existing customer roles.
    server=mkdir(root/"server-ca");client=mkdir(root/"client-ca")
    for d,name in ((server,"product-test-business-server-ca"),(client,"product-test-business-client-ca")):
        cmd("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+name,"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(d/"ca.key"),"-out",str(d/"ca.pem"))
    def issue(d,name,server_cert=False):
        key=d/(name+".key");csr=d/(name+".csr");crt=d/(name+".pem");ext=d/(name+".ext")
        cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+name,"-keyout",str(key),"-out",str(csr))
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+("serverAuth\nsubjectAltName=DNS:business.product-test.smarton.invalid" if server_cert else "clientAuth")+"\n")
        cmd("openssl","x509","-req","-days","1","-in",str(csr),"-CA",str(d/"ca.pem"),"-CAkey",str(d/"ca.key"),"-CAcreateserial","-extfile",str(ext),"-out",str(crt))
        return crt,key
    cert,key=issue(server,DB_HOST,True);pairs={role:issue(client,role) for role in sorted(ROLES)}
    (client/"index").write_text("");(client/"serial").write_text("1000\n");(client/"crlnumber").write_text("1000\n")
    config=client/"ca.cnf";config.write_text("[ ca ]\ndefault_ca = x\n[ x ]\ndatabase = "+str(client/"index")+"\nserial = "+str(client/"serial")+"\ncrlnumber = "+str(client/"crlnumber")+"\nprivate_key = "+str(client/"ca.key")+"\ncertificate = "+str(client/"ca.pem")+"\ndefault_md = sha256\ndefault_crl_days = 1\n")
    cmd("openssl","ca","-gencrl","-config",str(config),"-out",str(client/"crl.pem"))
    return server,client,cert,key,pairs
BUSINESS_STAGES=frozenset(("init","original_inspect","original_stop","archive_backup","physical_restore","policy_container_start","policy_container_ready","policy_catalog","business_network","runtime_image","fresh_identity","runtime_pki","runtime_reserve","operator_policy","operator_verify","policy_setup","policy_stop","runtime_start","runtime_ready","customer_role_material","customer_app_start","customer_app_ready","browser_prepare","browser_auth_phase","browser_request_phase","browser_terminal","original_integrity","complete"))|POLICY_DIAGNOSTIC_STAGES
RUNTIME_HOLD_STAGES=frozenset(("entry","unreviewed-source","gate","pgdata","ambient","mount","mount-readonly","inventory","mode","size","approval","scope","request","expiry","projection","fixed-client-ip","system-id","digest","cidr","installed-volume","cluster","pki-count","pki-date","pki-ca","distinct-ca","server-chain","server-san","server-key","crl","volatile-mount","private-residue","catalog"))
def failure_diagnostic(s,local,exc):
    """Only fixed categories and bounded local readonly counts; no raw context.
    No retry, no new authority, unavailable remains null.
    """
    cat,err=failure_category(exc);out={"product_test_customer_business_diagnostic":True,"stage":s.stage if s.stage in BUSINESS_STAGES else "unknown","category":cat,"errno":err,"production":False,"providerCalls":0,"resources":{},"catalog":{},"local_marker":None,"original_archive_unchanged":None,"runtime_hold":None,"customer_app_hold":None,"browser":None}
    for label,namekey in (("policy","policy_db"),("runtime","runtime"),("customer_app","app")):
        name=local.get(namekey)
        if type(name) is not str:continue
        try:
            item=s.owned("container",name);state=item["State"];status=state.get("Status")
            out["resources"][label]={"state":status if status in ("created","running","paused","restarting","removing","exited","dead") else "unknown","exit":state.get("ExitCode") if type(state.get("ExitCode")) is int else None,"oom":state.get("OOMKilled") is True}
            if label=="customer_app":
                q=subprocess.run(["docker","logs","--tail","20",name],capture_output=True,timeout=3)
                if q.returncode==0 and len(q.stdout)+len(q.stderr)<=65536:
                    out["customer_app_hold"]=parse_customer_app_hold(q.stdout+b"\n"+q.stderr)
            if label=="runtime":
                q=subprocess.run(["docker","logs","--tail","20",name],capture_output=True,timeout=3)
                matches=[]
                if q.returncode==0 and len(q.stdout)+len(q.stderr)<=65536:
                    for line in (q.stdout+b"\n"+q.stderr).splitlines():
                        m=re.fullmatch(rb"SMARTon product-test canonical customer TLS runtime HOLD \[stage=([a-z0-9-]+)\]",line)
                        if m and m[1].decode() in RUNTIME_HOLD_STAGES:matches.append(m[1].decode())
                if len(matches)==1:out["runtime_hold"]=matches[0]
            if label in ("policy","runtime") and status=="running":out["catalog"][label]=readonly_failure_counts(name)
        except Exception:pass
    try:
        path=local["state"]/"request.sqlite";a=path.lstat()
        need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(65534,65534,0o600,1))
        c=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=2)
        try:
            c.execute("PRAGMA query_only=ON")
            rows=c.execute("SELECT phase FROM request_gate").fetchall()
            need(len(rows)<=1 and all(x[0] in ("OPEN","CLAIMED","QUEUED") for x in rows))
            out["local_marker"]={"rows":len(rows),"open":sum(x[0]=="OPEN" for x in rows),"claimed":sum(x[0]=="CLAIMED" for x in rows),"queued":sum(x[0]=="QUEUED" for x in rows)}
        finally:c.close()
    except Exception:pass
    try:out["original_archive_unchanged"]=archive_digest(s.work/"source.tar")==local["source_sha"] and stopped_cluster(local["original"]["Image"],local["source"])==local["original_ident"]
    except Exception:pass
    try:out["browser"]=parse_browser_diagnostic(s.browser_last_line)
    except Exception:pass
    print(json.dumps(out,sort_keys=True),flush=True)
def parse_customer_app_hold(raw):
    from internal.runtime.current115_product_test_canonical_customer import APP_START_STAGES,APP_START_ERRORS,APP_START_ERRNOS
    from internal.runtime.current115_product_test_business_roles import ROLE_SESSION_STAGES
    prefix=b"PRODUCT_TEST_CUSTOMER_APP_START_HOLD "
    if type(raw) is not bytes or len(raw)>65536:return None
    lines=[x for x in raw.splitlines() if x.startswith(prefix)]
    if len(lines)!=1 or len(lines[0])>512:return None
    try:
        value=json.loads(lines[0][len(prefix):])
        need(type(value) is dict and value["stage"] in APP_START_STAGES and value["category"] in APP_START_ERRORS and value["errno"] in APP_START_ERRNOS)
        if value["stage"]=="rpc_readiness":
            need(set(value)=={"stage","category","errno","readiness","role_session"})
            read=value["readiness"];need(type(read) is dict and set(read)=={"challenge","request"} and all(v in ("true","false","raised","uncalled") for v in read.values()) and (read["challenge"]=="true" or read["request"]=="uncalled"))
            proof=value["role_session"];need(type(proof) is dict and set(proof)=={"role","stage","match"} and proof["role"] in ROLES|{None} and proof["stage"] in ROLE_SESSION_STAGES)
            m=proof["match"];need(m is None or (type(m) is dict and set(m)=={"server","ssl","issuer","serial"} and all(type(v) is bool for v in m.values())))
        else:need(set(value)=={"stage","category","errno"})
        return value
    except Exception:return None
def parse_browser_diagnostic(line):
    from current115_product_test_canonical_customer_browser import BROWSER_STAGES,HTTP_ROUTES,HTTP_STATES
    from current115_native_reviewer_browser_child import NETWORK_CATEGORIES
    prefix=b"PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_DIAGNOSTIC "
    if type(line) is not bytes or len(line)>4096 or not line.startswith(prefix):return None
    v=json.loads(line[len(prefix):]);need(type(v) is dict and set(v)=={"stage","category","errno","network","http"})
    need(v["stage"] in BROWSER_STAGES and v["category"] in ERROR_CATEGORIES|{"playwright_timeout","playwright_error"} and v["errno"] in ERRNO_CATEGORIES and v["network"] in NETWORK_CATEGORIES|{"not_playwright","unclassified","ambiguous","other"})
    rows=v["http"];need(type(rows) is dict and set(rows)<=HTTP_ROUTES and all(type(x) is list and len(x)==2 and type(x[0]) is int and 100<=x[0]<=599 and x[1] in HTTP_STATES for x in rows.values()))
    return v
def readonly_failure_counts(db):
    result={"counts":None,"session_tables":{},"archive_marker":None,"read_only":True}
    names={"request":"customer_strategy_request","queue_grant":"queue_grant","limit":"customer_strategy_limit","membership":"membership","tenant":"tenant","run_job":"customer_strategy_run_job","attempt_grant":"role_attempt_grant","attempt":"role_attempt","dispatch":"production_dispatch","usage":"production_usage_receipt","broker_binding":"manifest_broker_binding"}
    # Fixed root peer READ ONLY only; no arbitrary SQL from callers.
    try:
        parts=[("'"+k+"'", "(SELECT count(*) FROM snapshot_v1."+table+")") for k,table in names.items()]
        parts.extend((("'principal_policy'","(SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='POLICY')"),("'principal_start'","(SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='START')"),("'password_roles'","(SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL)"),("'extra_worker_connect'","(SELECT count(*) FROM pg_roles WHERE rolname IN ('customer_strategy_starter','customer_strategy_dispatcher','role_attempt_runtime','vault_writer') AND has_database_privilege(oid,'smarton','CONNECT'))"),("'temporary_policy_connect'","(SELECT count(*) FROM pg_roles WHERE rolname IN ('snapshot_seed','customer_strategy_limit_admin') AND has_database_privilege(oid,'smarton','CONNECT'))")))
        raw=read_only(db,"SELECT json_build_object("+",".join(k+","+expr for k,expr in parts)+")")
        d=json.loads(raw);need(set(d)==set(names)|{"principal_policy","principal_start","password_roles","extra_worker_connect","temporary_policy_connect"} and all(type(v) is int and 0<=v<=100000 for v in d.values()));result["counts"]=d
    except Exception:pass
    for table in ("customer_session","customer_session_token","session","oidc_challenge","oidc_authorization_challenge","browser_session_generation"):
        try:
            present=read_only(db,"SELECT (to_regclass('snapshot_v1."+table+"') IS NOT NULL)::text")=="true"
            if present:
                v=read_only(db,"SELECT count(*) FROM snapshot_v1."+table);need(v.isdigit() and int(v)<=100000);result["session_tables"][table]=int(v)
            else:result["session_tables"][table]=None
        except Exception:result["session_tables"][table]=None
    try:
        cluster,journal,plan=business_catalog(db);result["archive_marker"]={"cluster_shape":re.fullmatch(r"[0-9]{19,20}",cluster) is not None,"journal_shape":re.fullmatch(r"[a-f0-9]{64}",journal) is not None,"exact_plan":plan==PLAN}
    except Exception:pass
    return result
def independent_business_operator(work,policy,private_fd,public_sha):
    path=work/"operator-policy.json";raw=canonical(policy);write(path,raw)
    r=subprocess.run([sys.executable,"-B",str(ROOT/"tests/deploy/current115_product_test_business_operator.py"),"--policy",str(path),"--sha",digest(raw),"--private-fd",str(private_fd),"--public-sha",public_sha],pass_fds=(private_fd,),capture_output=True,timeout=45,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
    if r.returncode!=0:
        try:
            from current115_product_test_business_operator import OPERATOR_STAGES
            prefix=b"PRODUCT_TEST_BUSINESS_OPERATOR_DIAGNOSTIC ";matches=[]
            if len(r.stderr)<=8192:
                for line in r.stderr.splitlines():
                    if not line.startswith(prefix):continue
                    x=json.loads(line[len(prefix):]);need(type(x) is dict and set(x)=={"stage","category","errno"} and x["stage"] in OPERATOR_STAGES and x["category"] in ERROR_CATEGORIES and x["errno"] in ERRNO_CATEGORIES);matches.append(x)
            if len(matches)==1:print(json.dumps({"product_test_business_operator_diagnostic":True,**matches[0],"production":False},sort_keys=True),flush=True)
        except Exception:pass
    need(r.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",r.stdout) is not None);return r.stdout.decode().strip()
def actual_request_only(root,project,db,sql,dc,creds,profile,check):
    guard();s=Scratch(root)
    try:
        s.stage="original_inspect"
        original=json.loads(cmd("docker","inspect",db))[0];source=next(x["Name"] for x in original["Mounts"] if x["Type"]=="volume" and x["Destination"]=="/var/lib/postgresql/data")
        original_ident=sql(profile.core.ADMIN,"SELECT system_identifier::text FROM pg_control_system()")
        s.stage="original_stop"
        dc("--profile","prospective115-peer-review","stop","prospective-business-db")
        need(stopped_cluster(original["Image"],source)==original_ident)
        s.stage="archive_backup"
        source_sha,manifest=backup_file(original["Image"],source,s.work/"source.tar")
        record={"purpose":"SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_ARCHIVE_V1","source":source,"image":original["Image"],"cluster":original_ident,"archive":s.work/"source.tar","sha256":source_sha,"manifest":manifest}
        need(verified_record(record,record["purpose"],source_sha))
        s.stage="physical_restore"
        target=s.prefix+"-data";s.reserve("volume",target);cmd("docker","volume","create","--label",BUSINESS_LABEL+"="+s.token,target);restore_file(record,record["purpose"],source_sha,target);need(stopped_cluster(original["Image"],target)==original_ident)
        s.stage="policy_container_start"
        policy_db=s.prefix+"-policy";pi=s.create(policy_db,["--network","none","--mount","type=volume,source="+target+",target=/var/lib/postgresql/data","-e","PGDATA=/var/lib/postgresql/data/pgdata",PG,"-c","listen_addresses=","-c","log_statement=none","-c","log_min_error_statement=panic"])
        def policy_ready():
            r=subprocess.run(["docker","exec","-u","postgres",policy_db,"psql","-XAtw","-d","smarton","-U","smarton_admin","-c","SELECT 1"],capture_output=True,timeout=5);return r.returncode==0 and r.stdout.strip()==b"1"
        s.stage="policy_container_ready"
        wait(policy_ready,time.time()+45);cluster,journal,plan=business_catalog(policy_db);need(cluster==original_ident and plan==PLAN)
        s.stage="policy_catalog"
        check("actual_business_fresh_archive_clone_exact_cluster",True)
        s.stage="business_network"
        netn,_=network_pairs();net=s.prefix+"-network";s.reserve("network",net);cmd("docker","network","create","--internal","--subnet",str(netn),"--label",BUSINESS_LABEL+"="+s.token,net);net_id=s.owned("network",net)["Id"]
        db_ip=str(netn.network_address+10);customer_ip=str(netn.network_address+11);reviewer_ip=str(netn.network_address+12)
        s.stage="runtime_image"
        image=s.prefix+"-runtime:review";image_id=s.build(image,"deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile",ROOT/"deploy/smarton/customer-current115-product-test-business-runtime")
        s.stage="fresh_identity"
        native=fresh_identity_only();s.identity=native
        identity=native["approval"];i=identity.record();key=secrets.token_hex(24);until=min(native["expires_at"],int(time.time())+240)
        native_raw=("\n".join((SCOPE,cluster,journal,PLAN,str(netn),digest(key.encode("ascii")),str(until),PURPOSE))+"\n").encode("ascii")
        native_sha=digest(native_raw);projection=("\n".join(("SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_V1",native_sha,customer_ip,str(until)))+"\n").encode("ascii")
        s.stage="runtime_pki"
        runtime_dir=mkdir(s.work/"runtime");pki_root=mkdir(s.work/"pki");server,client,crt,priv,pairs=pki(pki_root)
        for src,name in ((crt,"server.pem"),(priv,"server.key"),(server/"ca.pem","server-ca.pem"),(client/"ca.pem","client-ca.pem"),(client/"crl.pem","client-crl.pem")):write(runtime_dir/name,src.read_bytes())
        s.stage="runtime_reserve"
        runtime=s.prefix+"-runtime"
        ri=s.create(runtime,["--network",net,"--ip",db_ip,"--network-alias",DB_HOST,"--user","0:0","--tmpfs","/run/smarton-product-test-business-volatile:uid=0,gid=70,mode=0710","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_ENABLE=1","-e","SMARTON_PRODUCT_TEST_BUSINESS_NATIVE_APPROVAL_SHA256="+native_sha,"-e","SMARTON_PRODUCT_TEST_BUSINESS_PROJECTION_SHA256="+digest(projection),"--mount","type=volume,source="+target+",target=/var/lib/postgresql/data","--mount",mount(runtime_dir,"/run/smarton-product-test-business-runtime"),image],start=False)
        # New and distinct UI certs (customer secret/key not shared with reviewer).
        ui=mkdir(s.work/"ui-pki");cca,ccert,ckey=cert_pair(ui,"customer-ui",["customer.product-test.smarton.invalid"]);rca,rcert,rkey=cert_pair(ui,"reviewer-ui",["product-review.smarton.invalid"])
        customer_pin=check_cert(cca.read_bytes(),ccert.read_bytes(),["customer.product-test.smarton.invalid"])
        operator_key=Ed25519PrivateKey.generate();pub=operator_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);pubsha=digest(pub);privpath=s.work/"operator-private.key"
        write(privpath,operator_key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()));del operator_key
        s.stage="operator_policy"
        policy=dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_PREP_POLICY_V1",token=s.token,work=str(s.work),source_container_id=original["Id"],source_volume=source,source_image_id=original["Image"],source_archive_sha=source_sha,source_archive_manifest=list(manifest),policy_container=policy_db,policy_container_id=pi["Id"],target_container=runtime,target_container_id=ri["Id"],target_volume=target,target_image_id=image_id,network_name=net,network_id=net_id,private_cidr=str(netn),db_ip=db_ip,customer_business_ip=customer_ip,reviewer_business_ip=reviewer_ip,customer_ui_ip=native["customer_ui_ip"],reviewer_ui_ip=native["reviewer_ui_ip"],identity_approval_path=str(native["approval_path"]),identity_approval_sha=identity.digest,native_key_policy_sha=native["key_sha"],keys_path=str(native["keys_path"]),customer_ui_ca_sha=digest(cca.read_bytes()),customer_ui_cert_sha=digest(ccert.read_bytes()),reviewer_ui_ca_sha=digest(rca.read_bytes()),reviewer_ui_cert_sha=digest(rcert.read_bytes()),request_key=key,expires_at=until,signing_public_sha=pubsha)
        fd=os.open(privpath,os.O_RDONLY|os.O_NOFOLLOW)
        try:bsha=independent_business_operator(s.work,policy,fd,pubsha)
        finally:os.close(fd);privpath.unlink()
        s.stage="operator_verify"
        approved_native=protected_read(s.work/"native-approval.txt",4096);need(approved_native==native_raw)
        native_record=parse_native(approved_native,expected_sha=native_sha,now=int(time.time()))
        scratch=json.loads(protected_read(s.work/"scratch.json",16384));scratch_sha=sha_scratch(scratch)
        braw=protected_read(s.work/"binding.json",16384);reviewer_policy_sha=json.loads(braw)["product_identity_policy_sha"]
        binding=parse_binding(braw,expected_sha=bsha,native=native_record,identity=identity,expected_native_policy_sha=native["key_sha"],expected_reviewer_policy_sha=reviewer_policy_sha,expected_scratch_sha=scratch_sha,now=int(time.time()))
        packet_raw=protected_read(s.work/"customer-only-packet.json",8192);packet_signature=protected_read(s.work/"customer-only-packet.sig",64)
        approval=verify_operator_packet(raw=packet_raw,signature=packet_signature,public=pub,expected_public_sha=pubsha,binding=binding,scratch=scratch,now=int(time.time()))
        check("actual_independent_signed_customer_only_business_binding",True)
        s.stage="policy_setup"
        need(apply_customer_only_policy(policy_db,binding=binding,scratch=scratch,packet_raw=packet_raw,packet_signature=packet_signature,public=pub,expected_public_sha=pubsha,diagnostic=lambda v:setattr(s,"stage",v)))
        check("actual_canonical_customer_queuegrant_policy_limit_no_start_or_request",True)
        s.stage="policy_stop"
        cmd("docker","stop",policy_db);remove_labeled(cmd,"container",policy_db,BUSINESS_LABEL,s.token)
        need(stopped_cluster(original["Image"],target)==cluster)
        write(runtime_dir/"approval.txt",approved_native);write(runtime_dir/"projection.txt",projection)
        s.stage="runtime_start"
        cmd("docker","start",runtime)
        def ready():
            try:return business_catalog(runtime)==(cluster,journal,PLAN)
            except Exception:return False
        s.stage="runtime_ready"
        wait(ready,min(time.time()+30,until));need(verify_runtime_live(scratch,s.token) and read_request(runtime,binding,0));check("actual_same_reserved_tls_business_runtime_zero_request",True)
        s.stage="customer_role_material"
        role_dir=mkdir(s.work/"customer-roles",0o750,0,65534);write(role_dir/"db-ca.pem",(server/"ca.pem").read_bytes(),gid=65534,mode=0o440);material={}
        for role,(cert,keyfile) in pairs.items():
            crt_bytes=cert.read_bytes();key_bytes=keyfile.read_bytes();pw=creds["passwords"][role].encode("ascii")
            for suffix,raw in ((".crt",crt_bytes),(".key",key_bytes),(".password",pw)):write(role_dir/(role+suffix),raw,uid=65534,gid=65534,mode=0o400)
            material[role]=dict(cert_sha=digest(crt_bytes),key_sha=digest(key_bytes),password_sha=digest(pw))
        rm=canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ROLE_MATERIAL_V1",binding_sha=bsha,db_ca_sha=digest((server/"ca.pem").read_bytes()),client_issuer_dn="/CN=product-test-business-client-ca",roles=material));write(role_dir/"role-material.json",rm,gid=65534,mode=0o440)
        material_sha=digest(rm);appdir=mkdir(s.work/"customer",0o750,0,65534);state=mkdir(s.work/"customer-state",0o700,65534,65534)
        for name,raw in (("native-approval.txt",approved_native),("binding.json",braw),("identity-approval.json",protected_read(native["approval_path"],16384)),("keys.json",protected_read(native["keys_path"],16384)),("issuer-ca.pem",native["issuer_ca"].read_bytes()),("issuer-cert.pem",native["issuer_cert"].read_bytes()),("customer-client-secret",native["customer_secret"].encode("ascii")),("cookie-key",secrets.token_bytes(32)),("ui-ca.pem",cca.read_bytes()),("ui-cert.pem",ccert.read_bytes()),("ui-key.pem",ckey.read_bytes())):write(appdir/name,raw,gid=65534,mode=0o440)
        exact_pins=(native_sha,bsha,identity.digest,native["key_sha"],reviewer_policy_sha,scratch_sha,material_sha)
        s.stage="customer_app_start"
        app=s.prefix+"-customer"
        s.create(app,["--network",net,"--ip",customer_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","--read-only","--tmpfs","/tmp:mode=1777","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","--mount",mount(appdir,"/run/smarton-product-test-canonical-customer"),"--mount",mount(role_dir,"/run/smarton-product-test-business-role"),"--mount",mount(state,"/run/smarton-product-test-canonical-state",False),native["app_image"],*exact_pins])
        cmd("docker","network","connect","--ip",native["customer_ui_ip"],"--alias","customer.product-test.smarton.invalid",native["ui_network"],app)
        need(verify_runtime_live(scratch,s.token,customer_container=app))
        def health():
            q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(cca),"--pinnedpubkey","sha256//"+customer_pin,"--resolve","customer.product-test.smarton.invalid:443:"+native["customer_ui_ip"],"-o","/dev/null","-w","%{http_code}",CUSTOMER_ORIGIN+"/"],capture_output=True,timeout=4)
            return q.returncode==0 and q.stdout==b"404"
        s.stage="customer_app_ready"
        prep=min(time.time()+25,until);wait(health,prep);preauth_network_stability(operator_until=until,preparation_until=prep,health=health)
        check("actual_private_customer_app_vetted_pg_roles_no_provider",True)
        s.stage="browser_prepare"
        pw=pwd.getpwnam(os.environ["SUDO_USER"]);need(pw.pw_uid not in (0,65534));mkdir(s.browser_dir,0o750,0,pw.pw_gid);s.browser_created=True
        p=s.browser_dir/"plan.json";pr=canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_V1",issuer_ip=native["issuer_ip"],customer_ui_ip=native["customer_ui_ip"],ui_cidr=native["ui_cidr"],issuer_pin=native["issuer_pin"],customer_pin=customer_pin,customer=asdict(native["customer"]),expires_at=until));write(p,pr,gid=pw.pw_gid,mode=0o440)
        s.browser=subprocess.Popen(["setpriv","--reuid",str(pw.pw_uid),"--regid",str(pw.pw_gid),"--clear-groups",sys.executable,"-B",str(ROOT/"tests/deploy/current115_product_test_canonical_customer_browser_child.py"),str(p),digest(pr)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
        session_digest=None
        for j,phase in enumerate(PHASES):
            s.stage="browser_auth_phase" if j==0 else "browser_request_phase"
            remaining=max(0,until-time.time());need(remaining>0 and bool(select.select([s.browser.stdout],[],[],remaining)[0]));s.browser_last_line=s.browser.stdout.readline(4096);need(s.browser_last_line==("PRODUCT_TEST_CANONICAL_CUSTOMER_EVENT "+phase+"\n").encode("ascii"))
            need(read_request(runtime,binding,j))
            witness=cmd("docker","exec","-u","65534:65534",app,"/usr/bin/python3","-I","/deployment/current115-product-test-session-witness.py",*exact_pins,"OPEN" if j==0 else "QUEUED",timeout=10).decode().strip();need(re.fullmatch(r"[a-f0-9]{64}",witness) is not None)
            if session_digest is None:session_digest=bytes.fromhex(witness)
            else:need(session_digest==bytes.fromhex(witness))
            check("actual_"+phase.lower()+"_same_verified_pg_session",True)
            s.browser.stdin.write(("ACK "+phase+"\n").encode("ascii"));s.browser.stdin.flush()
        s.stage="browser_terminal"
        need(bool(select.select([s.browser.stdout],[],[],max(0,until-time.time()))[0]));s.browser_last_line=s.browser.stdout.readline(4096);need(s.browser_last_line==b"PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_TERMINAL\n" and s.browser.wait(timeout=5)==0)
        need(verify_runtime_live(scratch,s.token,customer_container=app) and read_request(runtime,binding,1));check("actual_exact_one_canonical_queued_no_execution_or_receipt",True)
        # Customer-only positive ends here. No owner/START/claim or reuse in
        # another scratch; session digest never logged or exported.
        del session_digest
        s.stage="original_integrity"
        need(archive_digest(s.work/"source.tar")==source_sha and stopped_cluster(original["Image"],source)==original_ident)
        check("actual_original_archive_source_unchanged",True);s.stage="complete"
    except Exception as e:
        failure_diagnostic(s,locals(),e);raise
    finally:s.cleanup()
def main():
    guard()
    from customer_prospective115_host_compose_ci import main as install_main
    install_main(runtime_test=actual_request_only)
if __name__=="__main__":
    try:main()
    except Exception:print("PRODUCT_TEST_CANONICAL_CUSTOMER_SCRATCH_HOLD",flush=True);raise SystemExit(78)
