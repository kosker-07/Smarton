"""New customer-only canonical QUEUED scratch supervisor. Source HOLD.
Exact archived installer only; original source stopped/unchanged, fresh
physical clone and reserved final TLS container, independent owner-policy
operator. No START/manifest/hold/claim/receipt/provider. Fresh native identity
only, no previous precursor action or session reuse.
"""
from pathlib import Path
from dataclasses import asdict
import base64,hashlib,json,os,pwd,re,secrets,select,shutil,subprocess,sys,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from cryptography import x509
from internal.runtime.current115_product_test_canonical_binding import parse_native,parse_binding,need,canonical,digest,SCOPE,PLAN,PURPOSE,DB_HOST,ROLES
from internal.runtime.current115_product_test_business_roles import ROLE_MATERIAL_PURPOSE
from current115_product_test_business_scratch import guard,ROOT,BUSINESS_LABEL,SCHEMA,business_catalog,read_request,verify_operator_packet,apply_customer_only_policy,sha_scratch,read_only,verify_runtime_live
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
        guard();self.token=secrets.token_hex(6);self.prefix="smarton-product-business-"+self.token;self.work=mkdir(root/self.prefix);self.browser_dir=Path("/tmp")/(self.prefix+"-browser");self.reserved=[];self.identity=None;self.browser=None;self.browser_created=False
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
def independent_business_operator(work,policy,private_fd,public_sha):
    path=work/"operator-policy.json";raw=canonical(policy);write(path,raw)
    r=subprocess.run([sys.executable,"-B",str(ROOT/"tests/deploy/current115_product_test_business_operator.py"),"--policy",str(path),"--sha",digest(raw),"--private-fd",str(private_fd),"--public-sha",public_sha],pass_fds=(private_fd,),capture_output=True,timeout=45,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
    need(r.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",r.stdout) is not None);return r.stdout.decode().strip()
def actual_request_only(root,project,db,sql,dc,creds,profile,check):
    guard();s=Scratch(root)
    try:
        original=json.loads(cmd("docker","inspect",db))[0];source=next(x["Name"] for x in original["Mounts"] if x["Type"]=="volume" and x["Destination"]=="/var/lib/postgresql/data")
        original_ident=sql(profile.core.ADMIN,"SELECT system_identifier::text FROM pg_control_system()")
        dc("--profile","prospective115-peer-review","stop","prospective-business-db")
        need(stopped_cluster(original["Image"],source)==original_ident)
        source_sha,manifest=backup_file(original["Image"],source,s.work/"source.tar")
        record={"purpose":"SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_ARCHIVE_V1","source":source,"image":original["Image"],"cluster":original_ident,"archive":s.work/"source.tar","sha256":source_sha,"manifest":manifest}
        need(verified_record(record,record["purpose"],source_sha))
        target=s.prefix+"-data";s.reserve("volume",target);cmd("docker","volume","create","--label",BUSINESS_LABEL+"="+s.token,target);restore_file(record,record["purpose"],source_sha,target);need(stopped_cluster(original["Image"],target)==original_ident)
        policy_db=s.prefix+"-policy";pi=s.create(policy_db,["--network","none","--mount","type=volume,source="+target+",target=/var/lib/postgresql/data","-e","PGDATA=/var/lib/postgresql/data/pgdata",PG,"-c","listen_addresses=","-c","log_statement=none","-c","log_min_error_statement=panic"])
        def policy_ready():
            r=subprocess.run(["docker","exec","-u","postgres",policy_db,"psql","-XAtw","-d","smarton","-U","smarton_admin","-c","SELECT 1"],capture_output=True,timeout=5);return r.returncode==0 and r.stdout.strip()==b"1"
        wait(policy_ready,time.time()+45);cluster,journal,plan=business_catalog(policy_db);need(cluster==original_ident and plan==PLAN)
        check("actual_business_fresh_archive_clone_exact_cluster",True)
        netn,_=network_pairs();net=s.prefix+"-network";s.reserve("network",net);cmd("docker","network","create","--internal","--subnet",str(netn),"--label",BUSINESS_LABEL+"="+s.token,net);net_id=s.owned("network",net)["Id"]
        db_ip=str(netn.network_address+10);customer_ip=str(netn.network_address+11);reviewer_ip=str(netn.network_address+12)
        image=s.prefix+"-runtime:review";image_id=s.build(image,"deploy/smarton/customer-current115-product-test-business-runtime/Dockerfile",ROOT/"deploy/smarton/customer-current115-product-test-business-runtime")
        native=fresh_identity_only();s.identity=native
        identity=native["approval"];i=identity.record();key=secrets.token_hex(24);until=min(native["expires_at"],int(time.time())+240)
        native_raw=("\n".join((SCOPE,cluster,journal,PLAN,str(netn),digest(key.encode("ascii")),str(until),PURPOSE))+"\n").encode("ascii")
        native_sha=digest(native_raw);projection=("\n".join(("SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_V1",native_sha,customer_ip,str(until)))+"\n").encode("ascii")
        runtime_dir=mkdir(s.work/"runtime");pki_root=mkdir(s.work/"pki");server,client,crt,priv,pairs=pki(pki_root)
        for src,name in ((crt,"server.pem"),(priv,"server.key"),(server/"ca.pem","server-ca.pem"),(client/"ca.pem","client-ca.pem"),(client/"crl.pem","client-crl.pem")):write(runtime_dir/name,src.read_bytes())
        runtime=s.prefix+"-runtime"
        ri=s.create(runtime,["--network",net,"--ip",db_ip,"--network-alias",DB_HOST,"--user","0:0","--tmpfs","/run/smarton-product-test-business-volatile:uid=0,gid=70,mode=0710","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_ENABLE=1","-e","SMARTON_PRODUCT_TEST_BUSINESS_NATIVE_APPROVAL_SHA256="+native_sha,"-e","SMARTON_PRODUCT_TEST_BUSINESS_PROJECTION_SHA256="+digest(projection),"--mount","type=volume,source="+target+",target=/var/lib/postgresql/data","--mount",mount(runtime_dir,"/run/smarton-product-test-business-runtime"),image],start=False)
        # New and distinct UI certs (customer secret/key not shared with reviewer).
        ui=mkdir(s.work/"ui-pki");cca,ccert,ckey=cert_pair(ui,"customer-ui",["customer.product-test.smarton.invalid"]);rca,rcert,rkey=cert_pair(ui,"reviewer-ui",["product-review.smarton.invalid"])
        customer_pin=check_cert(cca.read_bytes(),ccert.read_bytes(),["customer.product-test.smarton.invalid"])
        operator_key=Ed25519PrivateKey.generate();pub=operator_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);pubsha=digest(pub);privpath=s.work/"operator-private.key"
        write(privpath,operator_key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()));del operator_key
        policy=dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ONLY_PREP_POLICY_V1",token=s.token,work=str(s.work),source_container_id=original["Id"],source_volume=source,source_image_id=original["Image"],source_archive_sha=source_sha,source_archive_manifest=list(manifest),policy_container=policy_db,policy_container_id=pi["Id"],target_container=runtime,target_container_id=ri["Id"],target_volume=target,target_image_id=image_id,network_name=net,network_id=net_id,private_cidr=str(netn),db_ip=db_ip,customer_business_ip=customer_ip,reviewer_business_ip=reviewer_ip,customer_ui_ip=native["customer_ui_ip"],reviewer_ui_ip=native["reviewer_ui_ip"],identity_approval_path=str(native["approval_path"]),identity_approval_sha=identity.digest,native_key_policy_sha=native["key_sha"],keys_path=str(native["keys_path"]),customer_ui_ca_sha=digest(cca.read_bytes()),customer_ui_cert_sha=digest(ccert.read_bytes()),reviewer_ui_ca_sha=digest(rca.read_bytes()),reviewer_ui_cert_sha=digest(rcert.read_bytes()),request_key=key,expires_at=until,signing_public_sha=pubsha)
        fd=os.open(privpath,os.O_RDONLY|os.O_NOFOLLOW)
        try:bsha=independent_business_operator(s.work,policy,fd,pubsha)
        finally:os.close(fd);privpath.unlink()
        approved_native=protected_read(s.work/"native-approval.txt",4096);need(approved_native==native_raw)
        native_record=parse_native(approved_native,expected_sha=native_sha,now=int(time.time()))
        scratch=json.loads(protected_read(s.work/"scratch.json",16384));scratch_sha=sha_scratch(scratch)
        braw=protected_read(s.work/"binding.json",16384);reviewer_policy_sha=json.loads(braw)["product_identity_policy_sha"]
        binding=parse_binding(braw,expected_sha=bsha,native=native_record,identity=identity,expected_native_policy_sha=native["key_sha"],expected_reviewer_policy_sha=reviewer_policy_sha,expected_scratch_sha=scratch_sha,now=int(time.time()))
        packet_raw=protected_read(s.work/"customer-only-packet.json",8192);packet_signature=protected_read(s.work/"customer-only-packet.sig",64)
        approval=verify_operator_packet(raw=packet_raw,signature=packet_signature,public=pub,expected_public_sha=pubsha,binding=binding,scratch=scratch,now=int(time.time()))
        check("actual_independent_signed_customer_only_business_binding",True)
        need(apply_customer_only_policy(policy_db,binding=binding,scratch=scratch,packet_raw=packet_raw,packet_signature=packet_signature,public=pub,expected_public_sha=pubsha))
        check("actual_canonical_customer_queuegrant_policy_limit_no_start_or_request",True)
        cmd("docker","stop",policy_db);remove_labeled(cmd,"container",policy_db,BUSINESS_LABEL,s.token)
        need(stopped_cluster(original["Image"],target)==cluster)
        write(runtime_dir/"approval.txt",approved_native);write(runtime_dir/"projection.txt",projection)
        cmd("docker","start",runtime)
        def ready():
            try:return business_catalog(runtime)==(cluster,journal,PLAN)
            except Exception:return False
        wait(ready,min(time.time()+30,until));need(verify_runtime_live(scratch,s.token) and read_request(runtime,binding,0));check("actual_same_reserved_tls_business_runtime_zero_request",True)
        role_dir=mkdir(s.work/"customer-roles",0o750,0,65534);write(role_dir/"db-ca.pem",(server/"ca.pem").read_bytes(),gid=65534,mode=0o440);material={}
        for role,(cert,keyfile) in pairs.items():
            crt_bytes=cert.read_bytes();key_bytes=keyfile.read_bytes();pw=creds["passwords"][role].encode("ascii")
            for suffix,raw in ((".crt",crt_bytes),(".key",key_bytes),(".password",pw)):write(role_dir/(role+suffix),raw,uid=65534,gid=65534,mode=0o400)
            material[role]=dict(cert_sha=digest(crt_bytes),key_sha=digest(key_bytes),password_sha=digest(pw))
        rm=canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_CUSTOMER_ROLE_MATERIAL_V1",binding_sha=bsha,db_ca_sha=digest((server/"ca.pem").read_bytes()),client_issuer_dn="CN=product-test-business-client-ca",roles=material));write(role_dir/"role-material.json",rm,gid=65534,mode=0o440)
        material_sha=digest(rm);appdir=mkdir(s.work/"customer",0o750,0,65534);state=mkdir(s.work/"customer-state",0o700,65534,65534)
        for name,raw in (("native-approval.txt",approved_native),("binding.json",braw),("identity-approval.json",protected_read(native["approval_path"],16384)),("keys.json",protected_read(native["keys_path"],16384)),("issuer-ca.pem",native["issuer_ca"].read_bytes()),("issuer-cert.pem",native["issuer_cert"].read_bytes()),("customer-client-secret",native["customer_secret"].encode("ascii")),("cookie-key",secrets.token_bytes(32)),("ui-ca.pem",cca.read_bytes()),("ui-cert.pem",ccert.read_bytes()),("ui-key.pem",ckey.read_bytes())):write(appdir/name,raw,gid=65534,mode=0o440)
        exact_pins=(native_sha,bsha,identity.digest,native["key_sha"],reviewer_policy_sha,scratch_sha,material_sha)
        app=s.prefix+"-customer"
        s.create(app,["--network",net,"--ip",customer_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","--read-only","--tmpfs","/tmp:mode=1777","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","--mount",mount(appdir,"/run/smarton-product-test-canonical-customer"),"--mount",mount(role_dir,"/run/smarton-product-test-business-role"),"--mount",mount(state,"/run/smarton-product-test-canonical-state",False),native["app_image"],*exact_pins])
        cmd("docker","network","connect","--ip",native["customer_ui_ip"],"--alias","customer.product-test.smarton.invalid",native["ui_network"],app)
        need(verify_runtime_live(scratch,s.token,customer_container=app))
        def health():
            q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(cca),"--pinnedpubkey","sha256//"+customer_pin,"--resolve","customer.product-test.smarton.invalid:443:"+native["customer_ui_ip"],"-o","/dev/null","-w","%{http_code}",CUSTOMER_ORIGIN+"/"],capture_output=True,timeout=4)
            return q.returncode==0 and q.stdout==b"404"
        prep=min(time.time()+25,until);wait(health,prep);preauth_network_stability(operator_until=until,preparation_until=prep,health=health)
        check("actual_private_customer_app_vetted_pg_roles_no_provider",True)
        pw=pwd.getpwnam(os.environ["SUDO_USER"]);need(pw.pw_uid not in (0,65534));mkdir(s.browser_dir,0o750,0,pw.pw_gid);s.browser_created=True
        p=s.browser_dir/"plan.json";pr=canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_V1",issuer_ip=native["issuer_ip"],customer_ui_ip=native["customer_ui_ip"],ui_cidr=native["ui_cidr"],issuer_pin=native["issuer_pin"],customer_pin=customer_pin,customer=asdict(native["customer"]),expires_at=until));write(p,pr,gid=pw.pw_gid,mode=0o440)
        s.browser=subprocess.Popen(["setpriv","--reuid",str(pw.pw_uid),"--regid",str(pw.pw_gid),"--clear-groups",sys.executable,"-B",str(ROOT/"tests/deploy/current115_product_test_canonical_customer_browser_child.py"),str(p),digest(pr)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
        session_digest=None
        for j,phase in enumerate(PHASES):
            remaining=max(0,until-time.time());need(remaining>0 and bool(select.select([s.browser.stdout],[],[],remaining)[0]));need(s.browser.stdout.readline(256)==("PRODUCT_TEST_CANONICAL_CUSTOMER_EVENT "+phase+"\n").encode("ascii"))
            need(read_request(runtime,binding,j))
            witness=cmd("docker","exec","-u","65534:65534",app,"/usr/bin/python3","-I","/deployment/current115-product-test-session-witness.py",*exact_pins,"OPEN" if j==0 else "QUEUED",timeout=10).decode().strip();need(re.fullmatch(r"[a-f0-9]{64}",witness) is not None)
            if session_digest is None:session_digest=bytes.fromhex(witness)
            else:need(session_digest==bytes.fromhex(witness))
            check("actual_"+phase.lower()+"_same_verified_pg_session",True)
            s.browser.stdin.write(("ACK "+phase+"\n").encode("ascii"));s.browser.stdin.flush()
        need(bool(select.select([s.browser.stdout],[],[],max(0,until-time.time()))[0]));need(s.browser.stdout.readline(256)==b"PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_TERMINAL\n" and s.browser.wait(timeout=5)==0)
        need(verify_runtime_live(scratch,s.token,customer_container=app) and read_request(runtime,binding,1));check("actual_exact_one_canonical_queued_no_execution_or_receipt",True)
        # Customer-only positive ends here. No owner/START/claim or reuse in
        # another scratch; session digest never logged or exported.
        del session_digest
        need(archive_digest(s.work/"source.tar")==source_sha and stopped_cluster(original["Image"],source)==original_ident)
        check("actual_original_archive_source_unchanged",True)
    finally:s.cleanup()
def main():
    guard()
    from customer_prospective115_host_compose_ci import main as install_main
    install_main(runtime_test=actual_request_only)
if __name__=="__main__":
    try:main()
    except Exception:print("PRODUCT_TEST_CANONICAL_CUSTOMER_SCRATCH_HOLD",flush=True);raise SystemExit(78)
