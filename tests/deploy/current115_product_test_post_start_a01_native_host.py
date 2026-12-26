"""Dormant host-only phase2 native identity fixture recipe. No execution.

The actual release runtime-only proof, independent preliminary identity-only
instruction/scope, post-start issuer/app/browser observer and current same-live admission
are separately missing. Hard HOLD is unconditional. No old phase1 authority.
"""
from dataclasses import dataclass,asdict
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import json,os,pwd,re,secrets,select,subprocess,sys,time,socket,ssl
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from internal.runtime.current115_product_test_native_identity import SyntheticUser,compile_realm,identity_db_plan,parse_approval,issuer_projection,need,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import ROOT,LABEL,PG,cmd,mkdir,write,protected_read,mount,wait,network_pairs,owned,cert_pair,check_cert,exact_network,no_ports
from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor,independent_operator
from tests.deploy.current115_product_test_business_identity_only import retire_identity
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation,_observe
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import ROOT as MATERIAL,STATE,MOUNTS,tls_material
from tests.deploy.current115_native_reviewer_e2e_host import terminate_browser_group

DOCKERFILE="deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Dockerfile"
REVIEWED_PHASE2_NATIVE_HOST_PINS=()

@dataclass(frozen=True,slots=True,repr=False)
class PreparedImages:
    resource:Supervisor
    issuer_image:str
    issuer_image_id:str
    reviewer_image:str
    reviewer_image_id:str

def gate():
    # No actual same-live runtime-only proof or independent phase2 custody yet.
    need(False)

def _retire_resource(s):
    # Existing exact owned cleanup, no deadline. Clear bookkeeping only once
    # the entire retirement has actually succeeded; failure remains HOLD.
    if not s.work_created and not s.reserved:return
    retire_identity(s);s.reserved.clear();s.work_created=False

def prepare_images():
    """Only immutable image preparation, no identity or clock before START."""
    gate();s=Supervisor()
    try:
        need(not os.path.lexists(s.work));mkdir(s.work);s.work_created=True
        issuer=s.prefix+"-issuer:review"
        issuer_id=s.build(issuer,"deploy/smarton/customer-current115-product-test-native-idp/Dockerfile",ROOT/"deploy/smarton")
        reviewer=s.prefix+"-app:review"
        reviewer_id=s.build(reviewer,DOCKERFILE,ROOT)
        need(owned("image",issuer,s.token)["Id"]==issuer_id and owned("image",reviewer,s.token)["Id"]==reviewer_id)
        return PreparedImages(s,issuer,issuer_id,reviewer,reviewer_id)
    except Exception:
        _retire_resource(s);raise

def _require_actual_runtime_only(s,binding,scratch,runtime,retired):
    """No caller flag or old retired object alone can prove this boundary."""
    gate()
    from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
    need(os.geteuid()==0 and type(retired) is PhaseOneRetiredObservation and retired.execution_authorized is False
        and not os.path.lexists(CUSTODY))
    actual=_observe(s,binding,scratch,runtime,retired.phase1);need(actual==retired.phase1)
    # Missing release's independently checked runtime-only topology and old
    # authority/identity/resource absence adapter. No synthetic substitution.
    need(False)

def fresh_native_after_retirement(*,prepared,s,binding,scratch,runtime,retired):
    gate();need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor)
    _require_actual_runtime_only(s,binding,scratch,runtime,retired)
    return _fresh_native(prepared,binding,retired)

def _fresh_native(prepared,binding,retired):
    """Fresh native-only identity DB/realm/issuer recipe; never business DB."""
    gate();s=prepared.resource;deadline=retired.phase1.deadline_us//1000000
    need(int(time.time())<deadline and not any(k!="image" for k,_ in s.reserved))
    try:
        dbn,uin=network_pairs();dbnet,dbnet_id=s.network("-dbnet",dbn);uinet,uinet_id=s.network("-uinet",uin)
        db_ip=str(dbn.network_address+10);issuer_db_ip=str(dbn.network_address+11);issuer_ip=str(uin.network_address+10)
        unused_customer_ui_ip=str(uin.network_address+11);reviewer_ip=str(uin.network_address+12)
        vname=s.prefix+"-identity";s.reserve("volume",vname);cmd("docker","volume","create","--label",LABEL+"="+s.token,vname)
        def user(role):return SyntheticUser(str(uuid4()),"product-test-"+role+"-"+secrets.token_hex(6),secrets.token_urlsafe(32)+"-Az1!",secrets.token_hex(20))
        customer=user("customer");reviewer=user("reviewer");customer_secret=secrets.token_urlsafe(40);reviewer_secret=secrets.token_urlsafe(40)
        realm=compile_realm(customer=customer,reviewer=reviewer,customer_secret=customer_secret,reviewer_secret=reviewer_secret);write(s.work/"realm.json",realm)
        pki=mkdir(s.work/"pki");dbca,dbcert,dbkey=cert_pair(pki,"db",["product-test-idp-db.smarton.invalid"])
        ica,icert,ikey=cert_pair(pki,"issuer",[urlsplit(ISSUER).hostname])
        # Required by unchanged native precursor operator: historical dual UI
        # slot never brought live; fresh reviewer-only leaf is separate.
        uca,ucert,ukey=cert_pair(pki,"ui",[urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname])
        rca,rcert,rkey=cert_pair(pki,"reviewer",[urlsplit(REVIEW_ORIGIN).hostname])
        dbdir=mkdir(s.work/"identity-db",0o750,0,70);password=secrets.token_urlsafe(48);plan=identity_db_plan(issuer_db_ip=issuer_db_ip,db_cidr=str(dbn))
        for k,raw in (("admin-password",secrets.token_urlsafe(48).encode()),("identity-role-password",password.encode()),("server.pem",dbcert.read_bytes()),("server.key",dbkey.read_bytes()),("pg_hba.conf",plan["pg_hba"].encode()),("pg_ident.conf",plan["pg_ident"].encode()),("init.sql",plan["bootstrap_sql"].encode())):write(dbdir/k,raw,gid=70,mode=0o440)
        db=s.prefix+"-db"
        item=s.start(db,["--network",dbnet,"--ip",db_ip,"--network-alias",plan["host"],"-e","POSTGRES_USER="+plan["local_admin"],"-e","POSTGRES_DB=postgres","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/run/product-test-idp-db/admin-password","--mount","type=volume,source="+vname+",target=/var/lib/postgresql/data","--mount",mount(dbdir,"/run/product-test-idp-db"),"--mount",mount(dbdir/"init.sql","/docker-entrypoint-initdb.d/00-product-test.sql"),PG,"-c","ssl=on","-c","ssl_cert_file=/run/product-test-idp-db/server.pem","-c","ssl_key_file=/run/product-test-idp-db/server.key","-c","hba_file=/run/product-test-idp-db/pg_hba.conf","-c","ident_file=/run/product-test-idp-db/pg_ident.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0"])
        def ready():
            q=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-d",plan["database"],"-U",plan["local_admin"],"-c","SELECT 1"],capture_output=True,timeout=5)
            return q.returncode==0 and q.stdout.strip()==b"1"
        wait(ready,min(time.time()+45,deadline));now=int(time.time());until=min(now+120,deadline);need(now<until)
        issuer_pin=tls_material(ica.read_bytes(),icert.read_bytes(),ikey.read_bytes(),urlsplit(ISSUER).hostname,now,until)
        reviewer_pin=tls_material(rca.read_bytes(),rcert.read_bytes(),rkey.read_bytes(),urlsplit(REVIEW_ORIGIN).hostname,now,until)
        b=binding.record()
        policy=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_OPERATOR_POLICY_V1",token=s.token,work=str(s.work),db_name=db,db_id=item["Id"],db_network=dbnet,db_network_id=dbnet_id,ui_network=uinet,ui_network_id=uinet_id,volume=vname,volume_id=vname,issuer_image=prepared.issuer_image,issuer_image_id=prepared.issuer_image_id,app_image=prepared.reviewer_image,app_image_id=prepared.reviewer_image_id,db_cidr=str(dbn),ui_cidr=str(uin),db_ip=db_ip,issuer_db_ip=issuer_db_ip,issuer_ui_ip=issuer_ip,app_ui_ip=unused_customer_ui_ip,actors=b["actors"],tenant=b["tenant"],customer_external_sub=customer.external_sub,reviewer_external_sub=reviewer.external_sub,expires_at=until)
        pp=s.work/"operator-policy.json";raw=canonical(policy);write(pp,raw);psha=digest(raw)
        approval_sha=independent_operator("approve",pp,psha)
        approval_path=s.work/"approved-precursor.json";approval_raw=protected_read(approval_path,16384)
        approval=parse_approval(approval_raw,expected_sha=approval_sha,now=int(time.time()))
        issuer_dir=mkdir(s.work/"issuer",0o750,0,0);projection=issuer_projection(approval,realm);active=s.work/"active-realm.json";write(active,realm,gid=0,mode=0o440)
        for k,v in (("identity-db-ca.pem",dbca.read_bytes()),("identity-db-password",password.encode()),("issuer-ca.pem",ica.read_bytes()),("issuer-tls-cert.pem",icert.read_bytes()),("issuer-tls-key.pem",ikey.read_bytes()),("projection.txt",projection)):write(issuer_dir/k,v,gid=0,mode=0o440)
        issuer=s.prefix+"-issuer";s.start(issuer,["--network",dbnet,"--ip",issuer_db_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_IDP_ENABLE=1","-e","SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256="+approval_sha,"-e","SMARTON_PRODUCT_TEST_PROJECTION_SHA256="+digest(projection),"--mount",mount(issuer_dir,"/run/smarton-product-test-idp"),"--mount",mount(active,"/opt/keycloak/data/import/smarton-product-review-test-realm.json"),prepared.issuer_image])
        cmd("docker","network","connect","--ip",issuer_ip,"--alias",urlsplit(ISSUER).hostname,uinet,issuer)
        def issuer_ready():
            q=subprocess.run(["curl","--noproxy","*","-fsS","--max-time","3","--cacert",str(ica),"--pinnedpubkey","sha256//"+issuer_pin,"--resolve",urlsplit(ISSUER).hostname+":443:"+issuer_ip,ISSUER+"/.well-known/openid-configuration"],capture_output=True,timeout=4)
            if q.returncode!=0:return False
            try:return json.loads(q.stdout).get("issuer")==ISSUER
            except Exception:return False
        wait(issuer_ready,min(time.time()+90,until));key_sha=independent_operator("keys",pp,psha,approval_sha);need(int(time.time())<until)
        # Existing independent key_policy requires issuer-only UI network and
        # must not be rerun after adding reviewer. Customer secret stays only
        # with fresh realm, never returned/mounted in reviewer.
        return dict(prepared=prepared,approval=approval,approval_path=approval_path,key_sha=key_sha,keys_path=s.work/"approved-public-keys.json",
            reviewer=reviewer,reviewer_secret=reviewer_secret,issuer_ca=ica,issuer_cert=icert,issuer_pin=issuer_pin,issuer_ip=issuer_ip,
            reviewer_ca=rca,reviewer_cert=rcert,reviewer_key=rkey,reviewer_pin=reviewer_pin,reviewer_ip=reviewer_ip,ui_cidr=str(uin),
            ui_network=uinet,ui_network_id=uinet_id,until=until)
    except Exception:
        _retire_resource(s);raise

def reserve_reviewer(*,native,expected_identity_public_sha,expected_identity_instruction_sha):
    """Stopped reviewer only; independently signed scope must precede start."""
    gate()
    # Missing independent identity-only instruction/public-key custody resolver. Final A01 approval is post-MFA only.
    # Never accept caller hashes as host provenance.
    need(False)
    s=native["prepared"].resource;dir=mkdir(s.work/"phase2-reviewer",0o750,0,65534);state=mkdir(s.work/"phase2-reviewer-state",0o700,65534,65534)
    for name,raw in (("identity-approval.json",protected_read(native["approval_path"],16384)),("keys.json",protected_read(native["keys_path"],16384)),
        ("issuer-ca.pem",native["issuer_ca"].read_bytes()),("issuer-cert.pem",native["issuer_cert"].read_bytes()),
        ("reviewer-client-secret",native["reviewer_secret"].encode("ascii")),("ui-ca.pem",native["reviewer_ca"].read_bytes()),("ui-cert.pem",native["reviewer_cert"].read_bytes()),("ui-key.pem",native["reviewer_key"].read_bytes())):
        write(dir/name,raw,gid=65534,mode=0o440)
    # Missing identity-only scope/instruction signatures and trusted preliminary public-key pin are
    # independently written after stopped app identity observation; do not start.
    app=s.prefix+"-reviewer";s.reserve("container",app)
    cmd("docker","create","--name",app,"--label",LABEL+"="+s.token,"--network",native["ui_network"],"--ip",native["reviewer_ip"],
        "--network-alias","product-review.smarton.invalid","--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0",
        "--read-only","--tmpfs","/tmp:mode=1777","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton",
        "-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE=1",
        "--mount",mount(dir,str(MATERIAL)),"--mount",mount(state,str(STATE.parent),False),native["prepared"].reviewer_image,expected_identity_public_sha,expected_identity_instruction_sha)
    item=_owned_reviewer(native,dir,state,expected_identity_public_sha,expected_identity_instruction_sha,running=False)
    return item,dir,state

def _owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,*,running):
    """Actual exact owned image/container and mount/network observation only."""
    gate();s=native["prepared"].resource;app=s.prefix+"-reviewer";item=owned("container",app,s.token);no_ports(item)
    config=item["Config"];host=item["HostConfig"];need(type(running) is bool and item["State"]["Running"] is running
        and item["Image"]==native["prepared"].reviewer_image_id and config["User"]=="65534:65534"
        and config["Cmd"]==[identity_public_sha,identity_instruction_sha] and host["NetworkMode"]==native["ui_network"]
        and host["ReadonlyRootfs"] is True and host["CapDrop"]==["ALL"] and not host.get("CapAdd")
        and host["SecurityOpt"]==["no-new-privileges:true"])
    mounts=item["Mounts"];need(type(mounts) is list and len(mounts)==2 and all(m["Type"]=="bind" for m in mounts)
        and {(m["Destination"],m["Source"],m["RW"]) for m in mounts}=={(str(MATERIAL),str(dir),False),(str(STATE.parent),str(state),True)})
    if running:
        nets=item["NetworkSettings"]["Networks"];need(set(nets)=={native["ui_network"]} and nets[native["ui_network"]]["IPAddress"]==native["reviewer_ip"])
        exact_network(native["ui_network"],native["ui_network_id"],s.token,native["ui_cidr"],{s.prefix+"-issuer":native["issuer_ip"],app:native["reviewer_ip"]})
    return item

def _reviewer_transport(native,dir,state,identity_public_sha,identity_instruction_sha,expected_app_id):
    """Actual TLS peer identity check, no browser login/decision."""
    gate();item=_owned_reviewer(native,dir,state,identity_public_sha,identity_instruction_sha,running=True);need(item["Id"]==expected_app_id)
    now=int(time.time());host=urlsplit(REVIEW_ORIGIN).hostname;ca=native["reviewer_ca"].read_bytes();leaf=native["reviewer_cert"].read_bytes()
    need(tls_material(ca,leaf,native["reviewer_key"].read_bytes(),host,now,native["until"])==native["reviewer_pin"])
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cadata=ca.decode("ascii"));need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
    with socket.create_connection((native["reviewer_ip"],443),timeout=5) as connection:
        with ctx.wrap_socket(connection,server_hostname=host) as tls:
            need(tls.getpeercert(binary_form=True)==x509.load_pem_x509_certificate(leaf).public_bytes(Encoding.DER))
    # Independently re-read live issuer discovery/JWKS against the original
    # fresh operator-approved keys before an actual browser could proceed.
    # That read-only observer and independent current scope custody are absent.
    need(False)

def observe_live_reviewer(*,native,retired,scope):
    gate()
    # Missing independently verified preliminary stopped scope signing, exact owned live
    # app config/mounts and issuer TLS/JWKS re-read; never start before proof.
    # Reobserve same phase1 in actual runtime, then verify actual live browser
    # PID/UID/start ticks/plan/event and one fresh initial.sqlite inode using
    # existing observe_initial_identity. No replayed return value from child.
    need(False)

def cleanup(prepared,*,browser=None,browser_dir=None):
    # Source gate is not a time/permission check; eventual cleanup must be
    # expiry-independent and still exact owned inventory only.
    gate();need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor)
    try:
        terminate_browser_group(browser)
        if browser is not None:
            for stream in (browser.stdin,browser.stdout):
                if stream is not None:stream.close()
        if browser_dir is not None:
            import shutil
            need(browser_dir==prepared.resource.browser_dir and browser_dir.is_dir() and not browser_dir.is_symlink())
            shutil.rmtree(browser_dir);need(not browser_dir.exists())
    finally:_retire_resource(prepared.resource)
