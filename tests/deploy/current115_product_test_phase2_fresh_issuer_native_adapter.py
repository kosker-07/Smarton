"""Exact issuer-only evidence projection of reviewed dormant native recipes.

Full preliminary host/observer/locator modules remain hard closed. This
projection contains no reviewer container creation/start, login, browser,
preliminary signing or scope/custody method. All callable actual operations
use the separate source-pinned evidence gate.
"""
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import json,os,re,secrets,stat,subprocess,time
from internal.runtime.current115_product_test_native_identity import SyntheticUser,NativePrecursorApproval,compile_realm,identity_db_plan,parse_approval,issuer_projection,need,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import ROOT,LABEL,PG,cmd,mkdir,write,protected_read,mount,wait,network_pairs,owned,cert_pair,check_cert,exact_network,no_ports
from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor,independent_operator
from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages,DOCKERFILE,_retire_resource
from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation,_pairs,_read_fixed_group_file,_tls_leaf,exact_approved_jwks
from tests.deploy.current115_product_test_post_start_a01_native_locator import LocatorMetadata,LOCATOR_NAME,parse_metadata
from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation,issuer_doc
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import tls_material,fixed_native_slots,reviewer_slot
from tests.deploy.current115_product_test_post_start_a01_native_effective_config import validate_effective_config,validate_endpoint,db_environment,issuer_environment

def gate():
    from tests.deploy.current115_product_test_phase2_fresh_issuer_only_run import gate as evidence_gate
    evidence_gate()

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

_FRESH_PARENT_DIAGNOSTIC_STAGES=frozenset(("native_scope","native_current","native_network_slots","native_volume","native_public_material","native_db_start","native_db_ready","native_tls_pair","native_operator_approval","native_issuer_start","native_issuer_ready","native_jwks","native_return","wrapper_current","wrapper_native_start","wrapper_dual_observation","wrapper_public_locator","wrapper_child_advance","wrapper_final_observation","read_wrapper_scope","read_wrapper_policy","read_wrapper_public","read_wrapper_binding","read_wrapper_realm","read_wrapper_terminal","read_native_scope","read_native_policy","read_native_approval","read_native_db","read_native_realm","read_native_mounts","read_native_network","read_native_tls_material","read_native_projection","read_native_effective_config","read_native_oidc","read_native_jwks","read_native_repeat_network","read_native_repeat_config","read_native_final_read","read_native_keys_repeat","read_native_approval_repeat","read_native_policy_repeat","read_native_identity_repeat","read_native_mount_repeat","read_native_db_repeat","read_native_expiry","read_dual_current","read_dual_inventory","read_dual_native","read_dual_topology","read_dual_disjoint","read_dual_repeat","read_dual_repeat_topology","read_dual_terminal"))
def _diagnostic_native_failure(stage,started_ns):
    # Nonsecret diagnostic only. No raw failure, resource IDs, key or URL.
    if stage not in _FRESH_PARENT_DIAGNOSTIC_STAGES:return
    try:
        elapsed=str(max(0,min(900,(time.monotonic_ns()-started_ns)//1000000000)))
        prefix="FRESH_ISSUER_OBSERVATION_HOLD " if stage.startswith("read_") else "FRESH_ISSUER_PARENT_HOLD "
        print(prefix+stage+" elapsed_seconds="+elapsed,flush=True)
    except (OSError,ValueError,TypeError,AttributeError):pass

def _fresh_native(*,s,binding,scratch,runtime,context,prepared,controller):
    """Fresh issuer DB/realm only after actual evidence current and child retirement."""
    started_ns=time.monotonic_ns();stage="native_scope"
    try:
        gate()
        from tests.deploy.current115_product_test_phase2_fresh_issuer_evidence import verify_evidence_retired_current
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import FreshEvidenceController,_parent_scope
        need(type(controller) is FreshEvidenceController and controller.stage==3 and type(prepared) is PreparedImages and type(prepared.resource) is Supervisor)
        _parent_scope(controller,s)
        stage="native_current"
        phase=verify_evidence_retired_current(s,binding,scratch,runtime,context);need(phase==controller.phase1 and phase.execution_authorized is False)
        retired=context.phase1;s=prepared.resource;deadline=retired.phase1.deadline_us//1000000
        need(int(time.time())<deadline and not any(k!="image" for k,_ in s.reserved))
        stage="native_network_slots"
        dbn,uin=network_pairs();dbnet,dbnet_id=s.network("-dbnet",dbn);uinet,uinet_id=s.network("-uinet",uin)
        slots=fixed_native_slots(str(dbn),str(uin));db_ip=slots["db_ip"];issuer_db_ip=slots["issuer_db_ip"];issuer_ip=slots["issuer_ui_ip"]
        unused_customer_ui_ip=slots["app_ui_ip"];reviewer_ip=slots["reviewer_ip"]
        stage="native_volume"
        vname=s.prefix+"-identity";s.reserve("volume",vname);cmd("docker","volume","create","--label",LABEL+"="+s.token,vname)
        stage="native_public_material"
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
        stage="native_db_start"
        db=s.prefix+"-db"
        item=s.start(db,["--network",dbnet,"--ip",db_ip,"--network-alias",plan["host"],"-e","POSTGRES_USER="+plan["local_admin"],"-e","POSTGRES_DB=postgres","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/run/product-test-idp-db/admin-password","--mount","type=volume,source="+vname+",target=/var/lib/postgresql/data","--mount",mount(dbdir,"/run/product-test-idp-db"),"--mount",mount(dbdir/"init.sql","/docker-entrypoint-initdb.d/00-product-test.sql"),PG,"-c","ssl=on","-c","ssl_cert_file=/run/product-test-idp-db/server.pem","-c","ssl_key_file=/run/product-test-idp-db/server.key","-c","hba_file=/run/product-test-idp-db/pg_hba.conf","-c","ident_file=/run/product-test-idp-db/pg_ident.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0"])
        def ready():
            q=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-d",plan["database"],"-U",plan["local_admin"],"-c","SELECT 1"],capture_output=True,timeout=5)
            return q.returncode==0 and q.stdout.strip()==b"1"
        stage="native_db_ready"
        wait(ready,min(time.time()+45,deadline));now=int(time.time());until=min(now+120,deadline);need(now<until)
        stage="native_tls_pair"
        issuer_pin=tls_material(ica.read_bytes(),icert.read_bytes(),ikey.read_bytes(),urlsplit(ISSUER).hostname,now,until)
        reviewer_pin=tls_material(rca.read_bytes(),rcert.read_bytes(),rkey.read_bytes(),urlsplit(REVIEW_ORIGIN).hostname,now,until)
        b=binding.record()
        policy=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_OPERATOR_POLICY_V1",token=s.token,work=str(s.work),db_name=db,db_id=item["Id"],db_network=dbnet,db_network_id=dbnet_id,ui_network=uinet,ui_network_id=uinet_id,volume=vname,volume_id=vname,issuer_image=prepared.issuer_image,issuer_image_id=prepared.issuer_image_id,app_image=prepared.reviewer_image,app_image_id=prepared.reviewer_image_id,db_cidr=str(dbn),ui_cidr=str(uin),db_ip=db_ip,issuer_db_ip=issuer_db_ip,issuer_ui_ip=issuer_ip,app_ui_ip=unused_customer_ui_ip,actors=b["actors"],tenant=b["tenant"],customer_external_sub=customer.external_sub,reviewer_external_sub=reviewer.external_sub,expires_at=until)
        pp=s.work/"operator-policy.json";raw=canonical(policy);write(pp,raw);psha=digest(raw)
        stage="native_operator_approval"
        approval_sha=independent_operator("approve",pp,psha)
        approval_path=s.work/"approved-precursor.json";approval_raw=protected_read(approval_path,16384)
        approval=parse_approval(approval_raw,expected_sha=approval_sha,now=int(time.time()));need(reviewer_slot(approval,reviewer_ip)==reviewer_ip)
        stage="native_issuer_start"
        issuer_dir=mkdir(s.work/"issuer",0o750,0,0);projection=issuer_projection(approval,realm);active=s.work/"active-realm.json";write(active,realm,gid=0,mode=0o440)
        for k,v in (("identity-db-ca.pem",dbca.read_bytes()),("identity-db-password",password.encode()),("issuer-ca.pem",ica.read_bytes()),("issuer-tls-cert.pem",icert.read_bytes()),("issuer-tls-key.pem",ikey.read_bytes()),("projection.txt",projection)):write(issuer_dir/k,v,gid=0,mode=0o440)
        issuer=s.prefix+"-issuer";s.start(issuer,["--network",dbnet,"--ip",issuer_db_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_IDP_ENABLE=1","-e","SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256="+approval_sha,"-e","SMARTON_PRODUCT_TEST_PROJECTION_SHA256="+digest(projection),"--mount",mount(issuer_dir,"/run/smarton-product-test-idp"),"--mount",mount(active,"/opt/keycloak/data/import/smarton-product-review-test-realm.json"),prepared.issuer_image])
        cmd("docker","network","connect","--ip",issuer_ip,"--alias",urlsplit(ISSUER).hostname,uinet,issuer)
        def issuer_ready():
            q=subprocess.run(["curl","--noproxy","*","-fsS","--max-time","3","--cacert",str(ica),"--pinnedpubkey","sha256//"+issuer_pin,"--resolve",urlsplit(ISSUER).hostname+":443:"+issuer_ip,ISSUER+"/.well-known/openid-configuration"],capture_output=True,timeout=4)
            if q.returncode!=0:return False
            try:return json.loads(q.stdout).get("issuer")==ISSUER
            except Exception:return False
        stage="native_issuer_ready"
        wait(issuer_ready,min(time.time()+90,until));stage="native_jwks"
        key_sha=independent_operator("keys",pp,psha,approval_sha);need(int(time.time())<until)
        # Existing independent key_policy requires issuer-only UI network and
        # must not be rerun after adding reviewer. Customer secret stays only
        # with fresh realm, never returned/mounted in reviewer.
        stage="native_return"
        return dict(prepared=prepared,approval=approval,approval_path=approval_path,operator_policy_sha=psha,key_sha=key_sha,keys_path=s.work/"approved-public-keys.json",
            reviewer=reviewer,reviewer_secret=reviewer_secret,issuer_ca=ica,issuer_cert=icert,issuer_pin=issuer_pin,issuer_ip=issuer_ip,
            reviewer_ca=rca,reviewer_cert=rcert,reviewer_key=rkey,reviewer_pin=reviewer_pin,reviewer_ip=reviewer_ip,ui_cidr=str(uin),
            ui_network=uinet,ui_network_id=uinet_id,until=until)
    except BaseException:
        # The outer evidence owner must first prove exact child reaping and
        # registry absence. Preserve partially owned resources on failure.
        _diagnostic_native_failure(stage,started_ns)
        raise

def cleanup(prepared):
    """Exact issuer-only expiry-independent cleanup; no browser removal."""
    gate();need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor)
    s=prepared.resource;need(s.browser is None and not s.browser_created and not os.path.lexists(s.browser_dir))
    expected={("image",prepared.issuer_image),("image",prepared.reviewer_image),("network",s.prefix+"-dbnet"),("network",s.prefix+"-uinet"),("volume",s.prefix+"-identity"),("container",s.prefix+"-db"),("container",s.prefix+"-issuer")}
    need(set(s.reserved)<=expected and len(s.reserved)==len(set(s.reserved)))
    _retire_resource(s)

def _verify_db_issuer_config(v,root,token,issuer,approval,projection,*,_final=False):
    """Independent pinned image + actual effective config; read-only."""
    if _final is True:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(1)
    else:need(_final is False);gate()
    db=owned("container",v["db_name"],token)
    need(db["Id"]==v["db_id"] and db["Config"]["Image"]==PG)
    # Fixed read-only digest reference, not a caller-selected command or tag.
    q=subprocess.run(["docker","image","inspect",PG],capture_output=True,timeout=8);need(q.returncode==0 and len(q.stdout)<=262144)
    rows=json.loads(q.stdout);need(type(rows) is list and len(rows)==1);pg=rows[0]
    need(pg["Id"]==db["Image"] and any(x in (PG,"docker.io/library/"+PG) for x in pg["RepoDigests"]))
    volume=owned("volume",v["volume"],token);need(volume["Name"]==v["volume_id"]==v["volume"] and volume["Driver"]=="local")
    dbdir=root/"identity-db";dbmounts=(("volume",v["volume"],"/var/lib/postgresql/data",True),
        ("bind",str(dbdir),"/run/product-test-idp-db",False),("bind",str(dbdir/"init.sql"),"/docker-entrypoint-initdb.d/00-product-test.sql",False))
    from internal.runtime.current115_product_test_native_identity import IDENTITY_DB_ADMIN
    validate_effective_config(db,pg,kind="db",image_id=pg["Id"],image_ref=PG,network=v["db_network"],environment=db_environment(IDENTITY_DB_ADMIN),mounts=dbmounts)
    need(set(db["NetworkSettings"]["Networks"])=={v["db_network"]})
    validate_endpoint(db,name=v["db_network"],network_id=v["db_network_id"],ip=v["db_ip"],running=True)
    image=owned("image",v["issuer_image"],token);need(image["Id"]==v["issuer_image_id"])
    imounts=(("bind",str(root/"issuer"),"/run/smarton-product-test-idp",False),
        ("bind",str(root/"active-realm.json"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json",False))
    validate_effective_config(issuer,image,kind="issuer",image_id=v["issuer_image_id"],image_ref=v["issuer_image"],network=v["db_network"],
        environment=issuer_environment(approval.digest,digest(projection)),mounts=imounts)
    need(set(issuer["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    validate_endpoint(issuer,name=v["db_network"],network_id=v["db_network_id"],ip=v["issuer_db_ip"],running=True)
    validate_endpoint(issuer,name=v["ui_network"],network_id=v["ui_network_id"],ip=v["issuer_ui_ip"],running=True)
    return db["Id"],volume["Name"]

def _same_mount_records(first,second):
    """Compare every actual mount field independent of Docker list order.

    Both lists still separately undergo the exact effective-config recipe
    validation. Destination must be unique; no extra row or omitted field.
    """
    def by_destination(rows):
        need(type(rows) is list)
        result={}
        for row in rows:
            need(type(row) is dict and type(row.get("Destination")) is str and bool(row["Destination"]) and row["Destination"] not in result)
            result[row["Destination"]]=row
        # Canonical bytes preserve every JSON value and distinguish typed
        # booleans from integers, while sorting only the outer mount rows.
        return canonical([result[name] for name in sorted(result)])
    return by_destination(first)==by_destination(second)

def _observe_issuer_public(*,token,work_dev,work_ino,policy_sha,approval_sha,key_policy_sha,reviewer_ui_ca_sha,reviewer_ui_cert_sha):
    """Private common actual read-only observer; no Supervisor/native object.

    Locator values are nonauthorizing comparison commitments; independent
    caller must first resolve the original current business state and public
    locator from its fixed protected path. No arbitrary paths/secret inputs.
    """
    started_ns=time.monotonic_ns();stage="read_native_scope"
    try:
        gate();need(os.geteuid()==0 and type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
        prefix="smarton-product-native-"+token;work=Path("/tmp")/prefix
        def work_current():
            a=work.lstat();need(work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,work_dev,work_ino))
        stage="read_native_policy"
        work_current();policy_path=work/"operator-policy.json";pin=policy_sha;v,root=read_policy(policy_path,pin)
        need(root==work and v["token"]==token)
        stage="read_native_approval"
        approval_path=work/"approved-precursor.json";keys_path=work/"approved-public-keys.json"
        raw=protected_read(approval_path,16384);approval=parse_approval(raw,expected_sha=approval_sha,now=int(time.time()));a=approval.record()
        stage="read_native_db"
        need(db_observation(v)==a["identity_db_cluster"])
        need(all(a[k]==v[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")))
        reviewer_ip=fixed_native_slots(a["db_cidr"],a["ui_cidr"])["reviewer_ip"];need(reviewer_slot(approval,reviewer_ip)==reviewer_ip)
        # Actual rooted fresh realm commitment, exact same approved issuer material.
        stage="read_native_realm"
        realm=protected_read(work/"realm.json");r=json.loads(realm,object_pairs_hook=_pairs);users=r["users"]
        need(digest(realm)==a["realm_sha"] and canonical(r)==realm and type(users) is list and len(users)==2 and {u["id"] for u in users}=={a["customer_external_sub"],a["reviewer_external_sub"]})
        need(all(type(u["username"]) is str and re.fullmatch(r"product-test-"+("reviewer" if u["id"]==a["reviewer_external_sub"] else "customer")+r"-[a-f0-9]{12}",u["username"]) for u in users))
        need(_read_fixed_group_file(work/"active-realm.json",0,65536)==realm)
        stage="read_native_mounts"
        issuer_name=prefix+"-issuer";item=owned("container",issuer_name,token);no_ports(item)
        need(item["State"]["Running"] is True and item["Image"]==v["issuer_image_id"] and
            set(item["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
        mounts=item["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and
            {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(work/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(work/"active-realm.json")})
        stage="read_native_network"
        exact_network(v["db_network"],v["db_network_id"],token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
        expected={issuer_name:v["issuer_ui_ip"]}
        exact_network(v["ui_network"],v["ui_network_id"],token,v["ui_cidr"],expected)
        stage="read_native_tls_material"
        ca=protected_read(work/"pki/issuer/ca.pem");cert=protected_read(work/"pki/issuer/server.pem");key=protected_read(work/"pki/issuer/server.key")
        rca=protected_read(work/"pki/reviewer/ca.pem");rcert=protected_read(work/"pki/reviewer/server.pem");rkey=protected_read(work/"pki/reviewer/server.key")
        need(digest(ca)==a["issuer_ca_sha"] and digest(cert)==a["issuer_cert_sha"] and digest(rca)!=digest(ca) and digest(rcert)!=digest(cert)
            and digest(rca)==reviewer_ui_ca_sha and digest(rcert)==reviewer_ui_cert_sha)
        now=int(time.time())
        tls_material(ca,cert,key,urlsplit(ISSUER).hostname,now,a["expires_at"])
        tls_material(rca,rcert,rkey,urlsplit(REVIEW_ORIGIN).hostname,now,a["expires_at"])
        from internal.runtime.current115_product_test_native_identity import issuer_projection
        stage="read_native_projection"
        projection=issuer_projection(approval,realm)
        issuer_dir=work/"issuer";d=issuer_dir.lstat();need(issuer_dir.resolve()==issuer_dir and stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,0,0o750))
        need(set(x.name for x in issuer_dir.iterdir())=={"identity-db-ca.pem","identity-db-password","issuer-ca.pem","issuer-tls-cert.pem","issuer-tls-key.pem","projection.txt"})
        need(_read_fixed_group_file(issuer_dir/"issuer-ca.pem",0,65536)==ca and _read_fixed_group_file(issuer_dir/"issuer-tls-cert.pem",0,65536)==cert and
            _read_fixed_group_file(issuer_dir/"issuer-tls-key.pem",0,65536)==key and _read_fixed_group_file(issuer_dir/"projection.txt",0,16384)==projection and
            _read_fixed_group_file(issuer_dir/"identity-db-ca.pem",0,65536)==protected_read(work/"pki/db/ca.pem") and
            _read_fixed_group_file(issuer_dir/"identity-db-password",0,120)==_read_fixed_group_file(work/"identity-db/identity-role-password",70,120))
        del key,rkey
        stage="read_native_effective_config"
        db_id,volume=_verify_db_issuer_config(v,root,token,item,approval,projection)
        stage="read_native_oidc"
        before=protected_read(keys_path,16384)
        _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
        document=issuer_doc(v,root,"/.well-known/openid-configuration")
        need((document["issuer"],document["authorization_endpoint"],document["token_endpoint"],document["jwks_uri"])==
            (ISSUER,ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
        stage="read_native_jwks"
        pub,spki=exact_approved_jwks(approval,before,issuer_doc(v,root,"/protocol/openid-connect/certs"),key_policy_sha)
        _tls_leaf(a["issuer_ui_ip"],urlsplit(ISSUER).hostname,ca,cert)
        stage="read_native_repeat_network"
        exact_network(v["db_network"],v["db_network_id"],token,v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
        exact_network(v["ui_network"],v["ui_network_id"],token,v["ui_cidr"],expected)
        again=owned("container",issuer_name,token);no_ports(again)
        stage="read_native_repeat_config"
        need(_verify_db_issuer_config(v,root,token,again,approval,projection)==(db_id,volume))
        stage="read_native_keys_repeat"
        need(protected_read(keys_path,16384)==before)
        stage="read_native_approval_repeat"
        need(protected_read(approval_path,16384)==raw)
        stage="read_native_policy_repeat"
        need(read_policy(policy_path,pin)==(v,root))
        stage="read_native_identity_repeat"
        need((again["Id"],again["Image"],again["State"]["Running"])==(item["Id"],item["Image"],True))
        stage="read_native_mount_repeat"
        need(_same_mount_records(item["Mounts"],again["Mounts"]))
        stage="read_native_db_repeat"
        need(db_observation(v)==a["identity_db_cluster"])
        stage="read_native_expiry"
        need(int(time.time())<a["expires_at"])
        stage="read_native_final_read"
        work_current()
        return NativeIssuerObservation(approval,pin,key_policy_sha,pub,spki,item["Id"],item["Image"],v["ui_network_id"],
            a["ui_cidr"],a["issuer_ui_ip"],reviewer_ip,digest(rca),digest(rcert),a["expires_at"],db_id,v["db_network_id"],v["db_cidr"],v["db_ip"],v["issuer_db_ip"],volume)
    except Exception:
        _diagnostic_native_failure(stage,started_ns);raise

def _observe_issuer(native):
    """Existing in-process source path; common actual public core plus checks."""
    started_ns=time.monotonic_ns();stage="read_wrapper_scope"
    try:
        gate();need(os.geteuid()==0)
        need(type(native) is dict and type(native["prepared"]) is PreparedImages and type(native["prepared"].resource) is Supervisor)
        prepared=native["prepared"];s=prepared.resource;work=s.work
        need(work==Path("/tmp")/("smarton-product-native-"+s.token) and work.resolve()==work)
        stage="read_wrapper_policy"
        a=work.lstat();v,root=read_policy(work/"operator-policy.json",native["operator_policy_sha"])
        need(root==work and v["token"]==s.token and v["issuer_image"]==prepared.issuer_image and v["issuer_image_id"]==prepared.issuer_image_id
            and v["app_image"]==prepared.reviewer_image and v["app_image_id"]==prepared.reviewer_image_id and v["expires_at"]==native["until"])
        need(native["approval_path"]==work/"approved-precursor.json" and native["keys_path"]==work/"approved-public-keys.json"
            and type(native["approval"]) is NativePrecursorApproval)
        need((native["issuer_ca"],native["issuer_cert"],native["reviewer_ca"],native["reviewer_cert"],native["reviewer_key"])==
            (work/"pki/issuer/ca.pem",work/"pki/issuer/server.pem",work/"pki/reviewer/ca.pem",work/"pki/reviewer/server.pem",work/"pki/reviewer/server.key"))
        rca=protected_read(native["reviewer_ca"]);rcert=protected_read(native["reviewer_cert"])
        stage="read_wrapper_public"
        observed=_observe_issuer_public(token=s.token,work_dev=a.st_dev,work_ino=a.st_ino,policy_sha=native["operator_policy_sha"],
            approval_sha=native["approval"].digest,key_policy_sha=native["key_sha"],reviewer_ui_ca_sha=digest(rca),reviewer_ui_cert_sha=digest(rcert))
        stage="read_wrapper_binding"
        need(observed.approval==native["approval"] and observed.issuer_image_id==prepared.issuer_image_id and observed.reviewer_ip==native["reviewer_ip"] and
            observed.issuer_ip==native["issuer_ip"] and observed.ui_cidr==native["ui_cidr"] and observed.ui_network_id==native["ui_network_id"] and
            native["ui_network"]==v["ui_network"] and observed.expires_at==native["until"])
        stage="read_wrapper_realm"
        realm=protected_read(work/"realm.json");need(digest(realm)==observed.approval.record()["realm_sha"])
        reviewer=native["reviewer"];need(type(reviewer) is SyntheticUser and reviewer.external_sub==observed.approval.record()["reviewer_external_sub"] and
            any((u["id"],u["username"])==(reviewer.external_sub,reviewer.username) for u in json.loads(realm,object_pairs_hook=_pairs)["users"]))
        stage="read_wrapper_terminal"
        need(check_cert(protected_read(native["issuer_ca"]),protected_read(native["issuer_cert"]),[urlsplit(ISSUER).hostname])==native["issuer_pin"] and
            check_cert(rca,rcert,[urlsplit(REVIEW_ORIGIN).hostname])==native["reviewer_pin"] and read_policy(work/"operator-policy.json",native["operator_policy_sha"])==(v,root))
        return observed
    except Exception:
        _diagnostic_native_failure(stage,started_ns);raise

def observe_issuer_only(native):
    gate();return _observe_issuer(native)

def _read_relative(work_fd,work_path,name,limit=8192):
    """Fixed original root-owned directory FD, never arbitrary locator path."""
    gate()
    need(type(work_path) is Path or isinstance(work_path,Path))
    need(work_path.is_absolute() and work_path.resolve()==work_path and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work_path.name) is not None)
    a=work_path.lstat();b=os.fstat(work_fd)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700) and ident(a)==ident(b))
    need(name==LOCATOR_NAME)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=work_fd)
    try:
        f=os.fstat(fd);need(stat.S_ISREG(f.st_mode) and (f.st_uid,f.st_gid,stat.S_IMODE(f.st_mode),f.st_nlink)==(0,0,0o400,1) and 0<f.st_size<=limit)
        raw=os.pread(fd,limit+1,0);g=os.fstat(fd);need(len(raw)==f.st_size and ident(f)==ident(g))
        need((a.st_dev,a.st_ino)==(work_path.lstat().st_dev,work_path.lstat().st_ino)==(os.fstat(work_fd).st_dev,os.fstat(work_fd).st_ino))
        return raw
    finally:os.close(fd)

def _child_current(work_fd,retired):
    gate()
    from tests.deploy.current115_product_test_phase2_child_runtime_locator import ChildRetirementObservation,verify_child_current_again
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False)
    current=verify_child_current_again(work_fd,retired)
    need(type(current) is ChildRetirementObservation and current.execution_authorized is False and
        (current.binding_sha,current.scratch_sha,current.retirement_sha,current.phase1,current.work.path)==
        (retired.binding_sha,retired.scratch_sha,retired.retirement_sha,retired.phase1,retired.work.path))
    return current

def _read_locator(work_fd,current):
    gate()
    raw=_read_relative(work_fd,current.work.path,LOCATOR_NAME)
    return parse_metadata(raw,binding_sha=current.binding_sha,scratch_sha=current.scratch_sha,phase1_commitment=current.phase1.commitment,
        retirement_sha=current.retirement_sha,original_deadline_us=current.phase1.deadline_us,now=int(time.time()))

def _native_work(locator):
    gate();need(type(locator) is LocatorMetadata and locator.execution_authorized is False)
    v=locator.record();work=Path("/tmp")/("smarton-product-native-"+v["native_token"]);a=work.lstat()
    need(work.resolve()==work and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,v["native_work_dev"],v["native_work_ino"]))
    return work

def _actual_issuer(locator):
    gate();v=locator.record();work=_native_work(locator)
    result=_observe_issuer_public(token=v["native_token"],work_dev=v["native_work_dev"],work_ino=v["native_work_ino"],policy_sha=v["operator_policy_sha"],
        approval_sha=v["approval_sha"],key_policy_sha=v["native_key_policy_sha"],reviewer_ui_ca_sha=v["reviewer_ui_ca_sha"],reviewer_ui_cert_sha=v["reviewer_ui_cert_sha"])
    need(type(result) is NativeIssuerObservation and result.execution_authorized is False and result.expires_at*1000000<=v["original_deadline_us"] and _native_work(locator)==work)
    return result

def observe_independent_issuer(work_fd,retired):
    """Independent child on actual release observation, no caller native dict."""
    gate();first=_child_current(work_fd,retired);loc=_read_locator(work_fd,first)
    issuer=_actual_issuer(loc)
    after=_child_current(work_fd,retired);need(_read_locator(work_fd,after)==loc)
    return issuer

