"""Dormant strict40-only native startup failure-preservation projection.

The existing full native host source and strict37 graph remain unchanged.
This projection only replaces the issuer startup cleanup edge; existing
stopped reserve/effective config/live/MFA helpers remain separately closed.
"""
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import json,secrets,subprocess,time
from internal.runtime.current115_product_test_native_identity import SyntheticUser,compile_realm,identity_db_plan,parse_approval,issuer_projection,need,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN
from tests.deploy.current115_product_test_native_scratch import LABEL,PG,cmd,mkdir,write,protected_read,mount,wait,network_pairs,cert_pair
from tests.deploy.current115_product_test_native_scratch_supervisor import Supervisor,independent_operator
from tests.deploy.current115_product_test_post_start_a01_native_host import PreparedImages
from tests.deploy.current115_product_test_post_start_a01_native_reviewer_app import tls_material,fixed_native_slots,reviewer_slot

REVIEWED_STRICT40_NATIVE_STARTUP_PINS=(
    ("internal/runtime/current115_product_test_native_identity.py","9948b02a3d11c03d9a7957a36516f38c8504b08d"),
    ("internal/runtime/current115_product_test_profile.py","3406e4585e295cff30115f2292c97e1a432e3918"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_supervisor.py","404981cafab9d701e284d7be5ee1d6115d0bf6f5"),
    ("tests/deploy/current115_product_test_post_start_a01_native_host.py","ec9ea3aa0483a0f68de34820a6a3c0e7bcb6495a"),
    ("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","6410d32ceb5c3c1b5662a53d9342c23ef0ed31a2"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_NATIVE_STARTUP_PINS
    required=frozenset(["internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_product_test_profile.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_native_scratch_supervisor.py","tests/deploy/current115_product_test_post_start_a01_native_host.py","tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("parent",))
    _reviewed_leaf_sources()

def _startup_boundary(*,controller,s,binding,scratch,runtime,context,prepared):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import PreliminaryObserverController,verify_preliminary_retired_current
    from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff import RetiredIdentityOnlyContext,verify_retired_identity_only_current
    need(type(controller) is PreliminaryObserverController and controller.stage==3 and type(context) is RetiredIdentityOnlyContext and context.execution_authorized is False)
    need(type(prepared) is PreparedImages and type(prepared.resource) is Supervisor)
    need(verify_preliminary_retired_current(controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context) is True)
    need(verify_retired_identity_only_current(s,binding,scratch,runtime,context)==context.phase1.phase1)

def fresh_native_after_preliminary_retirement(*,controller,s,binding,scratch,runtime,context,prepared):
    """Fresh native-only identity DB/realm/issuer recipe; never business DB."""
    gate();_startup_boundary(controller=controller,s=s,binding=binding,scratch=scratch,runtime=runtime,context=context,prepared=prepared)
    retired=context.phase1;s=prepared.resource;deadline=retired.phase1.deadline_us//1000000
    need(int(time.time())<deadline and not any(k!="image" for k,_ in s.reserved))
    try:
        dbn,uin=network_pairs();dbnet,dbnet_id=s.network("-dbnet",dbn);uinet,uinet_id=s.network("-uinet",uin)
        slots=fixed_native_slots(str(dbn),str(uin));db_ip=slots["db_ip"];issuer_db_ip=slots["issuer_db_ip"];issuer_ip=slots["issuer_ui_ip"]
        unused_customer_ui_ip=slots["app_ui_ip"];reviewer_ip=slots["reviewer_ip"]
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
        approval=parse_approval(approval_raw,expected_sha=approval_sha,now=int(time.time()));need(reviewer_slot(approval,reviewer_ip)==reviewer_ip)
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
        return dict(prepared=prepared,approval=approval,approval_path=approval_path,operator_policy_sha=psha,key_sha=key_sha,keys_path=s.work/"approved-public-keys.json",
            reviewer=reviewer,reviewer_secret=reviewer_secret,issuer_ca=ica,issuer_cert=icert,issuer_pin=issuer_pin,issuer_ip=issuer_ip,
            reviewer_ca=rca,reviewer_cert=rcert,reviewer_key=rkey,reviewer_pin=reviewer_pin,reviewer_ip=reviewer_ip,ui_cidr=str(uin),
            ui_network=uinet,ui_network_id=uinet_id,until=until)
    except BaseException:
        # Preserve partial ownership for the outer exact child-reap barrier.
        raise
