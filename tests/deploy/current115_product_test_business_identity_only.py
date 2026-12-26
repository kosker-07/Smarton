"""Fresh distinct native issuer ONLY for canonical customer test.
Uses previously reviewed generic resource and independent identity operator
implementation, not prior app/precursor/browser/receipt/scope. New random
synthetic identities and dedicated identity-only PG cluster every invocation.
"""
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import os,secrets,subprocess,time,json,shutil
from internal.runtime.current115_product_test_native_identity import SyntheticUser,compile_realm,identity_db_plan,parse_approval,issuer_projection,FIXED_ACTORS,IDENTITY_DB_NAME,IDENTITY_DB_ADMIN,IDENTITY_DB_ROLE,need,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN,ROLE_FIELDS
from current115_product_test_native_scratch import ROOT,LABEL,PG,root_guard,cmd,mkdir,write,protected_read,mount,wait,network_pairs,owned,cert_pair,check_cert,cleanup_reserved,inspect_resource
from current115_product_test_native_scratch_supervisor import Supervisor,independent_operator
from current115_product_test_business_scratch import guard,failure_category
def fresh_identity_only():
    guard();root_guard()
    # Generic resource bookkeeping only, never Supervisor.prepare/browser_test.
    s=Supervisor();stage="identity_setup"
    try:
        need(not os.path.lexists(s.work));mkdir(s.work);s.work_created=True
        stage="identity_reader_image";reader=s.prefix+"-reader:review";reader_id=s.build(reader,"Dockerfile.railway-customer-mtls",ROOT)
        stage="identity_issuer_image";issuer_image=s.prefix+"-issuer:review";issuer_image_id=s.build(issuer_image,"deploy/smarton/customer-current115-product-test-native-idp/Dockerfile",ROOT/"deploy/smarton")
        stage="identity_customer_image";app_image=s.prefix+"-app:review";app_image_id=s.build(app_image,"deploy/smarton/customer-current115-product-canonical-test/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE="+reader)
        need(owned("image",reader,s.token)["Id"]==reader_id)
        stage="identity_network_volume";dbn,uin=network_pairs();dbnet,dbnet_id=s.network("-dbnet",dbn);uinet,uinet_id=s.network("-uinet",uin)
        db_ip=str(dbn.network_address+10);issuer_db_ip=str(dbn.network_address+11);issuer_ip=str(uin.network_address+10);customer_ui_ip=str(uin.network_address+11);reviewer_ui_ip=str(uin.network_address+12)
        vname=s.prefix+"-identity";s.reserve("volume",vname);cmd("docker","volume","create","--label",LABEL+"="+s.token,vname)
        def user(role):return SyntheticUser(str(uuid4()),"product-test-"+role+"-"+secrets.token_hex(6),secrets.token_urlsafe(32)+"-Az1!",secrets.token_hex(20))
        customer=user("customer");reviewer=user("reviewer");customer_secret=secrets.token_urlsafe(40);reviewer_secret=secrets.token_urlsafe(40)
        stage="identity_realm_certificates";realm=compile_realm(customer=customer,reviewer=reviewer,customer_secret=customer_secret,reviewer_secret=reviewer_secret);write(s.work/"realm.json",realm)
        pki=mkdir(s.work/"pki");dbca,dbcert,dbkey=cert_pair(pki,"db",["product-test-idp-db.smarton.invalid"]);ica,icert,ikey=cert_pair(pki,"issuer",[urlsplit(ISSUER).hostname]);uca,ucert,ukey=cert_pair(pki,"ui",[urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname])
        issuer_pin=check_cert(ica.read_bytes(),icert.read_bytes(),[urlsplit(ISSUER).hostname])
        dbdir=mkdir(s.work/"identity-db",0o750,0,70);password=secrets.token_urlsafe(48);plan=identity_db_plan(issuer_db_ip=issuer_db_ip,db_cidr=str(dbn))
        for k,raw in (("admin-password",secrets.token_urlsafe(48).encode()),("identity-role-password",password.encode()),("server.pem",dbcert.read_bytes()),("server.key",dbkey.read_bytes()),("pg_hba.conf",plan["pg_hba"].encode()),("pg_ident.conf",plan["pg_ident"].encode()),("init.sql",plan["bootstrap_sql"].encode())):write(dbdir/k,raw,gid=70,mode=0o440)
        stage="identity_db_start";db=s.prefix+"-db"
        item=s.start(db,["--network",dbnet,"--ip",db_ip,"--network-alias",plan["host"],"-e","POSTGRES_USER="+plan["local_admin"],"-e","POSTGRES_DB=postgres","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/run/product-test-idp-db/admin-password","--mount","type=volume,source="+vname+",target=/var/lib/postgresql/data","--mount",mount(dbdir,"/run/product-test-idp-db"),"--mount",mount(dbdir/"init.sql","/docker-entrypoint-initdb.d/00-product-test.sql"),PG,"-c","ssl=on","-c","ssl_cert_file=/run/product-test-idp-db/server.pem","-c","ssl_key_file=/run/product-test-idp-db/server.key","-c","hba_file=/run/product-test-idp-db/pg_hba.conf","-c","ident_file=/run/product-test-idp-db/pg_ident.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0"])
        def ready():
            q=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-d",IDENTITY_DB_NAME,"-U",IDENTITY_DB_ADMIN,"-c","SELECT 1"],capture_output=True,timeout=5);return q.returncode==0 and q.stdout.strip()==b"1"
        stage="identity_db_ready";wait(ready,time.time()+45);actors={k:FIXED_ACTORS.get(k,"product-test-"+k.replace("_","-")) for k in ROLE_FIELDS};until=int(time.time())+300
        policy=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_OPERATOR_POLICY_V1",token=s.token,work=str(s.work),db_name=db,db_id=item["Id"],db_network=dbnet,db_network_id=dbnet_id,ui_network=uinet,ui_network_id=uinet_id,volume=vname,volume_id=vname,issuer_image=issuer_image,issuer_image_id=issuer_image_id,app_image=app_image,app_image_id=app_image_id,db_cidr=str(dbn),ui_cidr=str(uin),db_ip=db_ip,issuer_db_ip=issuer_db_ip,issuer_ui_ip=issuer_ip,app_ui_ip=customer_ui_ip,actors=actors,tenant="product-test-tenant",customer_external_sub=customer.external_sub,reviewer_external_sub=reviewer.external_sub,expires_at=until)
        pp=s.work/"operator-policy.json";raw=canonical(policy);write(pp,raw);psha=digest(raw)
        stage="identity_root_operator";approval_sha=independent_operator("approve",pp,psha);approval_path=s.work/"approved-precursor.json";approval_raw=protected_read(approval_path,16384);approval=parse_approval(approval_raw,expected_sha=approval_sha,now=int(time.time()))
        issuer_dir=mkdir(s.work/"issuer",0o750,0,0);projection=issuer_projection(approval,realm);active=s.work/"active-realm.json";write(active,realm,gid=0,mode=0o440)
        for k,raw in (("identity-db-ca.pem",dbca.read_bytes()),("identity-db-password",password.encode()),("issuer-ca.pem",ica.read_bytes()),("issuer-tls-cert.pem",icert.read_bytes()),("issuer-tls-key.pem",ikey.read_bytes()),("projection.txt",projection)):write(issuer_dir/k,raw,gid=0,mode=0o440)
        stage="identity_issuer_start";issuer=s.prefix+"-issuer";s.start(issuer,["--network",dbnet,"--ip",issuer_db_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_IDP_ENABLE=1","-e","SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256="+approval_sha,"-e","SMARTON_PRODUCT_TEST_PROJECTION_SHA256="+digest(projection),"--mount",mount(issuer_dir,"/run/smarton-product-test-idp"),"--mount",mount(active,"/opt/keycloak/data/import/smarton-product-review-test-realm.json"),issuer_image])
        cmd("docker","network","connect","--ip",issuer_ip,"--alias",urlsplit(ISSUER).hostname,uinet,issuer)
        def issuer_ready():
            q=subprocess.run(["curl","--noproxy","*","-fsS","--max-time","3","--cacert",str(ica),"--pinnedpubkey","sha256//"+issuer_pin,"--resolve",urlsplit(ISSUER).hostname+":443:"+issuer_ip,ISSUER+"/.well-known/openid-configuration"],capture_output=True,timeout=4)
            if q.returncode!=0:return False
            try:return json.loads(q.stdout).get("issuer")==ISSUER
            except Exception:return False
        stage="identity_issuer_ready";wait(issuer_ready,min(time.time()+90,until));stage="identity_public_key_operator";key_sha=independent_operator("keys",pp,psha,approval_sha)
        keys=s.work/"approved-public-keys.json"
        # Return only the fresh context to trusted root supervisor (never log).
        return dict(resource=s,approval=approval,approval_path=approval_path,key_sha=key_sha,keys_path=keys,customer=customer,reviewer=reviewer,customer_secret=customer_secret,reviewer_secret=reviewer_secret,issuer_ca=ica,issuer_cert=icert,issuer_pin=issuer_pin,issuer_ip=issuer_ip,customer_ui_ip=customer_ui_ip,reviewer_ui_ip=reviewer_ui_ip,ui_cidr=str(uin),ui_network=uinet,app_image=app_image,app_image_id=app_image_id,expires_at=until)
    except BaseException as e:
        cat,err=failure_category(e);print(json.dumps({"product_test_business_identity_failure":True,"stage":stage,"category":cat,"errno":err,"production":False},sort_keys=True),flush=True)
        retire_identity(s);raise
def retire_identity(s):
    # Never old precursor cleanup marker; fresh identity-only owned resources.
    order=[x for k in ("container","volume","network","image") for x in reversed(s.reserved) if x[0]==k]
    failed=False
    try:cleanup_reserved(order,s.token)
    except Exception:failed=True
    if s.work_created:
        try:need(s.work.parent==Path("/tmp") and s.work.name==s.prefix and not s.work.is_symlink());shutil.rmtree(s.work);need(not s.work.exists())
        except Exception:failed=True
    need(not failed)
