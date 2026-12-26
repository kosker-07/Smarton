"""Fresh isolated native product-test precursor supervisor — source HOLD.
Only after separate exact review and explicit disposable test authorization.
Independent root operator process verifies actual identity-only cluster and
private TLS/JWKS policy. No business DB, role, request, claim, provider or
product receipt; local synthetic precursor only. No prior fixture reused.
"""
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4
from urllib.parse import urlsplit
import hashlib,json,os,pwd,re,secrets,select,shutil,sqlite3,stat,subprocess,sys,time
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,REVIEW_ORIGIN,ROLE_FIELDS
from internal.runtime.current115_product_test_native_identity import SyntheticUser,compile_realm,identity_db_plan,parse_approval,issuer_projection,FIXED_ACTORS,IDENTITY_DB_NAME,IDENTITY_DB_ADMIN,IDENTITY_DB_ROLE,need,canonical,digest
from current115_product_test_native_scratch import ROOT,LABEL,PG,root_guard,cmd,mkdir,write,protected_read,mount,wait,network_pairs,owned,no_ports,cert_pair,check_cert,cleanup_reserved,inspect_resource
from current115_native_reviewer_e2e_host import preauth_network_stability,terminate_browser_group
from current115_product_test_native_browser_child import PHASES,ERRORS,ERRNOS
from current115_product_test_native_browser import DIAGNOSTIC_STAGES,HTTP_CATEGORIES,HTTP_STATES,PAGE_CATEGORIES
from current115_native_reviewer_browser_child import NETWORK_CATEGORIES
def independent_operator(mode,path,sha,approval=None):
    args=[sys.executable,"-B",str(ROOT/"tests/deploy/current115_product_test_native_scratch_operator.py"),mode,"--policy",str(path),"--sha",sha]
    if approval is not None:args+=["--approval-sha",approval]
    q=subprocess.run(args,capture_output=True,timeout=30,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
    need(q.returncode==0 and re.fullmatch(rb"[a-f0-9]{64}\n",q.stdout) is not None);return q.stdout.decode().strip()
def local_counts(path,actors):
    # Read only actual local precursor file; no business tables/roles.
    a=path.lstat();need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(65534,65534,0o600,1))
    c=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=2)
    try:
        c.execute("PRAGMA query_only=ON")
        tables={x[0] for x in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        need(tables=={"auth","sessions","form","precursor"})
        auth=tuple(c.execute("SELECT mode,phase FROM auth ORDER BY mode"));sessions=tuple(c.execute("SELECT mode,actor FROM sessions ORDER BY mode"));forms=tuple(x[0] for x in c.execute("SELECT mode FROM form ORDER BY mode"));precursors=tuple(c.execute("SELECT mode,actor,choice FROM precursor ORDER BY mode"))
        need(all(actor==actors["customer_subject" if mode=="customer" else "metadata_reviewer_actor"] for mode,actor in sessions))
        need(all(actor==actors["customer_subject" if mode=="customer" else "metadata_reviewer_actor"] and choice==("CONSENT_PRECURSOR" if mode=="customer" else "REVIEW_PRECURSOR") for mode,actor,choice in precursors))
        return auth,sessions,forms,precursors
    finally:c.close()
def observed_phase(path,phase,actors):
    i=PHASES.index(phase);auth,sessions,forms,precursors=local_counts(path,actors)
    want_modes=("customer",) if i<2 else ("customer","reviewer")
    want_actions=() if i==0 else ("customer",) if i<3 else ("customer","reviewer")
    need(tuple(x[0] for x in auth)==tuple(x[0] for x in sessions)==want_modes and all(x[1]=="VERIFIED" for x in auth))
    need(tuple(x[0] for x in precursors)==want_actions)
    need(forms==(("customer",) if i==0 else ("reviewer",) if i==2 else ()))
    return True
def browser_failure_diagnostic(process,line,phase,path,actors,db=None,otp_hashes=()):
    # One fixed allowlisted child record and actual local read-only counts.
    # No raw stdout/URL/body/secret, no retry, no deadline changes.
    report={"product_test_precursor_browser_diagnostic":True,"expected_phase":phase if phase in (*PHASES,"terminal","before_browser") else "unknown","child_exit":process.poll() if process is not None else None,"stage":"unobserved","category":"unobserved","errno":"unobserved","network":"unobserved","http":{},"native_page":"unobserved","local_counts":None,"identity_db":None,"production":False,"productConsentReceipt":False}
    try:
        lines=[line]
        if process is not None and process.poll() is not None and process.stdout is not None:
            fd=process.stdout.fileno();os.set_blocking(fd,False)
            try:lines.extend(os.read(fd,4096).splitlines())
            except BlockingIOError:pass
        prefix=b"PRODUCT_TEST_PRECURSOR_DIAGNOSTIC "
        candidates=[]
        for raw in lines:
            if type(raw) is not bytes or len(raw)>4096 or not raw.startswith(prefix):continue
            try:d=json.loads(raw[len(prefix):])
            except Exception:continue
            if type(d) is not dict or set(d)!={"stage","category","errno","network","http","native_page"}:continue
            if d["native_page"] not in PAGE_CATEGORIES or d["stage"] not in DIAGNOSTIC_STAGES or d["category"] not in ERRORS or d["errno"] not in ERRNOS or d["network"] not in NETWORK_CATEGORIES|{"not_playwright","unclassified","ambiguous","other"}:continue
            rows=d["http"]
            if type(rows) is not dict or not set(rows)<=HTTP_CATEGORIES or not all(type(x) is list and len(x)==2 and type(x[0]) is int and 100<=x[0]<=599 and x[1] in HTTP_STATES for x in rows.values()):continue
            candidates.append(d)
        if len(candidates)==1:report.update(candidates[0])
        elif len(candidates)>1:report["category"]="ambiguous"
    except Exception:pass
    try:
        auth,sessions,forms,precursors=local_counts(path,actors)
        report["local_counts"]={"auth":len(auth),"auth_verified":sum(x[1]=="VERIFIED" for x in auth),"auth_open":sum(x[1]=="OPEN" for x in auth),"auth_claimed":sum(x[1]=="CLAIMED" for x in auth),"sessions":len(sessions),"pending_form":len(forms),"customer_precursor":sum(x[0]=="customer" for x in precursors),"reviewer_precursor":sum(x[0]=="reviewer" for x in precursors)}
    except Exception:pass
    if db is not None:
        try:report["identity_db"]=identity_db_login_diagnostic(db,otp_hashes)
        except Exception:pass
    print(json.dumps(report,sort_keys=True),flush=True)

def app_callback_diagnostic(app,label):
    """Read only exact owned app logs; emit at most one finite record."""
    from internal.runtime.current115_product_test_native_app import CALLBACK_PHASES,EXCHANGE_PHASES,TOKEN_CONTRACT_FIELDS,callback_diagnostic
    report={"product_test_native_callback_diagnostic":True,"observed":False,"record":None,"production":False,"productConsentReceipt":False}
    try:
        owned("container",app,label)
        q=subprocess.run(["docker","logs","--tail","40",app],capture_output=True,timeout=3)
        prefix=b"PRODUCT_TEST_NATIVE_CALLBACK_DIAGNOSTIC ";matches=[]
        if q.returncode==0 and len(q.stdout)+len(q.stderr)<=65536:
            for line in (q.stdout+b"\n"+q.stderr).splitlines():
                if not line.startswith(prefix) or len(line)>8192:continue
                try:d=json.loads(line[len(prefix):])
                except Exception:continue
                if type(d) is not dict or set(d)!=set(callback_diagnostic()):continue
                if d["phase"] not in CALLBACK_PHASES or d["exchange_phase"] not in EXCHANGE_PHASES or not (d["http_status"] is None or type(d["http_status"]) is int and 100<=d["http_status"]<=599):continue
                if not all(type(d[k]) is bool for k in ("tls_peer_verified","leaf_pin_verified","json_content_type","bounded_body","id_token_shape","token_type_bearer","verified","redeem_attempted","redeemed")):continue
                claims=d["claim_contract"]
                if claims is not None and not (type(claims) is dict and set(claims)==TOKEN_CONTRACT_FIELDS and all(type(x) is bool for x in claims.values())):continue
                matches.append(d)
        if len(matches)==1:report.update(observed=True,record=matches[0])
        elif len(matches)>1:report["ambiguous"]=True
    except Exception:pass
    print(json.dumps(report,sort_keys=True),flush=True)

def identity_db_login_diagnostic(db,otp_hashes):
    """Existing separate synthetic identity cluster only; read-only fixed counts.
    No page text, individual credential/event details or stored OTP returned.
    Unobservable event settings/table/fields remain null, never fabricated zero.
    """
    need(type(db) is str and re.fullmatch(r"smarton-product-native-[a-f0-9]{12}-db",db) is not None and type(otp_hashes) is tuple and len(otp_hashes)==2 and all(re.fullmatch(r"[a-f0-9]{64}",x) is not None for x in otp_hashes))
    out={"credential_metadata":None,"events_enabled":None,"event_counts":None,"read_only":True}
    def query(sql,fields):
        r=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtq","-v","ON_ERROR_STOP=1","-d",IDENTITY_DB_NAME,"-U",IDENTITY_DB_ADMIN,"-c","BEGIN READ ONLY; SET LOCAL statement_timeout='1000ms'; "+sql+"; ROLLBACK"],capture_output=True,timeout=3)
        if r.returncode!=0 or len(r.stdout)>4096:return None
        try:
            v=json.loads(r.stdout.decode().strip());need(type(v) is dict and set(v)==fields)
            need(all(type(x) is int and 0<=x<=100000 or type(x) is bool for x in v.values()));return v
        except Exception:return None
    scope=" FROM credential c JOIN user_entity u ON c.user_id=u.id JOIN realm r ON u.realm_id=r.id WHERE r.name='smarton-product-review-test' AND c.type='otp'"
    sql="SELECT json_build_object('otp_count',count(*),'totp6_hmacsha1_period30',count(*) FILTER (WHERE c.credential_data::jsonb->>'subType'='totp' AND c.credential_data::jsonb->>'digits'='6' AND c.credential_data::jsonb->>'period'='30' AND c.credential_data::jsonb->>'algorithm'='HmacSHA1'),'ascii_hex_shape',count(*) FILTER (WHERE c.secret_data::jsonb->>'value' ~ '^[a-f0-9]{40}$'),'stored_value_matches_import',count(*) FILTER (WHERE encode(sha256(convert_to(c.secret_data::jsonb->>'value','UTF8')),'hex') IN ('"+otp_hashes[0]+"','"+otp_hashes[1]+"')))"+scope
    out["credential_metadata"]=query(sql,{"otp_count","totp6_hmacsha1_period30","ascii_hex_shape","stored_value_matches_import"})
    flag=query("SELECT json_build_object('enabled',events_enabled) FROM realm WHERE name='smarton-product-review-test'",{"enabled"})
    if flag is not None and type(flag["enabled"]) is bool:out["events_enabled"]=flag["enabled"]
    sql="SELECT json_build_object('total',count(*),'login_success',count(*) FILTER (WHERE e.type='LOGIN'),'login_error',count(*) FILTER (WHERE e.type='LOGIN_ERROR'),'code_to_token_success',count(*) FILTER (WHERE e.type='CODE_TO_TOKEN'),'code_to_token_error',count(*) FILTER (WHERE e.type='CODE_TO_TOKEN_ERROR'),'invalid_credential',count(*) FILTER (WHERE e.error IN ('invalid_user_credentials','invalid_credentials')),'invalid_otp',count(*) FILTER (WHERE e.error IN ('invalid_totp','invalid_otp','invalid_otp_code')),'invalid_code',count(*) FILTER (WHERE e.error IN ('invalid_code','expired_code')),'required_action',count(*) FILTER (WHERE e.type IN ('UPDATE_TOTP','CONFIGURE_TOTP','UPDATE_TOTP_ERROR','CUSTOM_REQUIRED_ACTION_ERROR')),'other_error',count(*) FILTER (WHERE e.error IS NOT NULL AND e.error NOT IN ('invalid_user_credentials','invalid_credentials','invalid_totp','invalid_otp','invalid_otp_code','invalid_code','expired_code'))) FROM event_entity e JOIN realm r ON e.realm_id=r.id WHERE r.name='smarton-product-review-test'"
    out["event_counts"]=query(sql,{"total","login_success","login_error","code_to_token_success","code_to_token_error","invalid_credential","invalid_otp","invalid_code","required_action","other_error"})
    return out

class Supervisor:
    def __init__(self):
        root_guard();self.token=secrets.token_hex(6);self.prefix="smarton-product-native-"+self.token
        self.work=Path("/tmp")/self.prefix;self.browser_dir=Path("/tmp")/(self.prefix+"-browser")
        self.reserved=[];self.browser=None;self.work_created=False;self.browser_created=False;self.checks=[];self.browser_expected_phase='before_browser';self.browser_last_line=b''
    def check(self,name,value):need(value is True and name not in self.checks);self.checks.append(name)
    def reserve(self,kind,name):
        need(inspect_resource(kind,name) is None);self.reserved.append((kind,name))
    def network(self,suffix,n):
        name=self.prefix+suffix;self.reserve("network",name);cmd("docker","network","create","--internal","--subnet",str(n),"--label",LABEL+"="+self.token,name);return name,owned("network",name,self.token)["Id"]
    def build(self,name,dockerfile,context,*extra):
        self.reserve("image",name)
        cmd("docker","build","-q","--pull=false","--label",LABEL+"="+self.token,"-f",str(ROOT/dockerfile),"-t",name,*extra,str(context),timeout=300)
        return owned("image",name,self.token)["Id"]
    def start(self,name,args):
        self.reserve("container",name);cmd("docker","run","-d","--name",name,"--label",LABEL+"="+self.token,*args)
        item=owned("container",name,self.token);no_ports(item);return item
    def prepare(self):
        root_guard();need(not os.path.lexists(self.work));mkdir(self.work);self.work_created=True
        self.reader_image=self.prefix+"-reader:review";reader_id=self.build(self.reader_image,"Dockerfile.railway-customer-mtls",ROOT)
        self.issuer_image=self.prefix+"-issuer:review";self.issuer_image_id=self.build(self.issuer_image,"deploy/smarton/customer-current115-product-test-native-idp/Dockerfile",ROOT/"deploy/smarton")
        self.app_image=self.prefix+"-app:review";self.app_image_id=self.build(self.app_image,"deploy/smarton/customer-current115-product-test-native-app/Dockerfile",ROOT,"--build-arg","SMARTON_PRODUCT_TEST_READER_BASE="+self.reader_image)
        need(owned("image",self.reader_image,self.token)["Id"]==reader_id)
        self.check("actual_separate_test_images_built",True)
        dbn,uin=network_pairs();self.dbnet,self.dbnet_id=self.network("-dbnet",dbn);self.uinet,self.uinet_id=self.network("-uinet",uin)
        db_ip=str(dbn.network_address+10);issuer_db_ip=str(dbn.network_address+11);self.issuer_ip=str(uin.network_address+10);self.app_ip=str(uin.network_address+11)
        vname=self.prefix+"-identity";self.reserve("volume",vname);cmd("docker","volume","create","--label",LABEL+"="+self.token,vname);need(owned("volume",vname,self.token)["Name"]==vname)
        self.check("actual_fresh_two_internal_networks_and_only_identity_volume",True)
        def user(role):return SyntheticUser(str(uuid4()),"product-test-"+role+"-"+secrets.token_hex(6),secrets.token_urlsafe(32)+"-Az1!",secrets.token_hex(20))
        self.customer=user("customer");self.reviewer=user("reviewer");customer_secret=secrets.token_urlsafe(40);reviewer_secret=secrets.token_urlsafe(40)
        realm=compile_realm(customer=self.customer,reviewer=self.reviewer,customer_secret=customer_secret,reviewer_secret=reviewer_secret);write(self.work/"realm.json",realm)
        pki=mkdir(self.work/"pki");dbca,dbcert,dbkey=cert_pair(pki,"db",["product-test-idp-db.smarton.invalid"]);ica,icert,ikey=cert_pair(pki,"issuer",[urlsplit(ISSUER).hostname]);uca,ucert,ukey=cert_pair(pki,"ui",[urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname])
        self.ui_ca=uca;self.ui_pin=check_cert(uca.read_bytes(),ucert.read_bytes(),[urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname]);self.issuer_pin=check_cert(ica.read_bytes(),icert.read_bytes(),[urlsplit(ISSUER).hostname])
        dbdir=mkdir(self.work/"identity-db",0o750,0,70);password=secrets.token_urlsafe(48);plan=identity_db_plan(issuer_db_ip=issuer_db_ip,db_cidr=str(dbn))
        for k,raw in (("admin-password",secrets.token_urlsafe(48).encode()),("identity-role-password",password.encode()),("server.pem",dbcert.read_bytes()),("server.key",dbkey.read_bytes()),("pg_hba.conf",plan["pg_hba"].encode()),("pg_ident.conf",plan["pg_ident"].encode()),("init.sql",plan["bootstrap_sql"].encode())):write(dbdir/k,raw,gid=70,mode=0o440)
        self.db_name=self.prefix+"-db"
        item=self.start(self.db_name,["--network",self.dbnet,"--ip",db_ip,"--network-alias",plan["host"],"-e","POSTGRES_USER="+plan["local_admin"],"-e","POSTGRES_DB=postgres","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/run/product-test-idp-db/admin-password","--mount","type=volume,source="+vname+",target=/var/lib/postgresql/data","--mount",mount(dbdir,"/run/product-test-idp-db"),"--mount",mount(dbdir/"init.sql","/docker-entrypoint-initdb.d/00-product-test.sql"),PG,"-c","ssl=on","-c","ssl_cert_file=/run/product-test-idp-db/server.pem","-c","ssl_key_file=/run/product-test-idp-db/server.key","-c","hba_file=/run/product-test-idp-db/pg_hba.conf","-c","ident_file=/run/product-test-idp-db/pg_ident.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0"])
        def ready():
            q=subprocess.run(["docker","exec","-u","postgres",self.db_name,"psql","-XAtw","-d",IDENTITY_DB_NAME,"-U",IDENTITY_DB_ADMIN,"-c","SELECT 1"],capture_output=True,timeout=5);return q.returncode==0 and q.stdout.strip()==b"1"
        wait(ready,time.time()+45)
        self.actors={k:FIXED_ACTORS.get(k,"product-test-"+k.replace("_","-")) for k in ROLE_FIELDS};self.expires_at=int(time.time())+300
        policy=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_OPERATOR_POLICY_V1",token=self.token,work=str(self.work),db_name=self.db_name,db_id=item["Id"],db_network=self.dbnet,db_network_id=self.dbnet_id,ui_network=self.uinet,ui_network_id=self.uinet_id,volume=vname,volume_id=vname,issuer_image=self.issuer_image,issuer_image_id=self.issuer_image_id,app_image=self.app_image,app_image_id=self.app_image_id,db_cidr=str(dbn),ui_cidr=str(uin),db_ip=db_ip,issuer_db_ip=issuer_db_ip,issuer_ui_ip=self.issuer_ip,app_ui_ip=self.app_ip,actors=self.actors,tenant="product-test-tenant",customer_external_sub=self.customer.external_sub,reviewer_external_sub=self.reviewer.external_sub,expires_at=self.expires_at)
        pp=self.work/"operator-policy.json";raw=canonical(policy);write(pp,raw);psha=digest(raw)
        approval_sha=independent_operator("approve",pp,psha)
        approval_raw=protected_read(self.work/"approved-precursor.json",16384);approval=parse_approval(approval_raw,expected_sha=approval_sha,now=int(time.time()))
        self.check("actual_independent_root_identity_only_scope",True)
        issuer_dir=mkdir(self.work/"issuer",0o750,0,0)
        projection=issuer_projection(approval,realm);active=self.work/"active-realm.json";write(active,realm,gid=0,mode=0o440)
        for k,raw in (("identity-db-ca.pem",dbca.read_bytes()),("identity-db-password",password.encode()),("issuer-ca.pem",ica.read_bytes()),("issuer-tls-cert.pem",icert.read_bytes()),("issuer-tls-key.pem",ikey.read_bytes()),("projection.txt",projection)):write(issuer_dir/k,raw,gid=0,mode=0o440)
        issuer=self.prefix+"-issuer"
        self.start(issuer,["--network",self.dbnet,"--ip",issuer_db_ip,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","-e","SMARTON_CURRENT115_PRODUCT_TEST_IDP_ENABLE=1","-e","SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256="+approval_sha,"-e","SMARTON_PRODUCT_TEST_PROJECTION_SHA256="+digest(projection),"--mount",mount(issuer_dir,"/run/smarton-product-test-idp"),"--mount",mount(active,"/opt/keycloak/data/import/smarton-product-review-test-realm.json"),self.issuer_image])
        cmd("docker","network","connect","--ip",self.issuer_ip,"--alias",urlsplit(ISSUER).hostname,self.uinet,issuer)
        def issuer_ready():
            q=subprocess.run(["curl","--noproxy","*","-fsS","--max-time","3","--cacert",str(ica),"--pinnedpubkey","sha256//"+self.issuer_pin,"--resolve",urlsplit(ISSUER).hostname+":443:"+self.issuer_ip,ISSUER+"/.well-known/openid-configuration"],capture_output=True,timeout=4)
            if q.returncode!=0:return False
            try:return json.loads(q.stdout).get("issuer")==ISSUER
            except Exception:return False
        wait(issuer_ready,min(time.time()+90,self.expires_at))
        key_sha=independent_operator("keys",pp,psha,approval_sha)
        # Exact dedicated identity DB contains the two generated users/clients
        # and an actual TLS connection from its isolated Keycloak process.
        sql="SELECT (SELECT count(*) FROM user_entity u JOIN realm r ON u.realm_id=r.id WHERE r.name='smarton-product-review-test' AND u.id IN ('"+self.customer.external_sub+"','"+self.reviewer.external_sub+"'))::text||'|'||(SELECT count(*) FROM client c JOIN realm r ON c.realm_id=r.id WHERE r.name='smarton-product-review-test' AND c.enabled AND c.client_id IN ('smarton-product-customer-test-v1','smarton-product-metadata-review-test-v1'))::text||'|'||(SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE s.ssl AND a.usename='"+IDENTITY_DB_ROLE+"' AND a.client_addr IS NOT NULL)::text"
        row=cmd("docker","exec","-u","postgres",self.db_name,"psql","-XAtw","-d",IDENTITY_DB_NAME,"-U",IDENTITY_DB_ADMIN,"-c",sql).decode().strip().split("|")
        need(len(row)==3 and row[:2]==["2","2"] and row[2].isdigit() and int(row[2])>0)
        self.check("actual_dedicated_native_issuer_two_users_clients_tls_and_independent_jwks",True)
        appdir=mkdir(self.work/"app",0o750,0,65534);self.state=mkdir(self.work/"app-state",0o700,65534,65534)
        for k,raw in (("approval.json",approval_raw),("keys.json",protected_read(self.work/"approved-public-keys.json",16384)),("issuer-ca.pem",ica.read_bytes()),("issuer-cert.pem",icert.read_bytes()),("customer-client-secret",customer_secret.encode()),("reviewer-client-secret",reviewer_secret.encode()),("ui-cert.pem",ucert.read_bytes()),("ui-key.pem",ukey.read_bytes())):write(appdir/k,raw,gid=65534,mode=0o440)
        self.app=self.prefix+"-app"
        self.start(self.app,["--network",self.uinet,"--ip",self.app_ip,"--network-alias",urlsplit(CUSTOMER_ORIGIN).hostname,"--network-alias",urlsplit(REVIEW_ORIGIN).hostname,"--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0","--read-only","--tmpfs","/tmp:mode=1777","--user","65534:65534","-e","GITHUB_ACTIONS=true","-e","GITHUB_REPOSITORY=kosker-07/Smarton","-e","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY=yes","--mount",mount(appdir,"/run/smarton-product-test-native-app"),"--mount",mount(self.state,"/run/smarton-product-test-native-state",False),self.app_image,approval_sha,key_sha])
        actual_app=owned("container",self.app,self.token);need(actual_app["Image"]==self.app_image_id and set(actual_app["NetworkSettings"]["Networks"])=={self.uinet})
        need({x["Destination"]:(x["Source"],x["RW"]) for x in actual_app["Mounts"] if x["Type"]=="bind"}=={"/run/smarton-product-test-native-app":(str(appdir),False),"/run/smarton-product-test-native-state":(str(self.state),True)} and all(x["Type"]=="bind" or x["Type"]=="tmpfs" and x["Destination"]=="/tmp" for x in actual_app["Mounts"]))
        def health():
            for site in (CUSTOMER_ORIGIN,REVIEW_ORIGIN):
                q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(uca),"--pinnedpubkey","sha256//"+self.ui_pin,"--resolve",urlsplit(site).hostname+":443:"+self.app_ip,"-o","/dev/null","-w","%{http_code}",site+"/"],capture_output=True,timeout=4)
                if q.returncode!=0 or q.stdout!=b"404":return False
            return True
        until=min(time.time()+25,self.expires_at);wait(health,until);preauth_network_stability(operator_until=self.expires_at,preparation_until=until,health=health)
        self.ui_cidr=str(uin);self.check("actual_private_app_no_business_network_and_two_https_origins",True)
    def browser_test(self):
        try:self._browser_test()
        except Exception:
            browser_failure_diagnostic(self.browser,self.browser_last_line,self.browser_expected_phase,self.state/"precursor.sqlite",self.actors,self.db_name,(digest(self.customer.otp.encode("ascii")),digest(self.reviewer.otp.encode("ascii"))))
            app_callback_diagnostic(self.app,self.token)
            raise
    def _browser_test(self):
        pw=pwd.getpwnam(os.environ["SUDO_USER"]);need(pw.pw_uid not in (0,65534))
        need(not os.path.lexists(self.browser_dir));mkdir(self.browser_dir,0o750,0,pw.pw_gid);self.browser_created=True
        v=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_BROWSER_V1",issuer_ip=self.issuer_ip,app_ip=self.app_ip,ui_cidr=self.ui_cidr,issuer_pin=self.issuer_pin,ui_pin=self.ui_pin,customer=asdict(self.customer),reviewer=asdict(self.reviewer),expires_at=self.expires_at)
        p=self.browser_dir/"plan.json";raw=canonical(v);write(p,raw,gid=pw.pw_gid,mode=0o440)
        path=self.state/"precursor.sqlite";need(local_counts(path,self.actors)==((),(),(),()))
        self.browser=subprocess.Popen(["setpriv","--reuid",str(pw.pw_uid),"--regid",str(pw.pw_gid),"--clear-groups",sys.executable,"-B",str(ROOT/"tests/deploy/current115_product_test_native_browser_child.py"),str(p),digest(raw)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env={**os.environ,"PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres")})
        for phase in PHASES:
            self.browser_expected_phase=phase
            remaining=max(0,self.expires_at-time.time());need(remaining>0 and bool(select.select([self.browser.stdout],[],[],remaining)[0]))
            raw=self.browser.stdout.readline(4096);self.browser_last_line=raw;need(raw==("PRODUCT_TEST_PRECURSOR_EVENT "+phase+"\n").encode("ascii"))
            self.check("actual_"+phase.lower(),observed_phase(path,phase,self.actors))
            self.browser.stdin.write(("ACK "+phase+"\n").encode("ascii"));self.browser.stdin.flush()
        self.browser_expected_phase="terminal"
        remaining=max(0,self.expires_at-time.time());need(remaining>0 and bool(select.select([self.browser.stdout],[],[],remaining)[0]))
        raw=self.browser.stdout.readline(4096);self.browser_last_line=raw
        need(raw==b"PRODUCT_TEST_PRECURSOR_BROWSER_TERMINAL\n" and self.browser.wait(timeout=5)==0)
        self.check("actual_two_local_precursors_only_no_product_receipt",observed_phase(path,PHASES[-1],self.actors))
    def cleanup(self):
        failed=False
        try:terminate_browser_group(self.browser)
        except Exception:failed=True
        if self.browser is not None:
            for f in (self.browser.stdin,self.browser.stdout):
                if f is not None:f.close()
        order=[x for k in ("container","volume","network","image") for x in reversed(self.reserved) if x[0]==k]
        try:cleanup_reserved(order,self.token)
        except Exception:failed=True
        for created,path in ((self.browser_created,self.browser_dir),(self.work_created,self.work)):
            if created:
                try:
                    need(path.parent==Path("/tmp") and path.name.startswith(self.prefix) and path.is_dir() and not path.is_symlink());shutil.rmtree(path);need(not path.exists())
                except Exception:failed=True
        need(not failed)
        print(json.dumps({"product_native_precursor_cleanup_verified":True,"production":False,"businessRole":False},sort_keys=True),flush=True)
def main():
    root_guard();s=Supervisor()
    try:s.prepare();s.browser_test()
    finally:s.cleanup()
    print(json.dumps({"actual_native_product_test_precursor":True,"checks":s.checks,"passed":len(s.checks),"failed":0,"productConsentReceipt":False,"businessClaim":False,"providerCalls":0,"production":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:print("PRODUCT_TEST_NATIVE_PRECURSOR_SUPERVISOR_HOLD",flush=True);raise SystemExit(78)
