"""Single disposable Compose stack: immutable 115 + actual reader + native realms.
No real tenant, provider/key service, worker, public port, owner or deployment.
"""
import base64,hashlib,importlib.util,json,os,re,secrets,subprocess,sys,time,uuid
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from customer_prospective115_runtime_ci import main,actual_runtime,cmd,ROOT
sys.path.insert(0,str(ROOT))
from internal.runtime.ga4_native_consent_profile import inactive_realm
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
HOST="smarton.4you-tech.com";IDP="identity.smarton.4you-tech.com"
DBHOST="smarton-customer-db.railway.internal"
SUBJECTS={"customer":("fixture-tenant-a","fixture-person"),"other-tenant":("fixture-tenant-b","fixture-person"),"other-person":("fixture-tenant-a","fixture-other-person")}
RUNTIME=ROOT/"deploy/smarton/compose.customer-prospective115-runtime-review.yaml"
STACK=ROOT/"deploy/smarton/compose.customer-current115-native-stack-review.yaml"
OPTIMIZED_STACK=ROOT/"deploy/smarton/compose.customer-current115-optimized-native-stack-review.yaml"
HTTPS=ROOT/"deploy/smarton/customer-stack-https"
EDGE=ROOT/"deploy/smarton/customer-two-realm-edge"
OPT_EDGE=ROOT/"deploy/smarton/customer-two-realm-edge-optimized"
def before(sql,profile,check,root,db):
    m=profile.core;seed="snapshot_seed";limit="customer_strategy_limit_admin"
    assert os.geteuid()==0 and os.getenv("SMARTON_CURRENT115_NATIVE_STACK_FIXTURE_ONLY")=="yes"
    sql(m.ADMIN,"INSERT INTO snapshot_v1.tenant VALUES('fixture-tenant-a'),('fixture-tenant-b'); INSERT INTO snapshot_v1.membership VALUES('fixture-tenant-a','fixture-person','viewer',true),('fixture-tenant-b','fixture-person','viewer',true),('fixture-tenant-a','fixture-other-person','viewer',true),('fixture-tenant-a','fixture-policy-owner','customer_strategy_owner',true)")
    check("stack_fixture_exact_three_customer_memberships_and_policy_owner",sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.membership")=="4")
    check("stack_initial_no_queue_grant_or_limit",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.queue_grant)||'|'||(SELECT count(*) FROM snapshot_v1.customer_strategy_limit)")=="0|0")
    check("stack_approval_actors_initial_passwordless_dormant",sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolname IN ('snapshot_seed','customer_strategy_limit_admin') AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")=="2")
    plan={"purpose":"disposable-current115-local-customer-request-only","tenant":"fixture-tenant-a","subject":"fixture-person","policy_actor":"fixture-policy-owner","queue_grant_until":int(time.time())+3600,"limit_until":int(time.time())+3600,"max_open":1,"max_day":1,"expires":int(time.time())+600}
    approval=root/"synthetic-queue-policy-approval.json";raw=json.dumps(plan,separators=(",",":"),sort_keys=True).encode();write(approval,raw)
    expected=hashlib.sha256(raw).hexdigest()
    def approved():
        st=approval.lstat()
        return st.st_uid==0 and st.st_gid==0 and st.st_nlink==1 and st.st_mode&0o777==0o400 and hashlib.sha256(approval.read_bytes()).hexdigest()==expected and json.loads(approval.read_bytes())==plan and int(time.time())<plan["expires"]
    check("stack_exact_root_protected_synthetic_queue_policy_approval",approved())
    def peer(actor):
        # Same isolated stopped-listener actor switch as exact installer.
        assert actor in (m.ADMIN,m.OWNER,seed,limit)
        for name,raw in (("pg_hba.conf",f"local smarton {actor} peer map=prospective_schema\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"),("pg_ident.conf",f"prospective_schema postgres {actor}\n")):
            cmd("docker","exec","-i","-u","postgres",db,"sh","-ec",'cat > "$PGDATA/'+name+'"',data=raw.encode())
        cmd("docker","exec","-u","postgres",db,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
        for _ in range(80):
            r=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c","SELECT current_user||'|'||session_user||'|'||(inet_client_addr() IS NULL)::text||'|'||current_setting('listen_addresses')"],capture_output=True,timeout=5)
            if r.returncode==0 and r.stdout.decode().strip()==actor+"|"+actor+"|true|":break
            time.sleep(.1)
        else:raise AssertionError("independent local peer scope")
        sql(m.OWNER if actor==m.ADMIN else m.ADMIN,"SELECT 1",ok=False)
    # Canonical 004 snapshot_seed INSERT is local-only, exact tenant RLS.
    # 018 onboarding deliberately cannot create queue grants.
    try:
        sql(m.ADMIN,"GRANT CONNECT ON DATABASE smarton TO snapshot_seed")
        peer(seed);check("stack_queue_grant_local_actor_only",approved())
        sql(seed,"BEGIN; SELECT set_config('smarton.tenant','fixture-tenant-a',true); INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES('fixture-tenant-a','fixture-person',true,to_timestamp("+str(plan["queue_grant_until"])+")); COMMIT")
    finally:
        peer(m.ADMIN);sql(m.ADMIN,"REVOKE CONNECT ON DATABASE smarton FROM snapshot_seed")
    check("stack_one_canonical_queue_grant_no_direct_admin_seed",sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.queue_grant WHERE tenant_id='fixture-tenant-a' AND subject='fixture-person' AND active")=="1")
    try:
        peer(m.OWNER)
        check("stack_local_policy_principal_approval",approved())
        sql(m.OWNER,"BEGIN; SELECT set_config('smarton.tenant','fixture-tenant-a',true); INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY','fixture-tenant-a','fixture-policy-owner'); COMMIT")
    finally:peer(m.ADMIN)
    try:
        sql(m.ADMIN,"GRANT CONNECT ON DATABASE smarton TO customer_strategy_limit_admin")
        peer(limit);check("stack_limit_local_independent_actor_only",approved())
        check("stack_exact_canonical_limit_function",sql(limit,"SELECT snapshot_v1.set_customer_strategy_limit(1,1,to_timestamp("+str(plan["limit_until"])+"))")=="1")
    finally:
        peer(m.ADMIN);sql(m.ADMIN,"REVOKE CONNECT ON DATABASE smarton FROM customer_strategy_limit_admin")
    check("stack_local_approval_actors_immediately_retired",sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolname IN ('snapshot_seed','customer_strategy_limit_admin') AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")=="2")
    check("stack_exact_one_policy_no_START",sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='POLICY' AND actor='fixture-policy-owner'")=="1" and sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.customer_strategy_principal WHERE duty='START'")=="0")
    check("stack_exact_scoped_limit",sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.customer_strategy_limit WHERE tenant_id='fixture-tenant-a' AND max_open=1 AND max_day=1 AND set_by='fixture-policy-owner'")=="1")
    check("stack_approval_no_worker_connect",sql(m.ADMIN,"SELECT count(*) FROM pg_roles WHERE rolname IN ('customer_strategy_starter','customer_strategy_dispatcher','role_attempt_runtime','vault_writer') AND has_database_privilege(oid,'smarton','CONNECT')")=="0")
    check("stack_after_approval_same_catalog_guards",sql(m.ADMIN,"SELECT "+" AND ".join(profile.GUARDS))=="t" and sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
def cert(root,name,host):
    d=root/name;d.mkdir(mode=0o700)
    ca=d/"ca.pem";cakey=d/"ca.key";csr=d/"csr.pem";crt=d/"server.pem";key=d/"server.key"
    cmd("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+name,"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(cakey),"-out",str(ca))
    cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+host,"-keyout",str(key),"-out",str(csr))
    ext=d/"ext";ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+host+"\n")
    cmd("openssl","x509","-req","-days","1","-in",str(csr),"-CA",str(ca),"-CAkey",str(cakey),"-CAcreateserial","-extfile",str(ext),"-out",str(crt))
    return ca,crt,key
def write(p,data,mode=0o400,gid=0):
    p.write_bytes(data);os.chown(p,0,gid);p.chmod(mode)
def envfile(p,values):write(p,"".join(k+"="+v+"\n" for k,v in values.items()).encode())
def certificate_pin(p):
    return base64.b64encode(hashlib.sha256(x509.load_pem_x509_certificate(p.read_bytes()).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
def after(root,project,runtime_project,net,volume,env,opts,rid,ip,server,client,issue,creds,check):
    assert os.getenv("SMARTON_CURRENT115_NATIVE_STACK_FIXTURE_ONLY")=="yes"
    assert len(CUSTOMER_ROLES)==19
    optimized=os.getenv("SMARTON_CURRENT115_OPTIMIZED_ISSUER_FIXTURE_ONLY")=="yes"
    claim_review=os.getenv("SMARTON_CURRENT115_SIGNED_A01_CLAIM_FIXTURE_ONLY")=="yes"
    chain_review=os.getenv("SMARTON_CURRENT115_NATIVE_CHAIN_DISPOSABLE_ONLY")=="yes"
    if claim_review or chain_review:assert not (claim_review and chain_review) and optimized and os.getenv("SMARTON_CURRENT115_OPTIMIZED_FOCUSED_CUSTOMER_FIXTURE_ONLY")=="yes" and os.getenv("SMARTON_CURRENT115_RESTART_FIXTURE_ONLY")!="yes" and os.getenv("SMARTON_CURRENT115_BACKUP_FIXTURE_ONLY")!="yes"
    stack_spec=OPTIMIZED_STACK if optimized else STACK
    if optimized:
        from customer_current115_optimized_issuer_ci import SPECS,ADMIN,prepare_kind,disabled_pair,attest_active
        assert os.getenv("SMARTON_CURRENT115_BACKUP_FIXTURE_ONLY")!="yes"
    edge_spec=OPT_EDGE if optimized else EDGE
    stack=root/"native-stack";stack.mkdir(mode=0o700)
    pki=root/"native-pki";pki.mkdir(mode=0o700)
    identities={who:{"sub":str(uuid.uuid4()),"username":"fixture-"+who,"password":secrets.token_urlsafe(28)+"-Az1!","otp":secrets.token_hex(20)} for who in SUBJECTS}
    public_id=cert(pki,"public-identity",IDP);public_app=cert(pki,"public-customer",HOST)
    write(stack/"public-identity-ca.pem",public_id[0].read_bytes(),0o444)
    edge=stack/"identity-edge";edge.mkdir(mode=0o750);os.chown(edge,0,101)
    gateway=stack/"customer-https";gateway.mkdir(mode=0o750);os.chown(gateway,0,101)
    for d,pair,scope in ((edge,public_id,edge_spec/"activation-scope.txt"),(gateway,public_app,HTTPS/"activation-scope.txt")):
        for src,name in ((pair[1],"public.pem"),(pair[2],"public.key"),(scope,"activation-scope.txt")):write(d/name,src.read_bytes(),0o440,101)
    opt_configs={}
    base=json.loads((ROOT/"deploy/smarton/customer-idp/smarton-customers-realm.json").read_text())
    secret=secrets.token_urlsafe(32)
    consent_user={"sub":str(uuid.uuid4()),"username":"fixture-optimized-consent-denier","password":secrets.token_urlsafe(28)+"-Az1!","otp":secrets.token_hex(20)} if optimized else None
    def fixture_user(u):
        return {"id":u["sub"],"username":u["username"],"enabled":True,"emailVerified":True,"firstName":"Synthetic","lastName":"Customer","email":u["username"]+"@example.invalid","requiredActions":[],"credentials":[{"type":"password","value":u["password"],"temporary":False},{"type":"otp","userLabel":"Fixture authenticator","secretData":json.dumps({"value":u["otp"]}),"credentialData":json.dumps({"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})}]}
    for kind,alias,realm in (("customer","smarton-customer-idp",base),("consent","smarton-ga4-consent-idp",inactive_realm(base))):
        dbhost=SPECS[kind]["dbhost"] if optimized else alias+"-db"
        dbc=cert(pki,kind+"-identity-db",dbhost);ic=cert(pki,kind+"-issuer",IDP)
        dbdir=stack/(kind+"-identity-db");dbdir.mkdir(mode=0o755)
        iddir=stack/(kind+"-issuer");iddir.mkdir(mode=0o755)
        pw=secrets.token_hex(32)
        write(edge/(kind+"-ca.pem"),ic[0].read_bytes(),0o440,101)
        realm["enabled"]=True;realm["clients"][0].update(enabled=True,secret=secret if kind=="customer" else secrets.token_urlsafe(32));realm["users"]=[]
        if kind=="customer":realm["users"]=[fixture_user(u) for u in identities.values()]
        elif optimized:
            # Scratch-only decline ceremony, no signed review/action mapper or
            # collection consent. Production base remains independently disabled.
            realm["users"]=[fixture_user(consent_user)]
            realm["clientScopes"]=[{"name":"smarton_fixture_consent_denial","protocol":"openid-connect","description":"Fixture decline only","attributes":{"include.in.token.scope":"true","display.on.consent.screen":"true","consent.screen.text":"Disposable consent denial check; no collection authority"},"protocolMappers":[]}]
            realm["clients"][0]["optionalClientScopes"]=["smarton_fixture_consent_denial"]
        if optimized:
            opt_configs[kind]=prepare_kind(root=ROOT,stack=stack,kind=kind,dbdir=dbdir,iddir=iddir,dbc=dbc,ic=ic,realm=realm,pw=pw,write=write,envfile=envfile)
        else:
            write(dbdir/"password",pw.encode(),0o440,70)
            write(dbdir/"server.pem",dbc[1].read_bytes(),0o440,70);write(dbdir/"server.key",dbc[2].read_bytes(),0o440,70)
            write(dbdir/"pg_hba.conf",b"local all all trust\nhostssl smarton_identity smarton_identity 0.0.0.0/0 scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n",0o440,70)
            write(iddir/"db-ca.pem",dbc[0].read_bytes(),0o444)
            write(iddir/"issuer.pem",ic[1].read_bytes(),0o440);write(iddir/"issuer.key",ic[2].read_bytes(),0o440)
            write(iddir/"realm.json",json.dumps(realm).encode(),0o440)
            envfile(stack/(kind+"-issuer.env"),{"KC_DB":"postgres","KC_DB_URL":"jdbc:postgresql://"+alias+"-db:5432/smarton_identity?sslmode=verify-full&sslrootcert=/run/fixture/db-ca.pem","KC_DB_USERNAME":"smarton_identity","KC_DB_PASSWORD":pw})
    if optimized:
        disabled_pair(root=ROOT,cmd=cmd,check=check,configs=opt_configs,runtime_project=runtime_project)
    # Compose config initially sees an inert reader environment, replaced only
    # after actual native JWKS verified and synthetic bindings compiled.
    envfile(stack/"reader.env",{"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"0"})
    if optimized:
        cmd("docker","build","-q","-f",str(OPT_EDGE/"Dockerfile"),"-t","smarton-two-realm-edge-optimized:review",str(ROOT/"deploy/smarton"))
    else:
        cmd("docker","build","-q","-t","smarton-two-realm-edge:review",str(EDGE))
        cmd("docker","build","-q","-f",str(HTTPS/"Dockerfile.identity-edge"),"-t","smarton-two-realm-edge-stack:review",str(HTTPS))
    cmd("docker","build","-q","-t","smarton-stack-customer-https:review",str(HTTPS))
    check("stack_customer_https_cold_HOLD",subprocess.run(["docker","run","--rm","--network","none","smarton-stack-customer-https:review"],capture_output=True,timeout=20).returncode==78)
    baseenv={**env,**opts,"SMARTON_CURRENT115_STACK_ROOT":str(stack)}
    enabled={"SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE":"1","SMARTON_TWO_REALM_EDGE_APPROVAL_SHA256":hashlib.sha256((edge/"activation-scope.txt").read_bytes()).hexdigest(),"SMARTON_CUSTOMER_STACK_HTTPS_REVIEW_ENABLE":"1","SMARTON_CUSTOMER_STACK_HTTPS_APPROVAL_SHA256":hashlib.sha256((gateway/"activation-scope.txt").read_bytes()).hexdigest()}
    def dc(*a,enable=False):
        r=subprocess.run(["docker","compose","-p",runtime_project,"-f",str(RUNTIME),"-f",str(stack_spec),*a],env={**baseenv,**(enabled if enable else {})},capture_output=True,timeout=240)
        if r.returncode:
            print(json.dumps({"stack_compose_exit":r.returncode,"command":list(a[:2]),"health_dependency":b"dependency failed" in r.stderr,"mount":b"mount" in r.stderr,"network":b"network" in r.stderr}),flush=True)
            raise AssertionError("isolated stack Compose command")
        return r.stdout
    names=["stack-customer-identity-db","stack-consent-identity-db","stack-customer-issuer","stack-consent-issuer","stack-identity-edge","stack-reader","stack-customer-https"]
    def info(name):
        args=("ps","-a","-q",name) if optimized else ("ps","-q",name)
        i=dc("--profile","current115-native-stack-review",*args,enable=True).decode().strip()
        if optimized and not re.fullmatch(r"[a-f0-9]{12,64}",i):raise AssertionError("optimized_exact_service_container_missing")
        return json.loads(cmd("docker","inspect",i))[0]
    def ip_for(name,suffix):
        n=info(name)["NetworkSettings"]["Networks"]
        return next(x["IPAddress"] for k,x in n.items() if k.endswith(suffix))
    def curl(ip,hostname,ca,path):
        p=subprocess.run(["curl","--noproxy","*","--silent","--show-error","--max-time","10","--cacert",str(ca),"--resolve",hostname+":443:"+ip,"-w","\\n%{http_code}","https://"+hostname+path],capture_output=True,timeout=15)
        if p.returncode:return 0,b""
        b,s=p.stdout.rsplit(b"\n",1);return int(s),b
    def state(name):
        i=info(name);p=subprocess.run(["docker","logs",i["Id"]],capture_output=True,timeout=15);data=p.stdout+p.stderr
        return {"name":name,"running":i["State"]["Running"],"exit":i["State"]["ExitCode"],"hold":b"HOLD" in data,"error":b"ERROR" in data,"tls":b"SSL" in data,"db":b"JDBC" in data,"permission":b"Permission denied" in data,"nginx_emergency":b"[emerg]" in data,"upstream_dns":b"host not found in upstream" in data,"bind_failure":b"bind()" in data,"config_directive":b"directive" in data,"state_error":bool(i["State"].get("Error"))}
    try:
        cfg=json.loads(dc("--profile","*","config","--format","json"))
        check("stack_exact_eight_services_no_host_ports",set(cfg["services"])==set(names)|{"customer-business-runtime"} and all(not x.get("ports") for x in cfg["services"].values()))
        check("stack_all_service_profiles_explicit",all(x.get("profiles") for x in cfg["services"].values()))
        check("stack_no_worker_key_or_provider_service",not any("worker" in n or "key" in n or "broker" in n for n in cfg["services"]))
        check("stack_ingress_and_identity_default_gates_off",cfg["services"]["stack-customer-https"]["environment"]["SMARTON_CUSTOMER_STACK_HTTPS_REVIEW_ENABLE"]=="0" and cfg["services"]["stack-identity-edge"]["environment"]["SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE"]=="0")
        if optimized:
            check("optimized_compose_exact_fixed_issuer_images_no_command_override",all(cfg["services"]["stack-"+kind+"-issuer"]["image"]==SPECS[kind]["image"] and not cfg["services"]["stack-"+kind+"-issuer"].get("command") and not cfg["services"]["stack-"+kind+"-issuer"].get("entrypoint") for kind in ("customer","consent")) and set(cfg["services"]["stack-identity-edge"]["depends_on"])=={"stack-customer-issuer","stack-consent-issuer"} and set(cfg["services"]["stack-customer-https"]["depends_on"])=={"stack-reader"})
        dc("--profile","current115-native-stack-review","up","-d",*names[:5],enable=True)
        identity_ip=ip_for("stack-identity-edge","stack-identity-client")
        discovery="/realms/smarton-customers/.well-known/openid-configuration"
        consent_disc="/realms/smarton-ga4-consent/.well-known/openid-configuration"
        for _ in range(90):
            if curl(identity_ip,IDP,public_id[0],discovery)[0]==200 and curl(identity_ip,IDP,public_id[0],consent_disc)[0]==200:break
            if not all(info(n)["State"]["Running"] for n in names[:5]):print(json.dumps([state(n) for n in names[:5]]),flush=True);raise AssertionError("native stack identity startup")
            time.sleep(.5)
        else:raise AssertionError("native stack identity readiness")
        check("stack_both_native_branded_discovery",True)
        check("stack_master_admin_denied",curl(identity_ip,IDP,public_id[0],"/admin/")[0]==404)
        if optimized:
            def consent_edge_status(method,path,ctype):
                p=subprocess.run(["curl","--noproxy","*","--silent","--show-error","--max-time","8","--cacert",str(public_id[0]),"--resolve",IDP+":443:"+identity_ip,"-X",method,"-H","Content-Type: "+ctype,"-o","/dev/null","-w","%{http_code}","https://"+IDP+path],capture_output=True,timeout=12)
                return int(p.stdout) if p.returncode==0 and re.fullmatch(rb"[0-9]{3}",p.stdout) else 0
            action="/realms/smarton-ga4-consent/login-actions/consent?client_id="
            form="application/x-www-form-urlencoded"
            check("optimized_edge_consent_form_wrong_method_client_type_and_customer_path_denied",consent_edge_status("GET",action+"smarton-ga4-consent",form)==403 and consent_edge_status("POST",action+"smarton-customer-panel",form)==403 and consent_edge_status("POST",action+"smarton-ga4-consent","application/json")==415 and consent_edge_status("POST","/realms/smarton-customers/login-actions/consent?client_id=smarton-customer-panel",form)==404)
        dbids=[]
        for kind in ("customer","consent"):
            dbx=info("stack-"+kind+"-identity-db");issuer=info("stack-"+kind+"-issuer")
            q="SELECT (SELECT system_identifier::text FROM pg_control_system())||'|'||(SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE s.ssl AND a.usename='smarton_identity' AND a.client_addr IS NOT NULL)"
            if optimized:
                dbids.append(attest_active(cmd=cmd,check=check,kind=kind,cfg=opt_configs[kind],dbinfo=dbx,issuerinfo=issuer))
                check("stack_actual_"+kind+"_identity_db_tls",True)
            else:
                result=cmd("docker","exec","-u","postgres",dbx["Id"],"psql","-XAtw","-d","smarton_identity","-U","smarton_identity","-c",q).decode().strip().split("|")
                dbids.append(result[0]);check("stack_actual_"+kind+"_identity_db_tls",int(result[1])>0)
            check("stack_"+kind+"_identity_db_distinct_network",len(dbx["NetworkSettings"]["Networks"])==1 and len(issuer["NetworkSettings"]["Networks"])==2)
        check("stack_identity_db_clusters_disjoint",len(set(dbids))==2)
        issuer="https://"+IDP+"/realms/smarton-customers"
        code,jwks=curl(identity_ip,IDP,public_id[0],"/realms/smarton-customers/protocol/openid-connect/certs");assert code==200
        consent_jwks=None
        if optimized:
            code,consent_jwks=curl(identity_ip,IDP,public_id[0],"/realms/smarton-ga4-consent/protocol/openid-connect/certs");assert code==200
            check("optimized_native_customer_consent_signing_keysets_separate",{k["kid"] for k in json.loads(jwks)["keys"]}.isdisjoint({k["kid"] for k in json.loads(consent_jwks)["keys"]}))
        spec=importlib.util.spec_from_file_location("native_customer_policy",ROOT/"deploy/smarton/customer-idp/compile-policy.py");compiler=importlib.util.module_from_spec(spec);spec.loader.exec_module(compiler)
        enc=lambda x:json.dumps(x,separators=(",",":")).encode()
        bindings=enc({"schema":1,"bindings":[{"external_sub":identities[who]["sub"],"tenant":t,"subject":sub,"approved_enrollment_sha256":hashlib.sha256(("synthetic-native-stack:"+who).encode()).hexdigest()} for who,(t,sub) in SUBJECTS.items()]})
        keys=[k["kid"] for k in json.loads(jwks)["keys"] if k.get("use")=="sig" and k.get("alg")=="RS256"]
        review=enc({"schema":1,"issuer":issuer,"client_id":"smarton-customer-panel","provider_ref":"smarton-customer","mfa_acr":["2"],"jwks_sha256":compiler.digest(jwks),"bindings_sha256":compiler.digest(bindings),"vetted_kids":keys})
        policy=compiler.verified_policy(jwks,bindings,review,compiler.digest(review))
        check("stack_actual_jwks_three_independent_synthetic_bindings",len(policy["bindings"])==3 and set(policy["keys"])==set(keys))
        b64=lambda b:base64.b64encode(b).decode()
        reader={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1","SMARTON_ORIGIN":"https://"+HOST,"SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt","SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0","SMARTON_PROFILE_ENABLE":"1","SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1","SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1","SMARTON_A13_CUSTOMER_ENABLE":"1","SMARTON_A13_CUSTOMER_READ_AUTHORIZED":"1","SMARTON_GM_READINESS_ENABLE":"1","SMARTON_GM_READINESS_READ_AUTHORIZED":"1","SMARTON_GM_FINAL_STATUS_ENABLE":"1","SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED":"1","SMARTON_GM_CUSTOMER_DRAFT_ENABLE":"1","SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED":"1","SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED":"1","SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1","SMARTON_RAILWAY_DB_CA_B64":b64((server/"ca.pem").read_bytes()),"SMARTON_CUSTOMER_OIDC_POLICY_B64":b64(enc(policy)),"SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":b64(secret.encode()),"SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":b64(secrets.token_bytes(32)),"SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32))}
        for role in sorted(CUSTOMER_ROLES):
            c,k=issue(client,role);u=role.upper()
            reader["SMARTON_RAILWAY_DB_CLIENT_"+u+"_CERT_B64"]=b64(c.read_bytes());reader["SMARTON_RAILWAY_DB_CLIENT_"+u+"_KEY_B64"]=b64(k.read_bytes())
            reader["SMARTON_DB_"+u]="host="+DBHOST+" port=5432 dbname=smarton user="+role+" password="+creds["passwords"][role]+" sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem"
        check("stack_exact_reader_credentials_only",{k.removeprefix("SMARTON_DB_").lower() for k in reader if k.startswith("SMARTON_DB_")}==set(CUSTOMER_ROLES))
        check("stack_key_gateway_and_delivery_off","SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE" not in reader and reader["SMARTON_DELIVERY_AUTHORIZED"]=="0")
        envfile(stack/"reader.env",reader)
        dc("--profile","current115-native-stack-review","up","-d","stack-reader","stack-customer-https",enable=True)
        customer_ip=ip_for("stack-customer-https","stack-reader-ingress")
        for _ in range(100):
            if curl(customer_ip,HOST,public_app[0],"/ready")[0]==200:break
            if not all(info(n)["State"]["Running"] for n in names[-2:]):print(json.dumps([state(n) for n in names[-2:]]),flush=True);raise AssertionError("actual reader startup")
            time.sleep(.3)
        else:raise AssertionError("actual reader readiness")
        check("stack_actual_branded_reader_ready",True)
        check("stack_actual_unauthenticated_session",curl(customer_ip,HOST,public_app[0],"/v1/session/status")[0]==401)
        check("stack_actual_key_service_absent",curl(customer_ip,HOST,public_app[0],"/customer/keys/status")[0]==404)
        images=[info(n) for n in names]
        check("stack_actual_no_host_ports_all_services",all(not x["HostConfig"]["PortBindings"] for x in images))
        rd=info("stack-reader")
        check("stack_actual_reader_nonroot_readonly",(rd["Config"]["User"],rd["HostConfig"]["ReadonlyRootfs"],rd["HostConfig"]["CapDrop"])==("65534:65534",True,["ALL"]))
        check("stack_business_volume_unchanged",json.loads(cmd("docker","inspect",rid))[0]["State"]["Running"])
        check("stack_app_never_on_issuer_or_identity_DB_networks",len(rd["NetworkSettings"]["Networks"])==3 and all("issuer" not in n and "identity-db" not in n for n in rd["NetworkSettings"]["Networks"]))
        print(json.dumps({"actual_stack_before_browser":True,"native_identity_db_tls":2,"branded_realms":2,"reader_roles":19,"actual_private_reader_ready":True,"provider_calls":0,"public_ports":0},sort_keys=True),flush=True)
        browser={"customer_ip":customer_ip,"identity_ip":identity_ip,"pins":[certificate_pin(public_app[1]),certificate_pin(public_id[1])],"identities":{who:{k:u[k] for k in ("username","password","otp")} for who,u in identities.items()}}
        runner=os.environ["SUDO_USER"];uid=int(os.environ["SUDO_UID"]);gid=int(os.environ["SUDO_GID"])
        # Separate runner-readable directory; DB credentials and root mounts remain inaccessible.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="smarton-native-browser-") as bdir:
            bp=Path(bdir);os.chown(bp,uid,gid);bp.chmod(0o700)
            f=bp/"plan.json";f.write_bytes(enc(browser));os.chown(f,uid,gid);f.chmod(0o400)
            focused=optimized and os.getenv("SMARTON_CURRENT115_OPTIMIZED_FOCUSED_CUSTOMER_FIXTURE_ONLY")=="yes"
            p=subprocess.run(["sudo","-n","-u",runner,"env","GITHUB_ACTIONS=true","SMARTON_CURRENT115_STACK_BROWSER_FIXTURE_ONLY=yes","SMARTON_CURRENT115_BROWSER_PLAN="+str(f),"PLAYWRIGHT_BROWSERS_PATH="+os.environ["PLAYWRIGHT_BROWSERS_PATH"],*(["SMARTON_CURRENT115_OPTIMIZED_FOCUSED_CUSTOMER_FIXTURE_ONLY=yes"] if focused else []),sys.executable,"-B",str(ROOT/"tests/deploy/customer_current115_native_stack_browser_ci.py")],capture_output=True,timeout=300)
            lines=p.stderr.decode(errors="replace").splitlines()
            login_probes=[]
            for line in lines:
                if line.startswith("STACK_BROWSER_LOGIN_PROBE "):
                    try:
                        x=json.loads(line.removeprefix("STACK_BROWSER_LOGIN_PROBE "))
                        if set(x)=={"label","status","available"} and x["label"] in {"default_no_grant","own_tr","own_en","other_tenant","other_person"} and type(x["status"]) is int and (type(x["available"]) is bool or x["available"] is None):login_probes.append(x)
                    except (ValueError,TypeError):pass
            if login_probes:print(json.dumps({"initial_browser_readonly_login_probes":login_probes}),flush=True)
            if p.returncode:
                # Do not print URL, DOM, token, password, or runner trace.
                requests=[]
                for line in lines:
                    if line.startswith("STACK_BROWSER_REQUEST "):
                        try:
                            x=json.loads(line.removeprefix("STACK_BROWSER_REQUEST "))
                            if set(x)=={"label","status","bodyless","key_shape"} and x["label"] in {"default_no_grant","own_tr","other_tenant","other_person"} and type(x["status"]) is int and type(x["bodyless"]) is bool and type(x["key_shape"]) is bool:requests.append(x)
                        except (ValueError,TypeError):pass
                print(json.dumps({"requests":requests,"browser_exit":p.returncode,"assertion":next((v.split("AssertionError: ",1)[1] for v in reversed(lines) if v.startswith("AssertionError: ") and re.fullmatch(r"[A-Za-z0-9_]+",v.split("AssertionError: ",1)[1])),""),"timeout":any("TimeoutError" in s for s in lines),"sandbox_error":any("No usable sandbox" in s or "namespace" in s.lower() and "operation not permitted" in s.lower() for s in lines),"error_class":next((s.split(":",1)[0] for s in reversed(lines) if re.fullmatch(r"[A-Za-z0-9_.]+(?:Error|Exception):.*",s)),""),"last_check":next((s.removeprefix("STACK_BROWSER_CHECK ") for s in reversed(lines) if re.fullmatch(r"STACK_BROWSER_CHECK [A-Za-z0-9_]+",s)),""),"last_step":next((s.removeprefix("STACK_BROWSER_STEP ") for s in reversed(lines) if re.fullmatch(r"STACK_BROWSER_STEP [A-Za-z0-9_]+",s)),"")}),flush=True)
                raise AssertionError("actual native browser fixture rejected")
            b=json.loads(p.stdout);assert b["actual_native_customer_chromium"] and b["failed"]==0
            check("stack_actual_native_browser_all_checks",b["passed"]==13 and b.get("focused_optimized_source") is True if focused else b["passed"]>=30)
            print(json.dumps(b,sort_keys=True),flush=True)
        def consent_decline(label,private_ip):
            assert optimized and label in ("initial","restart")
            with tempfile.TemporaryDirectory(prefix="smarton-optimized-consent-browser-") as bdir:
                bp=Path(bdir);os.chown(bp,uid,gid);bp.chmod(0o700)
                f=bp/"plan.json";f.write_bytes(enc({"identity_ip":private_ip,"identity_pin":certificate_pin(public_id[1]),"user":{k:consent_user[k] for k in ("username","password","otp")},"label":label}));os.chown(f,uid,gid);f.chmod(0o400)
                p=subprocess.run(["sudo","-n","-u",runner,"env","GITHUB_ACTIONS=true","SMARTON_CURRENT115_OPTIMIZED_CONSENT_BROWSER_FIXTURE_ONLY=yes","SMARTON_CURRENT115_BROWSER_PLAN="+str(f),"PLAYWRIGHT_BROWSERS_PATH="+os.environ["PLAYWRIGHT_BROWSERS_PATH"],sys.executable,"-B",str(ROOT/"tests/deploy/customer_current115_native_optimized_consent_browser_ci.py")],capture_output=True,timeout=180)
                if p.returncode:
                    lines=p.stderr.decode(errors="replace").splitlines()
                    print(json.dumps({"optimized_consent_browser_exit":p.returncode,"label":label,"last_check":next((s.removeprefix("STACK_BROWSER_CHECK ") for s in reversed(lines) if re.fullmatch(r"STACK_BROWSER_CHECK [A-Za-z0-9_]+",s)),""),"assertion":next((s.split("AssertionError: ",1)[1] for s in reversed(lines) if s.startswith("AssertionError: ") and re.fullmatch(r"[A-Za-z0-9_]+",s.split("AssertionError: ",1)[1])),""),"timeout":any("TimeoutError" in s for s in lines)}),flush=True)
                    raise AssertionError("optimized_consent_browser_rejected")
                result=json.loads(p.stdout)
                check("optimized_"+label+"_native_consent_decline_all_checks",result["actual_optimized_native_consent_decline"] and result["label"]==label and result["passed"]==len(set(result["checks"]))==7 and result["failed"]==result["external"]==0 and result["collection_authorized"] is False)
                print(json.dumps(result,sort_keys=True),flush=True)
        if optimized and not (claim_review or chain_review):consent_decline("initial",identity_ip)
        if os.getenv("SMARTON_CURRENT115_RESTART_FIXTURE_ONLY")=="yes":
            from customer_current115_native_restart_ci import restart_stack
            customer_ip,identity_ip=restart_stack(cmd=cmd,check=check,dc=dc,info=info,ip_for=ip_for,curl=curl,names=names,rid=rid,public_id=public_id,public_app=public_app,identity_ip=identity_ip,customer_ip=customer_ip,dbids=dbids,jwks=jwks,business_volume=volume,identity_admin=ADMIN if optimized else "smarton_identity",identity_db_names=tuple(SPECS[k]["dbname"] for k in ("customer","consent")) if optimized else ("smarton_identity","smarton_identity"),consent_jwks=consent_jwks)
            browser.update(customer_ip=customer_ip,identity_ip=identity_ip)
            with tempfile.TemporaryDirectory(prefix="smarton-native-restart-browser-") as bdir:
                bp=Path(bdir);os.chown(bp,uid,gid);bp.chmod(0o700)
                f=bp/"plan.json";f.write_bytes(enc(browser));os.chown(f,uid,gid);f.chmod(0o400)
                p=subprocess.run(["sudo","-n","-u",runner,"env","GITHUB_ACTIONS=true","SMARTON_CURRENT115_RESTART_BROWSER_FIXTURE_ONLY=yes","SMARTON_CURRENT115_BROWSER_PLAN="+str(f),"PLAYWRIGHT_BROWSERS_PATH="+os.environ["PLAYWRIGHT_BROWSERS_PATH"],sys.executable,"-B",str(ROOT/"tests/deploy/customer_current115_native_restart_browser_ci.py")],capture_output=True,timeout=300)
                if p.returncode:
                    lines=p.stderr.decode(errors="replace").splitlines()
                    print(json.dumps({"restart_browser_exit":p.returncode,"last_check":next((s.removeprefix("STACK_BROWSER_CHECK ") for s in reversed(lines) if re.fullmatch(r"STACK_BROWSER_CHECK [A-Za-z0-9_]+",s)),""),"assertion":next((v.split("AssertionError: ",1)[1] for v in reversed(lines) if v.startswith("AssertionError: ") and re.fullmatch(r"[A-Za-z0-9_]+",v.split("AssertionError: ",1)[1])),""),"timeout":any("TimeoutError" in s for s in lines)}),flush=True)
                    raise AssertionError("actual native restart browser fixture rejected")
                restart_result=json.loads(p.stdout)
                check("stack_actual_native_restart_browser_all_checks",restart_result["actual_restart_native_browser"] and restart_result["passed"]==len(set(restart_result["checks"]))==24 and restart_result["failed"]==restart_result["provider_calls"]==0)
                print(json.dumps(restart_result,sort_keys=True),flush=True)
            if optimized:
                for kind in ("customer","consent"):
                    issuerinfo=info("stack-"+kind+"-issuer");cmdline=cmd("docker","exec",issuerinfo["Id"],"cat","/proc/1/cmdline")
                    check("optimized_restart_"+kind+"_actual_optimized_protected_issuer",b"start-dev" not in cmdline and b"--optimized" in cmdline and b"--import-realm" in cmdline and any(m["Destination"]==SPECS[kind]["mount"] and m["RW"] is False for m in issuerinfo["Mounts"]))
                consent_decline("restart",identity_ip)
        # No runtime admin connection was created. Socketless readonly audit
        # of exact same stopped scratch volume after browser, no role grants.
        keysha=b["request_key_sha256"];assert re.fullmatch(r"[0-9a-f]{64}",keysha)
        query="SELECT CASE WHEN (SELECT count(*)=1 FROM snapshot_v1.customer_strategy_request WHERE tenant_id='fixture-tenant-a' AND subject='fixture-person' AND encode(sha256(convert_to(request_key,'UTF8')),'hex')='"+keysha+"') AND (SELECT count(*)=1 FROM snapshot_v1.customer_strategy_request) AND (SELECT count(*)=0 FROM snapshot_v1.queue_job) AND (SELECT count(*)=0 FROM snapshot_v1.customer_api_vault) AND (SELECT count(*)=0 FROM snapshot_v1.role_attempt_grant) AND (SELECT count(*)=0 FROM snapshot_v1.production_dispatch) AND (SELECT count(*)=0 FROM snapshot_v1.production_usage_receipt) AND (SELECT count(*)=19 FROM pg_authid WHERE rolpassword IS NOT NULL) AND (SELECT count(*)=0 FROM pg_roles WHERE rolname IN ('snapshot_seed','customer_strategy_limit_admin','customer_strategy_starter','customer_strategy_dispatcher','role_attempt_runtime','vault_writer') AND has_database_privilege(oid,'smarton','CONNECT')) THEN 'STACK_AUDIT_OK' ELSE 'STACK_AUDIT_DENY' END AS stack_result;"
        if claim_review:
            from customer_current115_native_signed_a01_claim_ci import bridge
            bridge(root=root,cmd=cmd,check=check,info=info,names=names,rid=rid,volume=volume,runtime_project=runtime_project,server=server,client=client,issue=issue,creds=creds,request_sha=keysha)
        if chain_review:
            from customer_current115_native_prospective_manifest_ci import bridge as prospective_bridge
            prospective_bridge(root=root,cmd=cmd,check=check,info=info,names=names,rid=rid,volume=volume,runtime_project=runtime_project,server=server,client=client,issue=issue,creds=creds,request_sha=keysha)
        if os.getenv("SMARTON_CURRENT115_BACKUP_FIXTURE_ONLY")=="yes":
            from customer_current115_native_backup_restore_ci import backup_restore
            backup_restore(root=root,cmd=cmd,check=check,info=info,ip_for=ip_for,curl=curl,names=names,rid=rid,volume=volume,runtime_project=runtime_project,baseenv=baseenv,enabled=enabled,stack=stack,runtime_spec=RUNTIME,stack_spec=stack_spec,identity_ip=identity_ip,public_id=public_id,public_app=public_app,dbids=dbids,browser=browser,runner=runner,uid=uid,gid=gid,browser_script=ROOT/"tests/deploy/customer_current115_native_restart_browser_ci.py",query=query)
        dc("--profile","current115-native-stack-review","stop","stack-reader","stack-customer-https",enable=True)
        cmd("docker","stop",rid)
        out=cmd("docker","run","--rm","-i","--network","none","-v",volume+":/var/lib/postgresql/data","--entrypoint","/bin/sh","smarton-prospective115-runtime:review","-ec","su-exec postgres postgres --single -D /var/lib/postgresql/data/pgdata -c log_statement=none -c log_min_error_statement=panic smarton",data=(query+"\n").encode())
        check("stack_exact_same_catalog_one_customer_request_no_authority",b'stack_result = "STACK_AUDIT_OK"' in out)
        print(json.dumps({"actual_native_customer_stack":True,"actual_private_business_listener":True,"actual_separate_identity_db_clusters":2,"external_provider_calls":0,"production":False}),flush=True)
    finally:
        dc("--profile","current115-native-stack-review","--profile","prospective115-tls-review","down","-v","--remove-orphans",enable=True)
if __name__=="__main__":main(lambda *a:actual_runtime(*a,before_runtime=before,after_runtime=after))
