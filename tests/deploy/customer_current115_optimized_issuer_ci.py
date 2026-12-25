"""Exact optimized issuer package pair, scratch-only operator validation."""
import hashlib,json,os,re,secrets,subprocess,time
from pathlib import Path
from urllib.parse import urlencode
import psycopg
from internal.runtime.ga4_native_consent_profile import inactive_realm

PG_IMAGE="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
ADMIN="smarton_idp_ci_admin"
SPECS={
    "customer":{"package":"customer-idp","image":"smarton-customer-idp-optimized:review","mount":"/run/smarton-customer-idp","dbhost":"smarton-customer-idp-db.railway.internal","dbname":"smarton_customer_identity","prefix":"SMARTON_CUSTOMER_IDP","realm":"smarton-customers","client":"smarton-customer-panel","callback":"https://smarton.4you-tech.com/oidc/callback"},
    "consent":{"package":"ga4-consent-idp","image":"smarton-ga4-consent-idp-optimized:review","mount":"/run/smarton-ga4-consent-idp","dbhost":"smarton-ga4-consent-idp-db.railway.internal","dbname":"smarton_ga4_consent_identity","prefix":"SMARTON_GA4_CONSENT_IDP","realm":"smarton-ga4-consent","client":"smarton-ga4-consent","callback":"https://consent.smarton.4you-tech.com/ga4/callback"},
}
FILES=("activation-scope.txt","identity-db-password","identity-db-ca.pem","issuer-tls-cert.pem","issuer-tls-key.pem")
DB_COMMAND=["-c","listen_addresses=*","-c","ssl=on","-c","ssl_cert_file=/run/fixture/server.pem","-c","ssl_key_file=/run/fixture/server.key","-c","hba_file=/run/fixture/pg_hba.conf","-c","ident_file=/run/fixture/pg_ident.conf","-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0"]
def guard():
    assert os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_OPTIMIZED_ISSUER_FIXTURE_ONLY")=="yes"
def package_dir(root,spec):return root/"deploy/smarton"/spec["package"]
def prepare_kind(*,root,stack,kind,dbdir,iddir,dbc,ic,realm,pw,write,envfile):
    guard()
    spec=SPECS[kind]
    admin_pw=secrets.token_urlsafe(48)
    assert re.fullmatch(r"[A-Za-z0-9_-]{43,120}",pw) and pw!=admin_pw
    iddir.chmod(0o750);os.chown(iddir,0,0)
    assert stat_mode(iddir).startswith("0:0:750:")
    for name,data in (("admin-password",admin_pw.encode()),("identity-role-password",pw.encode()),("server.pem",dbc[1].read_bytes()),("server.key",dbc[2].read_bytes())):write(dbdir/name,data,0o440,70)
    # Only OS postgres -> dedicated local peer bootstrap operator. The
    # regular identity role owns its sole DB, no plaintext/remote superuser.
    hba="local all "+ADMIN+" peer map=smarton_idp_scratch\nlocal all all reject\nhostssl "+spec["dbname"]+" smarton_identity samenet scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"
    write(dbdir/"pg_hba.conf",hba.encode(),0o440,70)
    write(dbdir/"pg_ident.conf",("smarton_idp_scratch postgres "+ADMIN+"\n").encode(),0o440,70)
    sql="""DO $bootstrap$
DECLARE value text;
BEGIN
 value:=pg_read_file('/run/fixture/identity-role-password',0,121);
 IF value !~ '^[A-Za-z0-9_-]{43,120}$' THEN RAISE EXCEPTION 'fixture identity role password invalid'; END IF;
 EXECUTE format('CREATE ROLE smarton_identity LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD %L',value);
END;
$bootstrap$;
CREATE DATABASE """+spec["dbname"]+""" OWNER smarton_identity;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE """+spec["dbname"]+""" FROM PUBLIC;
GRANT CONNECT ON DATABASE """+spec["dbname"]+""" TO smarton_identity;
"""
    write(dbdir/"init.sql",sql.encode(),0o440,70)
    scope=(package_dir(root,spec)/"activation-scope.txt").read_bytes()
    for name,data in (("activation-scope.txt",scope),("identity-db-password",pw.encode()),("identity-db-ca.pem",dbc[0].read_bytes()),("issuer-tls-cert.pem",ic[1].read_bytes()),("issuer-tls-key.pem",ic[2].read_bytes())):write(iddir/name,data,0o440)
    # Separate scratch-only fixture realm override, never accepted in the
    # protected five-file operator directory and never copied into image.
    fixture=stack/(kind+"-fixture-realm.json")
    write(fixture,json.dumps(realm).encode(),0o440)
    digest=hashlib.sha256(scope).hexdigest()
    envfile(stack/(kind+"-issuer.env"),{spec["prefix"]+"_ENABLE":"1",spec["prefix"]+"_APPROVAL_SHA256":digest,spec["prefix"]+"_SECRET_SOURCE":"protected-mount"})
    return {"kind":kind,"scope":digest,"dbdir":dbdir,"iddir":iddir,"dbc":dbc,"ic":ic,"pw":pw,"admin_pw":admin_pw,"fixture":fixture}
def stat_mode(p):
    st=p.lstat();return str(st.st_uid)+":"+str(st.st_gid)+":"+format(st.st_mode&0o777,"o")+":"+str(st.st_nlink)
def inspect(cmd,n):return json.loads(cmd("docker","inspect",n))[0]
def check_mount_exact(config):
    return stat_mode(config["iddir"]).startswith("0:0:750:") and sorted(p.name for p in config["iddir"].iterdir())==sorted(FILES) and all(stat_mode(config["iddir"]/f)=="0:0:440:1" and not (config["iddir"]/f).is_symlink() for f in FILES)
def issuer_env(spec,cfg):
    return ["-e",spec["prefix"]+"_ENABLE=1","-e",spec["prefix"]+"_APPROVAL_SHA256="+cfg["scope"],"-e",spec["prefix"]+"_SECRET_SOURCE=protected-mount"]
def mount_arg(src,dst):
    return "type=bind,source="+str(src)+",target="+dst+",readonly"
def cold_checks(cmd,check,configs):
    for kind,spec in SPECS.items():
        cfg=configs[kind];other=configs["consent" if kind=="customer" else "customer"]
        assert check_mount_exact(cfg)
        def held(args):
            r=subprocess.run(["docker","run","--rm","--network","none",*args,spec["image"]],capture_output=True,timeout=30)
            return r.returncode==78 and b"identity startup HOLD" in r.stderr
        check("optimized_"+kind+"_default_off_and_missing_mount_HOLD",held([]) and held(issuer_env(spec,cfg)))
        mounted=["--mount",mount_arg(cfg["iddir"],spec["mount"])]
        wrong=["-e",spec["prefix"]+"_ENABLE=1","-e",spec["prefix"]+"_APPROVAL_SHA256="+"0"*64]
        check("optimized_"+kind+"_wrong_scope_root_and_ambient_HOLD",held([*wrong,*mounted]) and held(["--user","0:0",*issuer_env(spec,cfg),*mounted]) and held([*issuer_env(spec,cfg),"-e",spec["prefix"]+"_SCOPE_B64=AAAA",*mounted]))
        check("optimized_"+kind+"_cross_issuer_scope_HOLD",held([*issuer_env(spec,cfg),"--mount",mount_arg(other["iddir"],spec["mount"])]))
def db_flags(cmd,id,spec):
    sql="SELECT r.enabled||'|'||c.enabled FROM realm r JOIN client c ON c.realm_id=r.id WHERE r.name='"+spec["realm"]+"' AND c.client_id='"+spec["client"]+"'"
    # PostgreSQL boolean || text coerces to true/false; explicit ::text below.
    sql=sql.replace("r.enabled||'|'||c.enabled","r.enabled::text||'|'||c.enabled::text")
    p=subprocess.run(["docker","exec","-u","postgres",id,"psql","-XAtw","-d",spec["dbname"],"-U",ADMIN,"-c",sql],capture_output=True,timeout=10)
    return p.stdout.decode().strip() if p.returncode==0 else ""
def disabled_pair(*,root,cmd,check,configs,runtime_project):
    guard()
    # Verify static baked consent realm is exactly the existing compiler result.
    customer=json.loads((package_dir(root,SPECS["customer"])/"smarton-customers-realm.json").read_text())
    consent=json.loads((package_dir(root,SPECS["consent"])/"smarton-ga4-consent-realm.json").read_text())
    check("optimized_consent_baked_realm_exact_disabled_compiler",consent==inactive_realm(customer) and consent["enabled"] is False and consent["users"]==[] and consent["clients"][0]["enabled"] is False and "secret" not in consent["clients"][0])
    for kind,spec in SPECS.items():
        cmd("docker","build","-q","-t",spec["image"],str(package_dir(root,spec)))
        img=json.loads(cmd("docker","image","inspect",spec["image"]))[0]
        check("optimized_"+kind+"_exact_image_nonroot_entrypoint",img["Config"]["User"]=="1000:0" and img["Config"]["Entrypoint"]==["/opt/keycloak/"+spec["mount"].split("/")[-1]+"/entry.sh"])
    cold_checks(cmd,check,configs)
    token=secrets.token_hex(5);made=[];nets=[]
    try:
        for kind,spec in SPECS.items():
            cfg=configs[kind];net=runtime_project+"-disabled-"+kind+"-"+token
            db=net+"-db";issuer=net+"-idp"
            for n in (db,issuer):assert subprocess.run(["docker","inspect",n],capture_output=True,timeout=10).returncode!=0
            assert subprocess.run(["docker","network","inspect",net],capture_output=True,timeout=10).returncode!=0
            cmd("docker","network","create","--internal","--label","smarton.scratch.optimized="+token,net);nets.append(net)
            cmd("docker","run","-d","--name",db,"--label","smarton.scratch.optimized="+token,"--network",net,"--network-alias",spec["dbhost"],"-e","POSTGRES_USER="+ADMIN,"-e","POSTGRES_DB=postgres","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_PASSWORD_FILE=/run/fixture/admin-password","--mount",mount_arg(cfg["dbdir"],"/run/fixture"),"--mount",mount_arg(cfg["dbdir"]/"init.sql","/docker-entrypoint-initdb.d/00-smarton-identity.sql"),PG_IMAGE,*DB_COMMAND);made.append(db)
            cfg.update(disabled_net=net,disabled_db=db,disabled_issuer=issuer)
        from customer_current115_native_restart_ci import wait_for
        for kind,spec in SPECS.items():
            cfg=configs[kind];db=cfg["disabled_db"]
            def pg_ready():
                d=inspect(cmd,db)
                if not d["State"]["Running"]:raise AssertionError("optimized_disabled_identity_db_exit")
                p=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-d",spec["dbname"],"-U",ADMIN,"-c","SELECT 1"],capture_output=True,timeout=5)
                return p.returncode==0 and p.stdout.strip()==b"1"
            wait_for(pg_ready,"optimized_disabled_identity_db_ready",attempts=90)
            issuer=cfg["disabled_issuer"]
            cmd("docker","run","-d","--name",issuer,"--label","smarton.scratch.optimized="+token,"--network",cfg["disabled_net"],"--cap-drop","ALL","--security-opt","no-new-privileges",*issuer_env(spec,cfg),"--mount",mount_arg(cfg["iddir"],spec["mount"]),spec["image"]);made.append(issuer)
        for kind,spec in SPECS.items():
            cfg=configs[kind];db=cfg["disabled_db"];issuer=cfg["disabled_issuer"]
            def flags():
                if not inspect(cmd,issuer)["State"]["Running"]:raise AssertionError("optimized_disabled_issuer_exit")
                return db_flags(cmd,db,spec)=="false|false"
            wait_for(flags,"optimized_disabled_realm_client_flags",attempts=180)
            d=inspect(cmd,issuer);ip=d["NetworkSettings"]["Networks"][cfg["disabled_net"]]["IPAddress"]
            check("optimized_"+kind+"_actual_disabled_base_realm_client",db_flags(cmd,db,spec)=="false|false" and not d["HostConfig"]["PortBindings"] and d["Config"]["User"]=="1000:0")
            query=urlencode({"client_id":spec["client"],"redirect_uri":spec["callback"],"response_type":"code","scope":"openid","code_challenge":"A"*43,"code_challenge_method":"S256"})
            url="https://identity.smarton.4you-tech.com:8443/realms/"+spec["realm"]+"/protocol/openid-connect/auth?"+query
            def denied():
                r=subprocess.run(["curl","--noproxy","*","--silent","--show-error","--max-time","8","--cacert",str(cfg["ic"][0]),"--resolve","identity.smarton.4you-tech.com:8443:"+ip,"-H","Host: identity.smarton.4you-tech.com","-D","-","-w","\n%{http_code}",url],capture_output=True,timeout=10)
                if r.returncode:return False
                body,status=r.stdout.rsplit(b"\n",1)
                if status in (b"000",b"502",b"503"):return False
                return status in (b"400",b"401",b"403",b"404") and b'name="password"' not in body.lower() and not re.search(rb"(?im)^location:.*[?&]code=",body)
            wait_for(denied,"optimized_disabled_native_auth_denied",attempts=30)
            check("optimized_"+kind+"_disabled_native_auth_denied_no_code",True)
        print(json.dumps({"actual_optimized_disabled_issuer_pair":True,"separate_identity_databases":2,"external":0,"production":False}),flush=True)
    finally:
        for n in reversed(made):
            d=inspect(cmd,n);assert d["Config"]["Labels"]["smarton.scratch.optimized"]==token
            cmd("docker","rm","-f","-v",n)
        for n in reversed(nets):
            d=json.loads(cmd("docker","network","inspect",n))[0];assert d["Labels"]["smarton.scratch.optimized"]==token
            cmd("docker","network","rm",n)
def attest_active(*,cmd,check,kind,cfg,dbinfo,issuerinfo):
    guard()
    spec=SPECS[kind]
    db= dbinfo["Id"]; issuer=issuerinfo["Id"]
    def sql(q):return cmd("docker","exec","-u","postgres",db,"psql","-XAtw","-U",ADMIN,"-d",spec["dbname"],"-c",q).decode().strip()
    row=sql("SELECT (SELECT system_identifier::text FROM pg_control_system())||'|'||(SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE s.ssl AND a.usename='smarton_identity' AND a.client_addr IS NOT NULL)").split("|")
    check("optimized_"+kind+"_actual_active_native_realm_client_TLS",db_flags(cmd,db,spec)=="true|true" and len(row)==2 and int(row[1])>0)
    check("optimized_"+kind+"_identity_DB_role_nonadmin_exact_owner",sql("SELECT count(*)=1 FROM pg_authid WHERE rolname='smarton_identity' AND rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls AND rolpassword LIKE 'SCRAM-SHA-256%' AND oid=(SELECT datdba FROM pg_database WHERE datname=current_database())")=="t")
    check("optimized_"+kind+"_identity_DB_exact_peer_and_scram_HBA",sql("SELECT count(*)=5 AND count(*) FILTER(WHERE error IS NOT NULL OR auth_method='trust')=0 AND count(*) FILTER(WHERE type='local' AND user_name=ARRAY['"+ADMIN+"'] AND auth_method='peer')=1 AND count(*) FILTER(WHERE type='hostssl' AND database=ARRAY['"+spec["dbname"]+"'] AND user_name=ARRAY['smarton_identity'] AND address='samenet' AND auth_method='scram-sha-256')=1 AND count(*) FILTER(WHERE auth_method='reject')=3 FROM pg_hba_file_rules")=="t")
    check("optimized_"+kind+"_actual_protected_mount_and_no_ambient_DB_secret",issuerinfo["Config"]["User"]=="1000:0" and issuerinfo["Config"]["Entrypoint"]==["/opt/keycloak/"+spec["mount"].split("/")[-1]+"/entry.sh"] and check_mount_exact(cfg) and not any(x.startswith("KC_DB_PASSWORD=") or "_B64=" in x for x in issuerinfo["Config"]["Env"]) and any(m["Destination"]==spec["mount"] and m["Type"]=="bind" and m["RW"] is False for m in issuerinfo["Mounts"]))
    cmdline=cmd("docker","exec",issuer,"cat","/proc/1/cmdline")
    check("optimized_"+kind+"_actual_optimized_no_start_dev",b"start-dev" not in cmdline and b"--optimized" in cmdline and b"--import-realm" in cmdline)
    for f in FILES:
        assert cmd("docker","exec",issuer,"stat","-c","%u:%g:%a:%h",spec["mount"]+"/"+f).decode().strip()=="0:0:440:1"
    check("optimized_"+kind+"_actual_five_protected_files",True)
    assert len(dbinfo["NetworkSettings"]["Networks"])==1
    ip=next(iter(dbinfo["NetworkSettings"]["Networks"].values()))["IPAddress"]
    args={"host":spec["dbhost"],"hostaddr":ip,"port":5432,"dbname":spec["dbname"],"user":"smarton_identity","password":cfg["pw"],"connect_timeout":3,"sslmode":"verify-full","sslrootcert":str(cfg["dbc"][0])}
    with psycopg.connect(**args) as c:
        valid=c.execute("SELECT current_database(),current_user,ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()
    check("optimized_"+kind+"_identity_DB_actual_verified_hostname_scram_TLS",valid==(spec["dbname"],"smarton_identity",True))
    def deny(**kw):
        try:
            with psycopg.connect(**{**args,**kw}):pass
        except psycopg.Error:return True
        return False
    check("optimized_"+kind+"_identity_DB_wrong_host_CA_password_plaintext_denied",deny(host="wrong.invalid") and deny(sslrootcert=str(cfg["ic"][0])) and deny(password="wrong") and deny(sslmode="disable"))
    check("optimized_"+kind+"_identity_DB_remote_admin_and_other_DB_denied",deny(user=ADMIN,password=cfg["admin_pw"]) and deny(dbname="postgres"))
    return row[0]
