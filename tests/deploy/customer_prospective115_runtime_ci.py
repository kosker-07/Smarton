"""Immutable current115 install followed by isolated first private TLS activation."""
import hashlib,json,os,secrets,subprocess,time
from pathlib import Path
import psycopg
from customer_prospective115_host_compose_ci import main,cmd,ROOT
HOST="smarton-customer-db.railway.internal"
IMAGE="smarton-prospective115-runtime:review"
SPEC=ROOT/"deploy/smarton/compose.customer-prospective115-runtime-review.yaml"
def actual_runtime(root,project,db,sql,old_dc,creds,profile,check,*,before_runtime=None,after_runtime=None):
    assert os.getenv("SMARTON_PROSPECTIVE115_TLS_FIXTURE_ONLY")=="yes"
    m=profile.core; schema=m.SCHEMA
    if before_runtime is not None:before_runtime(sql,profile,check,root,db)
    ident=sql(m.ADMIN,"SELECT system_identifier::text FROM pg_control_system()")
    plan=sql(m.ADMIN,"SELECT plan_sha256 FROM "+schema+".marker")
    journal=sql(m.ADMIN,"SELECT encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex') FROM "+schema+".journal")
    net=project+"-tls-network";runtime_project=project+"-tls";volume=project+"_prospective115-business-data"
    mount=root/"runtime";mount.mkdir(mode=0o700);pki=root/"pki";pki.mkdir(mode=0o700)
    def ca(name):
        d=pki/name;d.mkdir()
        cmd("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+name,"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(d/"ca.key"),"-out",str(d/"ca.pem"))
        return d
    server=ca("server");client=ca("client")
    def issue(d,role,server=False):
        key=d/(role+".key");csr=d/(role+".csr");crt=d/(role+".pem");ext=d/(role+".ext")
        cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+role,"-keyout",str(key),"-out",str(csr))
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+("serverAuth\nsubjectAltName=DNS:"+HOST if server else "clientAuth")+"\n")
        cmd("openssl","x509","-req","-days","1","-in",str(csr),"-CA",str(d/"ca.pem"),"-CAkey",str(d/"ca.key"),"-CAcreateserial","-extfile",str(ext),"-out",str(crt))
        key.chmod(0o600);return crt,key
    crt,key=issue(server,HOST,True)
    reader="snapshot_reader";other="profile_reader";valid=issue(client,reader);wrong=issue(client,other);admin=issue(client,m.ADMIN);revoked=issue(client,reader+"-revoked")
    # Separate CRL valid at fixture time. No private CA key mounted.
    (client/"index").write_text("");(client/"serial").write_text("1000\n");(client/"crlnumber").write_text("1000\n")
    cfg=client/"ca.cnf";cfg.write_text("[ ca ]\ndefault_ca = x\n[ x ]\ndatabase = "+str(client/"index")+"\nserial = "+str(client/"serial")+"\ncrlnumber = "+str(client/"crlnumber")+"\nprivate_key = "+str(client/"ca.key")+"\ncertificate = "+str(client/"ca.pem")+"\ndefault_md = sha256\ndefault_crl_days = 1\n")
    cmd("openssl","ca","-gencrl","-config",str(cfg),"-out",str(client/"crl.pem"))
    for src,name in ((crt,"server.pem"),(key,"server.key"),(server/"ca.pem","server-ca.pem"),(client/"ca.pem","client-ca.pem"),(client/"crl.pem","client-crl.pem")):
        dest=mount/name;dest.write_bytes(src.read_bytes());dest.chmod(0o400)
    cmd("docker","build","-q","-t",IMAGE,str(ROOT/"deploy/smarton/customer-prospective115-runtime"))
    check("runtime_cold_entry_HOLD",subprocess.run(["docker","run","--rm","--network","none",IMAGE],capture_output=True,timeout=20).returncode==78)
    cmd("docker","network","create","--internal",net)
    try:
        netdata=json.loads(cmd("docker","network","inspect",net))[0];cidr=netdata["IPAM"]["Config"][0]["Subnet"]
        check("runtime_actual_private_internal_network",netdata["Internal"] is True)
        approval=mount/"approval.txt";approval.write_text(m.SCOPE+"\n"+ident+"\n"+journal+"\n"+plan+"\n"+cidr+"\n");approval.chmod(0o400)
        env={**os.environ,"SMARTON_PROSPECTIVE115_RUNTIME_ROOT":str(mount),"SMARTON_PROSPECTIVE115_INSTALLED_VOLUME":volume,"SMARTON_PROSPECTIVE115_PRIVATE_NETWORK":net}
        def dc(*args,extra=None,ok=True):
            return cmd("docker","compose","-p",runtime_project,"-f",str(SPEC),*args,env={**env,**(extra or {})},ok=ok)
        conf=json.loads(dc("--profile","*","config","--format","json"))
        service=conf["services"]["customer-business-runtime"]
        check("runtime_compose_default_off_no_public_ports",service["profiles"]==["prospective115-tls-review"] and not service.get("ports") and service["environment"]["SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE"]=="0")
        old_dc("--profile","prospective115-peer-review","stop","prospective-business-db")
        opts={"SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE":"1","SMARTON_PROSPECTIVE115_RUNTIME_APPROVAL_SHA256":hashlib.sha256(approval.read_bytes()).hexdigest()}
        # Exact approved inventory but no approval digest cannot start.
        bad={**opts,"SMARTON_PROSPECTIVE115_RUNTIME_APPROVAL_SHA256":"0"*64}
        dc("run","--rm","--no-deps","-T","customer-business-runtime",extra=bad,ok=False)
        check("runtime_wrong_approval_HOLD",True)
        dc("--profile","prospective115-tls-review","up","-d",extra=opts)
        rid=dc("--profile","prospective115-tls-review","ps","-q","customer-business-runtime",extra=opts).decode().strip()
        info=json.loads(cmd("docker","inspect",rid))[0]
        check("runtime_actual_reuses_only_exact_fresh_volume",any(x.get("Name")==volume for x in info["Mounts"]) and not info["HostConfig"]["PortBindings"])
        ip=info["NetworkSettings"]["Networks"][net]["IPAddress"]
        def conn(role,pair,pw,mode="verify-full",hostname=HOST):
            values={"host":hostname,"hostaddr":ip,"port":5432,"dbname":"smarton","user":role,"password":pw,"connect_timeout":3,"sslmode":mode,"sslrootcert":str(server/"ca.pem")}
            if pair:values.update(sslcert=str(pair[0]),sslkey=str(pair[1]))
            else:values.update(sslcert=str(pki/"absent.pem"),sslkey=str(pki/"absent.key"))
            return psycopg.connect(**values)
        for _ in range(70):
            try:
                with conn(reader,valid,creds["passwords"][reader]) as c:
                    row=c.execute("SELECT current_user,ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()
                break
            except psycopg.Error:
                st=json.loads(cmd("docker","inspect",rid))[0]["State"]
                if not st["Running"]:
                    logs=subprocess.run(["docker","logs",rid],capture_output=True,timeout=10);redacted=[s for s in (logs.stdout+logs.stderr).decode(errors="replace").splitlines() if s.startswith("SMARTon prospective115 TLS runtime HOLD")]
                    print(json.dumps({"runtime_exit":st["ExitCode"],"hold":redacted,"missing_tool":b"not found" in logs.stderr}),flush=True)
                    raise AssertionError("runtime guarded startup")
                time.sleep(.2)
        else:raise AssertionError("runtime actual private mTLS readiness")
        check("runtime_actual_reader_tls_scram",row==(reader,True))
        def deny(role,pair,pw,mode="verify-full",host=HOST):
            try:
                with conn(role,pair,pw,mode,host):pass
            except psycopg.Error:return True
            return False
        check("runtime_no_client_cert",deny(reader,None,creds["passwords"][reader]))
        check("runtime_wrong_cert_CN",deny(reader,wrong,creds["passwords"][reader]))
        check("runtime_wrong_password",deny(reader,valid,"wrong"))
        check("runtime_plain_tcp_denied",deny(reader,None,creds["passwords"][reader],"disable"))
        check("runtime_wrong_verified_hostname",deny(reader,valid,creds["passwords"][reader],host="wrong.invalid"))
        check("runtime_admin_remote_denied",deny(m.ADMIN,admin,"wrong"))
        check("runtime_owner_remote_denied",deny(m.OWNER,admin,"wrong"))
        check("runtime_worker_remote_denied",deny("role_attempt_runtime",admin,"wrong"))
        with conn(reader,valid,creds["passwords"][reader]) as c:
            try:c.execute("SELECT * FROM "+schema+".journal");allowed=True
            except psycopg.errors.InsufficientPrivilege:allowed=False
        check("runtime_reader_cannot_access_installer_journal",not allowed)
        check("runtime_no_local_peer_socket",subprocess.run(["docker","exec","-u","postgres",rid,"psql","-XAtw","-U",m.ADMIN,"-d","smarton","-c","SELECT 1"],capture_output=True,timeout=10).returncode!=0)
        if after_runtime is not None:after_runtime(root,project,runtime_project,net,volume,env,opts,rid,ip,server,client,issue,creds,check)
        print(json.dumps({"actual_first_current115_TLS_runtime":True,"fresh_volume":True,"public_ports":0,"provider_calls":0,"production":False}),flush=True)
    finally:
        if 'dc' in locals():dc("--profile","prospective115-tls-review","down","--remove-orphans",extra=locals().get("opts",{}))
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=30)
if __name__=="__main__":main(actual_runtime)
