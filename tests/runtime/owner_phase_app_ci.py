#!/usr/bin/env python3
"""Dedicated Docker CI, no provider or production secrets. Requires prebuilt candidate images."""
import base64,hashlib,json,os,pathlib,secrets,subprocess,sys,tempfile,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
STAGE="start"
DIAG="assertion"
# Only allowlisted categories, never the actual subprocess diagnostics.
def diagnostic(data):
    data=data.lower()
    categories=(("entry-rejected",b"smarton private mtls postgresql configuration rejected"),("operator-rejected",b"smarton railway operator rejected"),("hba-rejected",b"pg_hba.conf rejects connection"),("hba-no-entry",b"no pg_hba.conf entry"),("password-rejected",b"password authentication failed"),("certificate-identity",b"certificate authentication failed"),("certificate-user-mismatch",b"certificate common name"),("certificate-required",b"valid client certificate"),("certificate-revoked",b"certificate revoked"),("certificate-ca",b"unknown ca"),("certificate-verify",b"certificate verify failed"),("certificate-bad",b"bad certificate"),("tls-key-permissions",b"private key file"),("ssl-initialization",b"could not load server certificate"),("hba-load",b"could not load pg_hba.conf"),("database-startup",b"database system is starting up"),("connection-refused",b"connection refused"),("dns",b"could not translate host name"),("role-missing",b"role does not exist"),("local-password-missing",b"no password supplied"),("pgdata-permissions",b"invalid permissions"),("docker-failure",b"error response from daemon"))
    return next((label for label,needle in categories if needle in data),"unclassified")
def failed(diag):
    global DIAG
    DIAG=diag
    raise RuntimeError("assertion failed")
def ensure(ok):
    if not ok: raise RuntimeError("assertion failed")
def call(*args,timeout=180,ok=True,input=None):
    r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,input=input)
    if (r.returncode==0)!=ok:failed("subprocess-"+diagnostic(r.stdout+r.stderr))
    return r.stdout
def write(p,name,s,mode=0o600):
    f=p/name; f.write_text(s); f.chmod(mode); return f
def b64(p): return base64.b64encode(p.read_bytes()).decode()
def main():
    global STAGE
    ensure(os.environ.get("SMARTON_RAILWAY_CONTAINER_FIXTURE")=="yes" and os.environ.get("GITHUB_ACTIONS")=="true")
    source=Path(sys.argv[1]); sys.path.insert(0,str(source/"deploy/smarton")); from roles import CANONICAL,OWNER
    import importlib.util
    spec=importlib.util.spec_from_file_location("canonical_migration",source/"internal/db/migration_authority.py");migration=importlib.util.module_from_spec(spec);spec.loader.exec_module(migration)
    pg_image=sys.argv[2]; operator_image=sys.argv[3]; app_image=sys.argv[4];deny_image=sys.argv[5]
    runtime_roles=("snapshot_reader","queue_runtime","queue_reviewer","session_resolver","session_issuer","session_revoker","connector_reader","connector_audit")
    test_image="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
    for img in (pg_image,operator_image,test_image,app_image,deny_image): call("docker","image","inspect",img)
    suffix=secrets.token_hex(6); net="smarton-mtls-"+suffix; vol=net+"-data"; freshvol=net+"-fresh"; db=net+"-db"; c1=net+"-c1"; c2=net+"-c2"; app=net+"-app"
    try:
      with tempfile.TemporaryDirectory(prefix="smarton-mtls-fixture-") as td:
        p=Path(td); p.chmod(0o700)
        STAGE="ephemeral PKI"
        for ca in ("server","client","wrong"):
            STAGE="ephemeral CA "+ca
            call("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj",f"/CN={ca} ephemeral CI root","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(p/(ca+"-ca.key")),"-out",str(p/(ca+"-ca.pem")))
        # client CA issuer database plus signed nonexpired CRL.
        (p/"newcerts").mkdir();write(p,"index","");write(p,"serial","1000\n");write(p,"crlnumber","1000\n")
        conf=write(p,"ca.conf",f"""[ca]
default_ca=ca_default
[ca_default]
database={p}/index
new_certs_dir={p}/newcerts
certificate={p}/client-ca.pem
private_key={p}/client-ca.key
serial={p}/serial
crlnumber={p}/crlnumber
default_md=sha256
default_days=2
default_crl_days=1
policy=policy
unique_subject=no
[policy]
commonName=supplied
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
""")
        def cert(name,cn,issuer,server=False):
            global STAGE
            STAGE="ephemeral leaf "+name+" key/CSR"
            ensure(not (p/(name+".key")).exists())
            call("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+cn,"-keyout",str(p/(name+".key")),"-out",str(p/(name+".csr")))
            STAGE="ephemeral leaf "+name+" sign"
            if issuer=="client":call("openssl","ca","-batch","-config",str(conf),"-extensions","client","-in",str(p/(name+".csr")),"-out",str(p/(name+".raw")))
            else:
                ext=write(p,name+".ext","basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+("serverAuth" if server else "clientAuth")+"\n"+("subjectAltName=DNS:smarton-db.railway.internal\n" if server else ""))
                call("openssl","x509","-req","-in",str(p/(name+".csr")),"-CA",str(p/(issuer+"-ca.pem")),"-CAkey",str(p/(issuer+"-ca.key")),"-CAcreateserial","-days","2","-extfile",str(ext),"-out",str(p/(name+".raw")))
            STAGE="ephemeral leaf "+name+" normalize"
            call("openssl","x509","-in",str(p/(name+".raw")),"-out",str(p/(name+".crt")))
        cert("server","smarton-db.railway.internal","server",True)
        for role in ("smarton_admin",OWNER,*runtime_roles,"oidc_challenge_runtime","browser_session_runtime","owner_password_runtime"): cert(role,role,"client")
        cert("wrong-cn","not_a_role","client"); cert("wrong-ca-leaf","snapshot_reader","wrong");cert("revoked","snapshot_reader","client")
        STAGE="ephemeral CRL revoke fixture leaf"
        call("openssl","ca","-batch","-config",str(conf),"-revoke",str(p/"revoked.crt"))
        STAGE="ephemeral CRL sign"
        call("openssl","ca","-batch","-config",str(conf),"-gencrl","-out",str(p/"client-crl.pem"))
        STAGE="ephemeral wrong issuer proof"
        call("openssl","verify","-CAfile",str(p/"wrong-ca.pem"),str(p/"wrong-ca-leaf.crt"))
        call("openssl","verify","-CAfile",str(p/"client-ca.pem"),str(p/"wrong-ca-leaf.crt"),ok=False)
        passwords={r:secrets.token_hex(24) for r in ("smarton_admin",OWNER,*CANONICAL)}
        write(p,"passfile","".join(f"*:5432:smarton:{r}:{v}\n" for r,v in passwords.items()))
        write(p,"wrong-passfile","*:5432:smarton:snapshot_reader:"+secrets.token_hex(24)+"\n")
        # Test-only client mounts cannot read issuer keys, admin password file,
        # or operator environment. Only generated cert/key and test passfile.
        clients=p/"clients";clients.mkdir(mode=0o700)
        for name in ("server-ca.pem","wrong-ca.pem","passfile","wrong-passfile",*tuple(n+e for n in ("smarton_admin",OWNER,"snapshot_reader","queue_runtime","oidc_challenge_runtime","owner_password_runtime","wrong-cn","wrong-ca-leaf","revoked") for e in (".crt",".key"))):
            f=clients/name;f.write_bytes((p/name).read_bytes());f.chmod(0o600)
        STAGE="isolated network, volume, two clients"
        call("docker","network","create","--internal",net);call("docker","volume","create",vol);call("docker","volume","create",freshvol)
        for c in (c1,c2):call("docker","run","--pull=never","-d","--name",c,"--network",net,"-v",str(clients)+":/fixtures:ro","--entrypoint","sleep",test_image,"infinity")
        def start(phase,extra=None,ok=True,volume=None,residue=False):
            env={"SMARTON_RAILWAY_PG_ENABLE":"1","SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED":"1","SMARTON_RAILWAY_PG_PHASE":phase,"SMARTON_RAILWAY_DB_HOST":"smarton-db.railway.internal","SMARTON_RAILWAY_DB_SERVER_CA_B64":b64(p/"server-ca.pem"),"SMARTON_RAILWAY_DB_SERVER_CERT_B64":b64(p/"server.crt"),"SMARTON_RAILWAY_DB_SERVER_KEY_B64":b64(p/"server.key"),"SMARTON_RAILWAY_DB_CLIENT_CA_B64":b64(p/"client-ca.pem"),"SMARTON_RAILWAY_DB_CLIENT_CRL_B64":b64(p/"client-crl.pem")}
            if phase=="bootstrap":env["SMARTON_RAILWAY_DB_ADMIN_PASSWORD"]=passwords["smarton_admin"]
            env.update(extra or {});f=write(p,"server.env","".join(k+"="+v+"\n" for k,v in env.items()))
            try:
                args=["docker","run","--pull=never","-d","--name",db,"--network",net,"--network-alias","smarton-db.railway.internal","-v",(volume or vol)+":/var/lib/postgresql/data","--env-file",str(f)]
                if residue:args+=["--entrypoint","/bin/sh",pg_image,"-c","install -d -m 0711 /run/smarton-mtls; : > /run/smarton-mtls/admin-password; exec /bin/sh /deployment/railway-pg-mtls-entry.sh"]
                else:args.append(pg_image)
                call(*args)
                for _ in range(100 if ok else 20):
                    status=call("docker","inspect","-f","{{.State.Status}}",db).decode().strip()
                    if status=="exited":
                        log=subprocess.run(["docker","logs",db],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
                        if ok:failed("unexpected-exit-"+diagnostic(log.stderr+log.stdout))
                        if call("docker","inspect","-f","{{.State.ExitCode}}",db).strip()!=b"1":failed("unexpected-rejection-exit-code")
                        if b"SMARTon private mTLS PostgreSQL configuration rejected" not in log.stderr+log.stdout:failed("wrong-rejection-"+diagnostic(log.stderr+log.stdout))
                        return
                    r=subprocess.run(["docker","exec",db,"pg_isready","-h","127.0.0.1","-U","smarton_admin"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    if r.returncode==0:
                        if not ok:failed("unexpected-pg-ready")
                        proof="""set -eu; test "$(cat /proc/1/comm)" = postgres; n=0; while IFS= read -r -d '' item; do name=${item%%=*}; case "$name" in POSTGRES_PASSWORD|POSTGRES_PASSWORD_FILE|PGPASSWORD|SMARTON_RAILWAY_DB_*_KEY_B64|SMARTON_RAILWAY_DB_ADMIN_PASSWORD|SMARTON_RAILWAY_PG_DENY_ONLY|SMARTON_RAILWAY_PG_HBA_B64|SMARTON_RAILWAY_PG_HBA_SHA256) exit 1;; esac; n=$((n+1)); done < /proc/1/environ; test "$n" -gt 0"""
                        call("docker","exec","--user","postgres",db,"/bin/sh","-c",proof,timeout=10)
                        return
                    time.sleep(1)
                log=subprocess.run(["docker","logs",db],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
                failed("readiness-timeout-"+diagnostic(log.stderr+log.stdout))
            finally:f.unlink(missing_ok=True)
        def stop():call("docker","rm","-f",db)
        def query(c,role,certname=None,pw="passfile",sslmode="verify-full",ca="server-ca.pem",host="smarton-db.railway.internal",ok=True,reason=None,cn_mismatch=False,sql="SELECT current_user,session_user,inet_client_addr(),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid());"):
            args=["docker","exec","-e","PGPASSFILE=/fixtures/"+pw,c,"psql","-XAtw","-v","ON_ERROR_STOP=1"]
            d=f"host={host} port=5432 dbname=smarton user={role} sslmode={sslmode} sslrootcert=/fixtures/{ca} connect_timeout=3"
            if certname is not None:d+=f" sslcert=/fixtures/{certname}.crt sslkey=/fixtures/{certname}.key"
            # PostgreSQL SCRAM + verify-full reports client CN mismatch as generic
            # password auth failure. Independently require a NEW exact server
            # mismatch diagnostic (never reveal actual server log contents).
            def mismatch_count():
                l=subprocess.run(["docker","logs",db],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
                ensure(l.returncode==0)
                needle=f'certificate validation (clientcert=verify-full) failed for user "{role}": CN mismatch'.encode()
                return (l.stdout+l.stderr).count(needle)
            previous=mismatch_count() if cn_mismatch else 0
            r=subprocess.run([*args,d,"-c",sql],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
            if cn_mismatch:
                ensure(not ok and r.returncode!=0 and b"password authentication failed" in r.stderr.lower())
                if mismatch_count()<=previous:failed("missing-new-server-cn-mismatch")
            if (r.returncode==0)!=ok:failed(("unexpected-success" if r.returncode==0 else "query-failed-"+diagnostic(r.stderr)))
            if not ok and (reason is None or not any(x.lower() in r.stderr.lower() for x in reason)):failed("wrong-query-denial-"+diagnostic(r.stderr))
            return r.stdout.decode().strip()
        def op(mode):
            role="smarton_admin" if mode=="bootstrap" else OWNER
            env={"SMARTON_RAILWAY_OPERATOR_MODE":mode,"SMARTON_RAILWAY_DB_HOST":"smarton-db.railway.internal","SMARTON_RAILWAY_DB_CA_B64":b64(p/"server-ca.pem"),"SMARTON_RAILWAY_DB_CLIENT_CERT_B64":b64(p/(role+".crt")),"SMARTON_RAILWAY_DB_CLIENT_KEY_B64":b64(p/(role+".key"))}
            for r in (OWNER,*CANONICAL) if mode=="bootstrap" else (OWNER,):env["SMARTON_RAILWAY_ROLE_"+r.upper()]=passwords[r]
            if mode=="bootstrap":env["SMARTON_RAILWAY_DB_ADMIN_PASSWORD"]=passwords[role]
            f=write(p,"op.env","".join(k+"="+v+"\n" for k,v in env.items()))
            try:out=call("docker","run","--pull=never","--rm","--network",net,"--env-file",str(f),operator_image,mode,timeout=240);ensure((b"Dedicated roles provisioned; no customer or grant seeded" if mode=="bootstrap" else b"Canonical schema ready: 018_tenant_onboarding" if mode=="migrate" else b"Owner password schema installed: owner_password_v1; no owner enrolled") in out)
            finally:f.unlink(missing_ok=True)
        STAGE="fresh startup exact NUL override and legacy volume-root guards"
        for name in ("POSTGRES_PASSWORD","PGOPTIONS","PGPORT","POSTGRES_INITDB_WALDIR","DATABASE_URL","OPENAI_API_KEY","HIGGSFIELD_API_KEY"):
            start("bootstrap",{name:""},ok=False,volume=freshvol);stop()
        def seed(volume,script):
            call("docker","run","--pull=never","--rm","-v",volume+":/v","--entrypoint","/bin/sh",test_image,"-c",script)
        seed(freshvol,"touch /v/PG_VERSION");start("bootstrap",ok=False,volume=freshvol);stop()
        seed(freshvol,"rm /v/PG_VERSION; touch /v/unexpected");start("bootstrap",ok=False,volume=freshvol);stop()
        seed(freshvol,"rm /v/unexpected; ln -s /tmp /v/lost+found");start("bootstrap",ok=False,volume=freshvol);stop()
        seed(freshvol,"rm /v/lost+found; touch /v/lost+found");start("bootstrap",ok=False,volume=freshvol);stop()
        seed(freshvol,"rm /v/lost+found; mkdir /v/lost+found; chown 12345 /v/lost+found");start("bootstrap",ok=False,volume=freshvol);stop()
        seed(freshvol,"chown root:root /v/lost+found");start("bootstrap",volume=freshvol);stop()
        STAGE="prior real deny-only initialization on adoption volume with lost+found"
        seed(vol,"mkdir /v/lost+found; chmod 700 /v/lost+found; chown postgres:postgres /v/lost+found; printf metadata-preserve > /v/lost+found/sentinel")
        hba=("# Isolated database container only. Actual platform network independently verified.\n"
             "local all all trust\nhostnossl all all 0.0.0.0/0 reject\n"
             "hostnossl all all ::/0 reject\nhost all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n").encode()
        de={"SMARTON_RAILWAY_PG_ENABLE":"1","SMARTON_RAILWAY_PG_DENY_ONLY":"1","SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED":"1","SMARTON_RAILWAY_DB_ADMIN_PASSWORD":passwords["smarton_admin"],"SMARTON_RAILWAY_DB_SERVER_CERT_B64":b64(p/"server.crt"),"SMARTON_RAILWAY_DB_SERVER_KEY_B64":b64(p/"server.key"),"SMARTON_RAILWAY_PG_HBA_B64":base64.b64encode(hba).decode(),"SMARTON_RAILWAY_PG_HBA_SHA256":hashlib.sha256(hba).hexdigest()}
        f=write(p,"deny.env","".join(k+"="+v+"\n" for k,v in de.items()))
        try:call("docker","run","--pull=never","-d","--name",db,"--network",net,"--network-alias","smarton-db.railway.internal","-v",vol+":/var/lib/postgresql/data","--env-file",str(f),deny_image)
        finally:f.unlink(missing_ok=True)
        for _ in range(100):
            r=subprocess.run(["docker","exec",db,"pg_isready","-h","127.0.0.1","-U","smarton_admin"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if r.returncode==0:break
            time.sleep(1)
        else:ensure(False)
        reject=(b"pg_hba.conf rejects connection",b"no pg_hba.conf entry")
        cert_reject=(b"certificate authentication failed",b"certificate requires",b"valid client certificate",b"certificate authentication",b"certificate does not match",b"provided user name",b"certificate common name")
        ensure(call("docker","exec",db,"psql","-XAtw","-U","smarton_admin","-d","smarton","-c","SELECT current_database(),count(*) FROM pg_roles WHERE rolname='snapshot_owner'").strip()==b"smarton|0")
        query(c1,"smarton_admin",None,ok=False,reason=reject);stop()
        start("bootstrap",ok=False);stop()
        STAGE="explicit deny-only adoption, bootstrap admin certificate only, canonical role creation"
        retired="RETIRED_BY_MTLS_V1"
        legacy_keys=("SMARTON_RAILWAY_PG_DENY_ONLY","SMARTON_RAILWAY_PG_HBA_B64","SMARTON_RAILWAY_PG_HBA_SHA256")
        tombstones={k:retired for k in legacy_keys}
        later=tombstones|{"SMARTON_RAILWAY_DB_ADMIN_PASSWORD":retired,"SMARTON_RAILWAY_PG_ADOPT_DENY_ONLY":"0"}
        STAGE="adoption: start with all three retired tombstones"
        start("bootstrap",tombstones|{"SMARTON_RAILWAY_PG_ADOPT_DENY_ONLY":"1"})
        STAGE="adoption: actual admin certificate and SCRAM login"
        qadmin=query(c1,"smarton_admin","smarton_admin")
        ensure(qadmin.startswith("smarton_admin|smarton_admin|") and qadmin.endswith("|t"))
        STAGE="adoption: actual admin TLS client DN and serial"
        serial=int(call("openssl","x509","-in",str(p/"smarton_admin.crt"),"-noout","-serial").decode().strip().split("=")[1],16)
        actual=query(c1,"smarton_admin","smarton_admin",sql="SELECT client_dn,client_serial,ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").split("|")
        STAGE="adoption: admin certificate stat row shape"; ensure(len(actual)==3)
        STAGE="adoption: admin exact single CN"; ensure(actual[0] in ("CN=smarton_admin","/CN=smarton_admin"))
        STAGE="adoption: admin exact decimal serial"; ensure(actual[1]==str(serial))
        STAGE="adoption: admin TLS active"; ensure(actual[2]=="t")
        STAGE="adoption: actual HBA exact CN plus SCRAM options"
        # PG16.16 hbafuncs.c get_hba_options omits clientname altogether.
        # Assert its exact parsed result, plus the exact active HBA file bytes
        # via server-side SHA256 for the otherwise unreported explicit CN.
        observed=query(c1,"smarton_admin","smarton_admin",sql="SELECT count(*) FILTER(WHERE error IS NOT NULL),count(*) FILTER(WHERE type='hostssl' AND database=ARRAY['smarton'] AND user_name=ARRAY['smarton_admin'] AND auth_method='scram-sha-256' AND options=ARRAY['clientcert=verify-full']),count(*) FILTER(WHERE type='hostssl') FROM pg_hba_file_rules")
        if observed!="0|4|4":failed("parsed-hba-role-or-options-mismatch")
        expected_hba=("local all smarton_admin trust\nlocal all all reject\n"
                      "hostnossl all all 0.0.0.0/0 reject\nhostnossl all all ::/0 reject\n"
                      +"".join(f"hostssl smarton smarton_admin {network} scram-sha-256 clientcert=verify-full clientname=CN\n" for network in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","fc00::/7"))
                      +"host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n").encode("ascii")
        hba_hash=query(c1,"smarton_admin","smarton_admin",sql="SELECT encode(sha256(convert_to(pg_read_file(current_setting('hba_file')),'UTF8')),'hex')")
        if hba_hash!=hashlib.sha256(expected_hba).hexdigest():failed("active-hba-exact-file-hash-mismatch")
        STAGE="adoption: no client certificate denied"
        query(c1,"smarton_admin",None,ok=False,reason=cert_reject)
        STAGE="adoption: wrong owner certificate CN denied"
        query(c2,"smarton_admin",OWNER,ok=False,reason=(b"password authentication failed",),cn_mismatch=True)
        STAGE="adoption: canonical bootstrap operator exact receipt"
        op("bootstrap")
        STAGE="adoption: bootstrap role inventory and owner phase denied"
        ensure(query(c1,"smarton_admin","smarton_admin",sql="SELECT count(*) FROM pg_roles WHERE rolname::text=ANY(ARRAY["+','.join("'"+r+"'" for r in (OWNER,*CANONICAL))+"]::text[])")==str(len((OWNER,*CANONICAL))))
        query(c2,OWNER,OWNER,ok=False,reason=reject)
        stop();STAGE="migration owner only, same volume"
        start("migrate",later);query(c1,"smarton_admin","smarton_admin",ok=False,reason=reject)
        a=query(c1,OWNER,OWNER);b=query(c2,OWNER,OWNER);ensure(a.split("|")[:2]==[OWNER,OWNER] and b.split("|")[:2]==[OWNER,OWNER] and a.split("|")[2]!=b.split("|")[2] and a.endswith("|t") and b.endswith("|t"))
        query(c1,"snapshot_reader","snapshot_reader",ok=False,reason=reject);op("migrate");ensure(query(c1,OWNER,OWNER,sql="SELECT version,sha256 FROM snapshot_v1.schema_migrations ORDER BY version").splitlines()==[v+"|"+h for v,_,h in migration._PLAN])
        STAGE="explicit separate owner password migration and canonical ledger remains exact"
        ensure(query(c1,OWNER,OWNER,sql="SELECT to_regnamespace('owner_password_v1') IS NULL")=='t')
        op("owner-password-migrate")
        ensure(query(c1,OWNER,OWNER,sql="SELECT version,sha256 FROM snapshot_v1.schema_migrations ORDER BY version").splitlines()==[v+"|"+h for v,_,h in migration._PLAN])
        ensure(query(c1,OWNER,OWNER,sql="SELECT count(*) FROM owner_password_v1.credential")=='0')
        # Disposable fixture only: seed an expired digest, not a credential.
        query(c1,OWNER,OWNER,sql="UPDATE owner_password_v1.active_session SET digest=decode(repeat('ab',32),'hex'),expires_at=clock_timestamp()-interval '1 sec' WHERE id")
        ensure(query(c1,OWNER,OWNER,sql="SELECT count(*) FROM owner_password_v1.credential")=='0');stop()
        STAGE="runtime exact role class and TLS identity"
        start("runtime",later);query(c1,OWNER,OWNER,ok=False,reason=reject);query(c2,"smarton_admin","smarton_admin",ok=False,reason=reject);query(c1,"oidc_challenge_runtime","oidc_challenge_runtime",ok=False,reason=reject)
        for role in runtime_roles[:2]:
            a=query(c1,role,role);b=query(c2,role,role);ensure(a.split("|")[:2]==[role,role] and b.split("|")[:2]==[role,role] and a.split("|")[2]!=b.split("|")[2] and a.endswith("|t") and b.endswith("|t"))
        STAGE="actual closed app over same volume and all eight role certificates"
        app_env={"SMARTON_RAILWAY_MTLS_ENABLE":"1","SMARTON_RAILWAY_CLOSED":"1","SMARTON_ORIGIN":"https://smarton-app-production.up.railway.app","SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"0","SMARTON_PROVIDER_MODE":"local_chatgpt","SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0","SMARTON_RAILWAY_DB_CA_B64":b64(p/"server-ca.pem"),"PORT":"8080"}
        for role in runtime_roles:
            pre="SMARTON_RAILWAY_DB_CLIENT_"+role.upper()+"_"
            app_env[pre+"CERT_B64"]=b64(p/(role+".crt"));app_env[pre+"KEY_B64"]=b64(p/(role+".key"))
            app_env["SMARTON_DB_"+role.upper()]=f"host=smarton-db.railway.internal port=5432 dbname=smarton user={role} password={passwords[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem connect_timeout=5"
        appfile=write(p,"app.env","".join(k+"="+v+"\n" for k,v in app_env.items()))
        try:call("docker","run","--pull=never","-d","--name",app,"--network",net,"--env-file",str(appfile),app_image)
        finally:appfile.unlink(missing_ok=True)
        # Probe actual app via private network with an exact permitted Host.
        def http(path):
            r=subprocess.run(["docker","exec",c1,"wget","-S","-O","/dev/null","--header=Host:smarton-app-production.up.railway.app","http://"+app+":8080"+path],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            import re
            m=re.search(rb"HTTP/1\.[01] ([0-9]{3})",r.stderr);return int(m.group(1)) if m else 0
        for _ in range(90):
            if http("/health")==200:break
            time.sleep(1)
        else:ensure(False)
        ensure(http("/health")==200 and http("/customer/")==200 and http("/ready")==503)
        call("docker","exec",app,"/usr/bin/python3","-c",'import urllib.request; r=urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8080/customer/",headers={"Host":"smarton-app-production.up.railway.app"}),timeout=5); b=r.read(); assert r.status==200 and b"NOT READY" in b and b"customer-root" in b',timeout=10)
        body_check='import urllib.request,urllib.error,json; req=urllib.request.Request("http://127.0.0.1:8080/ready",headers={"Host":"smarton-app-production.up.railway.app"});\ntry: urllib.request.urlopen(req,timeout=5); raise SystemExit(1)\nexcept urllib.error.HTTPError as e: assert e.code==503 and json.loads(e.read())=={}'
        call("docker","exec",app,"/usr/bin/python3","-c",body_check,timeout=10)
        call("docker","rm","-f",app)
        STAGE="real rejection of wrong cert, CN, role, password, CA, CRL and cleartext"
        query(c1,"snapshot_reader",None,ok=False,reason=cert_reject)
        for certname in ("queue_runtime","wrong-cn"):query(c1,"snapshot_reader",certname,ok=False,reason=(b"password authentication failed",),cn_mismatch=True)
        query(c1,"snapshot_reader","wrong-ca-leaf",ok=False,reason=(b"unknown ca",b"certificate verify failed",b"bad certificate"))
        query(c1,"snapshot_reader","revoked",ok=False,reason=(b"certificate revoked",))
        query(c1,"snapshot_reader","snapshot_reader",pw="wrong-passfile",ok=False,reason=(b"password authentication failed",))
        query(c1,"snapshot_reader","snapshot_reader",ca="wrong-ca.pem",ok=False,reason=(b"certificate verify failed",b"self-signed certificate",b"unable to get local issuer certificate"))
        query(c1,"snapshot_reader","snapshot_reader",sslmode="disable",ok=False,reason=reject)
        ensure(query(c2,"snapshot_reader","snapshot_reader").endswith("|t"))
        stop();STAGE="reject downgrade and raw HBA input"
        start("bootstrap",ok=False);stop()
        # Retired variable compatibility is exact all-or-none, never decode actual HBA.
        for bad in (
            {legacy_keys[0]:retired},
            {legacy_keys[0]:retired,legacy_keys[1]:retired},
            later|{legacy_keys[0]:"1"},
            later|{legacy_keys[1]:""},
            later|{legacy_keys[1]:base64.b64encode(hba).decode()},
            later|{legacy_keys[2]:hashlib.sha256(hba).hexdigest()},
            later|{"SMARTON_RAILWAY_DB_ADMIN_PASSWORD":""},
            later|{"SMARTON_RAILWAY_DB_ADMIN_PASSWORD":passwords["smarton_admin"]},
            later|{"SMARTON_RAILWAY_PG_ADOPT_DENY_ONLY":"1"},
        ):
            start("runtime",bad,ok=False);stop()
        start("runtime",later,ok=False,residue=True);stop()
        start("runtime",{});ensure(query(c2,"snapshot_reader","snapshot_reader").endswith("|t"));stop()
        # Positive after all negatives; same runtime phase unchanged.
        start("runtime",later);ensure(query(c1,"snapshot_reader","snapshot_reader").endswith("|t"));stop()
        STAGE="identity phase two explicit additional roles, persisted data"
        start("identity-runtime",later);ensure(query(c1,"oidc_challenge_runtime","oidc_challenge_runtime").endswith("|t"));query(c2,"smarton_admin","smarton_admin",ok=False,reason=reject)
        stop();start("identity-runtime",later);ensure(query(c2,"snapshot_reader","snapshot_reader").endswith("|t"));query(c1,"owner_password_runtime","owner_password_runtime",ok=False,reason=reject);stop()
        STAGE="owner runtime plus existing eight, actual password ledger isolation and CN"
        owner='owner_password_runtime'; start('owner-runtime',later)
        ensure(query(c1,owner,owner).startswith(owner+'|'+owner+'|'))
        query(c1,OWNER,OWNER,ok=False,reason=reject);ensure(query(c2,'snapshot_reader','snapshot_reader').endswith('|t'));query(c2,'snapshot_reader','snapshot_reader',sql='SELECT owner_password_v1.read_verifier()',ok=False,reason=(b'permission denied',));query(c2,'smarton_admin','smarton_admin',ok=False,reason=reject);query(c2,'oidc_challenge_runtime','oidc_challenge_runtime',ok=False,reason=reject)
        query(c1,owner,None,ok=False,reason=cert_reject);query(c1,owner,'snapshot_reader',ok=False,reason=(b'password authentication failed',),cn_mismatch=True)
        def own(c,sql):return query(c,owner,owner,sql=sql)
        ensure(own(c1,"SELECT count(*) FROM owner_password_v1.read_verifier()")=='0')
        ensure(own(c1,"SELECT owner_password_v1.resolve_session(decode(repeat('ab',32),'hex'))")=='f')
        ensure(own(c1,"SELECT owner_password_v1.issue_session(decode(repeat('cd',32),'hex'))")=='f')
        if len(sys.argv)==7:
            STAGE="actual owner-password service startup over PostgreSQL mTLS"
            owner_img=sys.argv[6];call("docker","image","inspect",owner_img)
            setup=secrets.token_urlsafe(32); passwd=secrets.token_urlsafe(24); username="owner-fixture"
            app_env["SMARTON_RAILWAY_OWNER_PASSWORD_ENABLE"]="1";app_env["SMARTON_OWNER_USERNAME"]=username
            app_env["SMARTON_OWNER_SETUP_SHA256"]=hashlib.sha256(setup.encode("ascii")).hexdigest()
            app_env["SMARTON_OWNER_SOURCE_REGISTER_JSON"]=json.dumps({"version":1,"rows":[{"source":"ga4","information":"requested","interactive":"not_verified","api":"not_verified","evidence":"reported","as_of":"2026-01-01T00:00:00Z","facts":["api_not_verified"]}]},separators=(",",":"))
            pre="SMARTON_RAILWAY_DB_CLIENT_"+owner.upper()+"_"
            app_env[pre+"CERT_B64"]=b64(p/(owner+".crt"));app_env[pre+"KEY_B64"]=b64(p/(owner+".key"))
            app_env["SMARTON_DB_"+owner.upper()]=f"host=smarton-db.railway.internal port=5432 dbname=smarton user={owner} password={passwords[owner]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem connect_timeout=5"
            f=write(p,"owner-app.env","".join(k+"="+v+"\n" for k,v in app_env.items()))
            try:call("docker","run","--pull=never","-d","--name",app,"--network",net,"--env-file",str(f),owner_img)
            finally:f.unlink(missing_ok=True)
            for _ in range(75):
                if http("/health")==200:break
                time.sleep(1)
            else:failed("owner-app-startup")
            STAGE="actual owner setup login panel logout and provider denial"
            probe=(source/"tests/runtime/owner_real_probe.py").read_text()
            out=call("docker","exec","-i",app,"/usr/bin/python3","-c",probe,input=json.dumps({"username":username,"password":passwd,"setup":setup}).encode(),timeout=120)
            ensure(b"PASS actual setup, password login, private mTLS gateway" in out)
            ensure(own(c1,"SELECT count(*) FROM owner_password_v1.read_verifier()")=="1")
            call("docker","rm","-f",app);stop()
            print("PASS actual owner app with real PG and private mTLS loopback; no provider calls")
            return
        STAGE="atomic concurrent owner enrollment exactly once"
        with ThreadPoolExecutor(max_workers=2) as ex:
            tasks=[ex.submit(own,c,"SELECT owner_password_v1.enroll(decode(repeat('"+v+"',32),'hex'),decode(repeat('"+v+"',32),'hex'))") for c,v in ((c1,'11'),(c2,'22'))]
            ensure(sorted(t.result() for t in tasks)==['f','t'])
        ensure(own(c1,"SELECT count(*) FROM owner_password_v1.read_verifier()")=='1')
        ensure(own(c1,"SELECT owner_password_v1.enroll(decode(repeat('33',32),'hex'),decode(repeat('33',32),'hex'))")=='f')
        STAGE="rate gate concurrent atomic five claims, no sixth"
        with ThreadPoolExecutor(max_workers=8) as ex:
            tasks=[ex.submit(own,c1 if k%2==0 else c2,"SELECT owner_password_v1.reserve_attempt()") for k in range(8)]
            ensure(sorted(t.result() for t in tasks)==['f']*3+['t']*5)
        ensure(own(c2,"SELECT owner_password_v1.reserve_attempt()")=='f')
        STAGE="owner password session rotation/revocation and no direct tables"
        d1="decode(repeat('34',32),'hex')"; d2="decode(repeat('35',32),'hex')"
        ensure(own(c1,f"SELECT owner_password_v1.issue_session({d1})")=='t')
        ensure(own(c2,f"SELECT owner_password_v1.resolve_session({d1})")=='t')
        ensure(own(c2,f"SELECT owner_password_v1.issue_session({d2})")=='t')
        ensure(own(c1,f"SELECT owner_password_v1.resolve_session({d1}),owner_password_v1.resolve_session({d2})")=='f|t')
        ensure(own(c1,f"SELECT owner_password_v1.revoke_session({d2})")=='t')
        ensure(own(c2,f"SELECT owner_password_v1.resolve_session({d2})")=='f')
        for table in ('credential','attempt_gate','active_session'):
            query(c1,owner,owner,sql='SELECT * FROM owner_password_v1.'+table,ok=False,reason=(b'permission denied',))
        ensure(own(c1,"SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE'),has_schema_privilege(current_user,'owner_password_v1','CREATE')")=='f|f')
        stop();start('owner-runtime',later);ensure(own(c1,"SELECT count(*) FROM owner_password_v1.read_verifier()")=='1');stop()
        seed(vol,"test $(stat -c %u /v/lost+found) = $(id -u postgres); test $(stat -c %a /v/lost+found) = 700; test $(cat /v/lost+found/sentinel) = metadata-preserve")
        print("PASS actual PostgreSQL phase transitions, operator bootstrap/migrate, two private source addresses, mTLS/role/SCRAM/CA/CRL/cleartext deny; no provider")
    finally:
        for c in (app,db,c1,c2):subprocess.run(["docker","rm","-f",c],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        subprocess.run(["docker","network","rm",net],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        for v in (vol,freshvol):subprocess.run(["docker","volume","rm",v],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
if __name__=="__main__":
    try:main()
    except subprocess.TimeoutExpired:print("FAIL stage: "+STAGE+" category: subprocess-timeout",file=sys.stderr);sys.exit(1)
    except Exception:print("FAIL stage: "+STAGE+" category: "+DIAG,file=sys.stderr);sys.exit(1)
