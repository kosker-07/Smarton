#!/usr/bin/env python3
"""Actual isolated Docker PostgreSQL 16 customer-only phase and mTLS proof.
No production credentials, provider contacts, real data or service creation.
"""
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "smarton-customer-db.railway.internal"
PG = "postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
CORE = ("a13_customer_reader","browser_session_runtime","connector_audit","connector_reader",
        "customer_budget_reader","customer_strategy_requester","ga4_customer_reader","ga4_report_reader",
        "gm_customer_draft_reader","gm_final_status_reader","gm_readiness_reader","oidc_challenge_runtime",
        "profile_reader","queue_reviewer","queue_runtime","session_issuer","session_resolver",
        "session_revoker","snapshot_reader")
CLOSED = ("snapshot_owner","smarton_admin","owner_password_runtime","role_attempt_runtime",
          "ga4_observation_writer","ga4_strategy_reader","ga4_report_writer","vault_writer",
          "apple_customer_reader","play_country_status_reader","gm_hold_writer")
STAGE = "init"
CHECKS = []


def require(name, value):
    if not value:
        raise AssertionError(name)
    if name in CHECKS:
        raise AssertionError("duplicate check")
    CHECKS.append(name)


def call(*args, ok=True, timeout=60, data=None):
    r = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if (r.returncode == 0) is not ok:
        # Never print subprocess stderr or SQL/credential values.
        raise AssertionError("subprocess expectation failed")
    return r.stdout


def private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def certs(root):
    now = datetime.now(timezone.utc)
    def name(cn):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
    def key():return generate_private_key(SECP256R1())
    def builder(subject, issuer, public, ca):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                    data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,
                    encipher_only=False,decipher_only=False),critical=True))
    def authority(label):
        k=key();n=name(label)
        c=builder(n,n,k.public_key(),True).sign(k,hashes.SHA256())
        private(root/(label+".pem"),c.public_bytes(serialization.Encoding.PEM))
        return k,c
    server_ca=authority("server-ca");client_ca=authority("customer-client-ca");wrong_ca=authority("owner-fixture-ca")
    def leaf(filename, cn, authority, server=False):
        k=key();cak,cac=authority
        b=builder(name(cn),cac.subject,k.public_key(),False)
        b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
        if server:b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]),critical=False)
        c=b.sign(cak,hashes.SHA256())
        private(root/(filename+".crt"),c.public_bytes(serialization.Encoding.PEM))
        private(root/(filename+".key"),k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        return c
    leaf("server",HOST,server_ca,True)
    serials={r:leaf(r,r,client_ca).serial_number for r in CORE+CLOSED}
    leaf("owner-wrong-ca","snapshot_reader",wrong_ca)
    revoked=leaf("revoked","snapshot_reader",client_ca)
    crl=(x509.CertificateRevocationListBuilder().issuer_name(client_ca[1].subject)
         .last_update(now-timedelta(minutes=1)).next_update(now+timedelta(hours=12))
         .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(revoked.serial_number)
                                  .revocation_date(now-timedelta(seconds=10)).build())
         .sign(client_ca[0],hashes.SHA256()))
    private(root/"client-crl.pem",crl.public_bytes(serialization.Encoding.PEM))
    return serials


def main():
    global STAGE
    if os.environ.get("SMARTON_CUSTOMER_PG_DISPOSABLE_ONLY")!="1" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable CI fixture only")
    image=sys.argv[1]
    from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
    require("exact_role_inventory",len(CORE)==19 and set(CORE)==set(CUSTOMER_ROLES))
    suffix=secrets.token_hex(5);net="customer-pg-"+suffix;db=net+"-db";client=net+"-client"
    volumes=[net+"-data",net+"-bad",net+"-foreign"]
    try:
      with tempfile.TemporaryDirectory(prefix="smarton-customer-pg-") as td:
        root=Path(td);root.chmod(0o700);serials=certs(root)
        passwords={r:secrets.token_hex(24) for r in CORE+CLOSED}
        clientroot=root/"client";clientroot.mkdir(mode=0o700)
        for n in ("server-ca.pem","owner-fixture-ca.pem",*(r+ext for r in CORE+CLOSED+("owner-wrong-ca","revoked") for ext in (".crt",".key"))):
            private(clientroot/n,(root/n).read_bytes())
        private(clientroot/"passfile","".join(f"*:{5432}:smarton:{r}:{p}\n" for r,p in passwords.items()).encode())
        private(clientroot/"badpass",f"*:5432:smarton:snapshot_reader:{secrets.token_hex(24)}\n".encode())
        call("docker","network","create","--internal",net)
        for vol in volumes:call("docker","volume","create",vol)
        call("docker","run","--pull=never","-d","--name",client,"--network",net,"-v",str(clientroot)+":/fixtures:ro","--entrypoint","sleep",PG,"infinity")
        def stop():call("docker","rm","-f",db)
        def env(phase):
            b64=lambda f:base64.b64encode((root/f).read_bytes()).decode()
            e={"SMARTON_CUSTOMER_PG_ENABLE":"1","SMARTON_CUSTOMER_PG_FRESH_CLUSTER":"1","SMARTON_CUSTOMER_PG_PHASE":phase,
               "SMARTON_CUSTOMER_DB_HOST":HOST,"SMARTON_CUSTOMER_DB_SERVER_CA_B64":b64("server-ca.pem"),
               "SMARTON_CUSTOMER_DB_SERVER_CERT_B64":b64("server.crt"),"SMARTON_CUSTOMER_DB_SERVER_KEY_B64":b64("server.key"),
               "SMARTON_CUSTOMER_DB_CLIENT_CA_B64":b64("customer-client-ca.pem"),"SMARTON_CUSTOMER_DB_CLIENT_CRL_B64":b64("client-crl.pem")}
            if phase=="bootstrap":e["SMARTON_CUSTOMER_DB_ADMIN_PASSWORD"]=passwords["smarton_admin"]
            if phase=="runtime":e["SMARTON_CUSTOMER_PG_RUNTIME_APPROVED"]="1"
            return e
        def start(phase,vol=volumes[0],extra=None,ok=True,missing=None):
            settings=env(phase);settings.update(extra or {})
            if missing:settings.pop(missing)
            file=private(root/"db.env","".join(k+"="+v+"\n" for k,v in settings.items()).encode())
            try:call("docker","run","--pull=never","-d","--name",db,"--network",net,"--network-alias",HOST,"-v",vol+":/var/lib/postgresql/data","--env-file",str(file),image)
            finally:file.unlink(missing_ok=True)
            for _ in range(80):
                state=call("docker","inspect","-f","{{.State.Status}}",db).strip()
                if state==b"exited":
                    if ok:raise AssertionError("unexpected database exit")
                    out=subprocess.run(["docker","logs",db],capture_output=True,timeout=10)
                    if b"SMARTon separate customer PostgreSQL configuration rejected" not in out.stdout+out.stderr:
                        raise AssertionError("wrong failure boundary")
                    return
                ready=subprocess.run(["docker","exec",db,"/bin/sh","-c","test \"$(cat /proc/1/comm)\" = postgres && pg_isready -h /var/run/postgresql -U smarton_admin -d smarton >/dev/null"],capture_output=True,timeout=10)
                if ready.returncode==0:
                    if not ok:raise AssertionError("unexpected readiness")
                    return
                time.sleep(.5)
            raise AssertionError("startup timeout")
        def local(role,sql,data=None,ok=True,user="postgres"):
            args=["docker","exec","-i","-u",user,db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-U",role,"-d","smarton"]
            if data is None:args+=["-c",sql]
            return call(*args,ok=ok,data=data).decode().strip()
        def network(role,cert=None,pw="passfile",mode="verify-full",ca="server-ca.pem",ok=True,sql="SELECT current_user"):
            d=f"host={HOST} port=5432 dbname=smarton user={role} sslmode={mode} sslrootcert=/fixtures/{ca} connect_timeout=3"
            if cert:d+=f" sslcert=/fixtures/{cert}.crt sslkey=/fixtures/{cert}.key"
            return call("docker","exec","-e","PGPASSFILE=/fixtures/"+pw,client,"psql","-XAtw","-v","ON_ERROR_STOP=1",d,"-c",sql,ok=ok).decode().strip()
        def no_tcp():
            call("docker","exec",client,"pg_isready","-h",HOST,"-p","5432","-t","2",ok=False)
        def setup_roles(invalid=False):
            roles=[r for r in CORE+CLOSED if r!="smarton_admin"]
            stmts=["REVOKE CONNECT ON DATABASE smarton FROM PUBLIC"]
            for r in roles:
                inherit="INHERIT" if invalid and r=="snapshot_reader" else "NOINHERIT"
                stmts += [f"CREATE ROLE {r} LOGIN {inherit} NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '{passwords[r]}'",f"GRANT CONNECT ON DATABASE smarton TO {r}"]
            stmts.append("ALTER DATABASE smarton OWNER TO snapshot_owner")
            local("smarton_admin","",data=(";\n".join(stmts)+";\n").encode())
        STAGE="default off, owner host, owner volume and forbidden override"
        for name,extra,missing in (("default_off",{}, "SMARTON_CUSTOMER_PG_ENABLE"),
                                   ("owner_host",{"SMARTON_CUSTOMER_DB_HOST":"smarton-db.railway.internal"},None),
                                   ("raw_hba",{"SMARTON_CUSTOMER_PG_HBA_B64":"unused"},None),
                                   ("provider_env",{"OPENAI_API_KEY":""},None)):
            start("bootstrap",volumes[2],extra,False,missing);stop();require(name,True)
        call("docker","run","--pull=never","--rm","-v",volumes[2]+":/v","--entrypoint","/bin/sh",PG,"-c","printf 5 >/v/.smarton-mtls-phase; chmod 0400 /v/.smarton-mtls-phase")
        start("bootstrap",volumes[2],ok=False);stop()
        require("owner_volume_untouched",call("docker","run","--pull=never","--rm","-v",volumes[2]+":/v:ro","--entrypoint","/bin/sh",PG,"-c","cat /v/.smarton-mtls-phase; test ! -e /v/.smarton-customer-mtls-phase").strip()==b"5")
        STAGE="bootstrap local-only"
        start("bootstrap");no_tcp();require("bootstrap_no_tcp",True)
        require("bootstrap_exact_peer",local("smarton_admin","SELECT current_user,inet_client_addr() IS NULL")=="smarton_admin|t")
        local("smarton_admin","SELECT 1",ok=False,user="root");require("bootstrap_root_peer_mismatch",True)
        setup_roles();stop()
        STAGE="local-only migration"
        start("migrate");no_tcp();require("migration_no_tcp",True)
        require("migration_exact_peer",local("snapshot_owner","SELECT current_user,inet_client_addr() IS NULL")=="snapshot_owner|t")
        local("smarton_admin","SELECT 1",ok=False);require("migration_admin_denied",True)
        local("snapshot_owner","CREATE TABLE public.fixture_persistence(v integer); INSERT INTO public.fixture_persistence VALUES(37); GRANT SELECT ON public.fixture_persistence TO snapshot_reader")
        stop()
        STAGE="runtime approval and exact TLS roles"
        start("runtime",ok=False,missing="SMARTON_CUSTOMER_PG_RUNTIME_APPROVED");stop();require("runtime_explicit_approval",True)
        start("runtime")
        for role in CORE:
            row=network(role,role,sql="SELECT current_database(),current_user,session_user,ssl,client_dn,client_serial,current_setting('server_version_num') FROM pg_stat_ssl WHERE pid=pg_backend_pid()").split("|")
            require("tls_"+role,len(row)==7 and row[:4]==["smarton",role,role,"t"] and row[4] in ("CN="+role,"/CN="+role) and row[5]==str(serials[role]) and row[6].startswith("16"))
        for role in CLOSED:
            network(role,role,ok=False);require("closed_"+role,True)
        for name,kw in (("no_cert",{}),("wrong_cn",{"cert":"queue_runtime"}),("wrong_client_ca",{"cert":"owner-wrong-ca"}),("revoked",{"cert":"revoked"}),("wrong_password",{"cert":"snapshot_reader","pw":"badpass"}),("cleartext",{"cert":"snapshot_reader","mode":"disable"}),("wrong_server_ca",{"cert":"snapshot_reader","ca":"owner-fixture-ca.pem"})):
            network("snapshot_reader",ok=False,**kw);require(name+"_denied",True)
        local("snapshot_owner","SELECT 1",ok=False);local("smarton_admin","SELECT 1",ok=False);require("runtime_local_admin_and_migrate_denied",True)
        require("runtime_persisted",network("snapshot_reader","snapshot_reader",sql="SELECT v FROM public.fixture_persistence")=="37")
        stop();start("bootstrap",ok=False);stop();require("rollback_to_bootstrap_denied",True)
        start("migrate",ok=False);stop();require("rollback_to_migrate_denied",True)
        start("runtime");require("runtime_restart_persisted",network("snapshot_reader","snapshot_reader",sql="SELECT v FROM public.fixture_persistence")=="37");stop()
        STAGE="misprivileged catalog never admitted"
        start("bootstrap",volumes[1]);setup_roles(invalid=True);stop()
        start("migrate",volumes[1]);stop()
        start("runtime",volumes[1],ok=False);stop();require("runtime_misprivileged_role_denied",True)
        print(json.dumps({"scope":"actual isolated customer PostgreSQL phase/HBA product image fixture only","checks":CHECKS,"passed":len(CHECKS),"failed":0,"external_calls":0,"customer_data":False,"production":False},sort_keys=True))
    finally:
        for name in (db,client):subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=20)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=20)
        for name in volumes:subprocess.run(["docker","volume","rm",name],capture_output=True,timeout=20)


if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("FAIL stage "+STAGE+" exception "+type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
