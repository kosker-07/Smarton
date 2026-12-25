"""Actual 19-reader customer image on disposable prospective strategy schema.
Actual paired strategy reader + new provider-specific private key image + restricted START/round on one fresh catalog. No production startup, provider call, real customer or accepted fake draft.
Fresh scratch PG16 only; no reuse of prior product volume.
"""
import os, json, secrets, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
import psycopg
from psycopg import sql
from deploy.smarton.roles import CANONICAL
from deploy.smarton.customer_strategy_schema_plan import (
    A13_DEFERRED, PRE_CANONICAL_CUSTOMER_ROLES, STRATEGY_ROLES,
    ZERO_PARAMETER_LOGGING, source_inventory)
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile, _combined
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13
from internal.db.a13_source_migration import migrate_a13_source, verify_a13_source
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.customer_strategy_dispatch import CustomerStrategyStart, CustomerStrategyDispatch
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, _digest

DB="smarton"
ADMIN="smarton_ci"
ADDR={"host":"127.0.0.1","port":55443,"sslmode":"disable"}
def install():
    if os.environ.get("SMARTON_STRATEGY_READER_KEY_START_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("disposable fixture only")
    sources=source_inventory()
    from hashlib import sha256 as _sha256
    def extra(name,pin):
        raw=(ROOT/'internal/db'/name).read_bytes()
        if _sha256(raw).hexdigest()!=pin:raise AssertionError('paired source pin')
        return (name,pin,'snapshot_owner',raw.decode())
    sources=(extra('vault_enrollment_binding.proposal.sql','ff4b4bac2f2a9233b84ad66e733b5f8f23b3195c7730a52871d3b01a293989e7'),)+sources+(extra('customer_offboard_v1.proposal.sql','cdcf4a67afb3e847a356f7f10e01a6df46cb90d61df3e38d5a9341481712b7f9'),)
    extra_roles={'customer_offboard_approver','customer_offboard_runtime','customer_offboard_auditor','deepseek_vault_writer'}
    checks=[]
    def check(name,actual,expected=True):
        if actual!=expected:raise AssertionError((name,actual,expected))
        checks.append(name)
    passwords={r:secrets.token_hex(32) for r in (CUSTOMER_ROLES|A13_DEFERRED|{"profile_writer","profile_approver"})}
    def connect(role,dbname=DB,autocommit=False):
        return psycopg.connect(**ADDR,user=role,dbname=dbname,autocommit=autocommit)
    def admin():return connect(ADMIN)
    def factory(role):return lambda:connect(role)
    initial=frozenset(CANONICAL)-{"owner_password_runtime"}|PRE_CANONICAL_CUSTOMER_ROLES|{"snapshot_owner"}
    with connect(ADMIN,"postgres",True) as c:
        check("fixture_exact_actual_pg16",c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        check("fixture_cluster_has_only_initial_databases",c.execute("SELECT datname FROM pg_database ORDER BY datname").fetchall(),[("postgres",),("template0",),("template1",)])
        check("fixture_cluster_has_only_test_admin",c.execute("SELECT rolname FROM pg_roles WHERE left(rolname::text,3)<>'pg_' ORDER BY rolname").fetchall(),[(ADMIN,)])
        check("fixture_database_absent",c.execute("SELECT count(*) FROM pg_database WHERE datname=%s",(DB,)).fetchone(),(0,))
        check("fixture_roles_absent",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(initial|A13_DEFERRED|STRATEGY_ROLES),)).fetchone(),(0,))
        for r in sorted(initial):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD {}").format(
                sql.Identifier(r),sql.Literal(passwords.get(r))))
        c.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(sql.Identifier(DB)))
        c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(DB)))
        for r in sorted(PRE_CANONICAL_CUSTOMER_ROLES|{"snapshot_owner"}):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(DB),sql.Identifier(r)))
    with connect("snapshot_owner") as c:check("canonical_018",migrate(c,expected_database=DB)["applied"][-1],"018_tenant_onboarding")
    with admin() as c:check("canonical_019",migrate_profile(c,expected_database=DB,expected_admin=ADMIN,passwords={r:passwords[r] for r in ("profile_reader","profile_writer","profile_approver")})["current"],"019_profile")
    with admin() as c:
        for r in ("profile_writer","profile_approver"):
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(r)))
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(r)))
    with admin() as c:check("canonical_020",migrate_ga4_customer(c,expected_database=DB,expected_admin=ADMIN,password=passwords["ga4_customer_reader"])["current"],"020_ga4_customer")
    with admin() as c:
        check("a13_precreation_absent",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(A13_DEFERRED),)).fetchone(),(0,))
        check("020_still_exact_before_any_overlay",c.execute("SELECT catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version DESC LIMIT 1").fetchone(),(_combined(c),))
    with admin() as c:check("canonical_023",migrate_a13(c,expected_database=DB,expected_admin=ADMIN,passwords={r:passwords[r] for r in A13_DEFERRED})["current"],"023_a13_preapproved_claim")
    with admin() as c:check("canonical_024",migrate_a13_source(c,expected_database=DB,expected_admin=ADMIN)["current"],"024_a13_ga4_source_lineage")
    with connect("snapshot_owner") as c:check("exact_024_before_retirement",verify_a13_source(c,expected_database=DB)["current"],"024_a13_ga4_source_lineage")
    with admin() as c:
        ledger=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        for r in sorted(A13_DEFERRED-CUSTOMER_ROLES):
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(r)))
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(r)))
        for r in sorted(STRATEGY_ROLES|extra_roles):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(r)))
        for r in sorted(ZERO_PARAMETER_LOGGING):
            for key in ("log_parameter_max_length","log_parameter_max_length_on_error"):
                c.execute(sql.SQL("ALTER ROLE {} SET {}=0").format(sql.Identifier(r),sql.Identifier(key)))
    for filename,pin,role,source in sources:
        print("SCHEMA_STAGE "+filename,flush=True)
        with (admin() if role=="smarton_admin" else connect("snapshot_owner")) as c:
            try:c.execute(source,prepare=False);c.commit()
            except Exception as exc:
                print("SCHEMA_STAGE_FAILURE",filename,exc.diag.message_primary,repr(exc.diag.message_detail)[:200],flush=True)
                raise
        checks.append("installed_pinned_"+filename)
    path=ROOT/"internal/db/provider_vault_writer_split_v1.proposal.sql"
    raw=path.read_bytes();check("actual_provider_split_source_pin",_sha256(raw).hexdigest(),"6a378237b3a82e9115f40243caf7bcf8adb8792ec0e6a09345012a1c156908e3")
    with connect("snapshot_owner") as c:c.execute(raw.decode(),prepare=False)
    check("actual_provider_split_installed",True)
    with admin() as c:
        check("24_ledger_unchanged_by_proposals",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
        dormant=sorted((STRATEGY_ROLES|extra_roles|A13_DEFERRED|{"profile_writer","profile_approver"})-CUSTOMER_ROLES)
        check("all_new_strategy_actors_dormant",c.execute("""SELECT rolname,rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     rolpassword IS NULL,NOT has_database_privilege(rolname,current_database(),'CONNECT'),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                     FROM pg_authid r WHERE rolname=ANY(%s) ORDER BY rolname""",(dormant,)).fetchall(),[(r,True,True,True,True) for r in dormant])
        check("reader_inventory_exact",c.execute("SELECT rolname FROM pg_authid WHERE rolname=ANY(%s) AND has_database_privilege(rolname,current_database(),'CONNECT') ORDER BY rolname",(sorted(CUSTOMER_ROLES),)).fetchall(),[(r,) for r in sorted(CUSTOMER_ROLES)])
        check("no_provider_dispatches",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
        check("managed_transport_deny_trigger_present",c.execute("SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgenabled='O' AND tgname LIKE '%manifest_transport%'").fetchone()[0]>0)
    return passwords,connect,admin,len(checks)
import base64,http.client,re,socket,ssl,subprocess,tempfile,time,ipaddress
from contextlib import ExitStack
from cryptography import x509
from internal.runtime.customer_key_gateway import SNI as KEY_SNI
from http.cookies import SimpleCookie
from urllib.parse import urlsplit,urlencode
from hashlib import sha256
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID
sys.path.insert(0,str(ROOT/"tests/deploy"))
sys.path.insert(0,str(ROOT/"tests/postgres"))
import railway_customer_pg_boundary_ci as fixture_boundary
from railway_customer_pg_boundary_ci import certs,private,call,PG,HOST as DB_HOST
import signed_in_customer_flow as identity
from signed_in_customer_flow import Authority,TestIdentityProvider,served,HOST,ORIGIN,ACR,CLIENT
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES

# Explicit fixture-only private TLS mapping for the exact branded issuer.
IDP="identity.smarton.4you-tech.com"; ISSUER="https://"+IDP
identity.IDP=IDP;identity.ISSUER=ISSUER
CHECKS=[]
def check(name,value):
    if not value or name in CHECKS:raise AssertionError(name)
    CHECKS.append(name)

def seed(connect,admin):
    tenant,subject,owner,operator="strategy-fixture","synthetic-customer","synthetic-owner","synthetic-operator"
    # Synthetic fixture membership only, same exact role/limit functions used
    # by the isolated prospective strategy schema, never real deployment data.
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
        for actor,kind in ((subject,"viewer"),(owner,"customer_strategy_owner"),(operator,"customer_strategy_operator")):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(tenant,actor,kind))
        c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '6 hours')",(tenant,subject))
    with connect("snapshot_owner") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY',%s,%s)",(tenant,owner))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('START',%s,%s)",(tenant,operator))
    with admin() as c:
        c.execute("GRANT CONNECT ON DATABASE smarton TO customer_strategy_limit_admin")
    try:
        with connect("customer_strategy_limit_admin") as c:
            check("fixture_independent_customer_limit",c.execute("SELECT snapshot_v1.set_customer_strategy_limit(1,3,clock_timestamp()+interval '1 day')").fetchone()==(1,))
    finally:
        with admin() as c:c.execute("REVOKE CONNECT ON DATABASE smarton FROM customer_strategy_limit_admin")
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES(%s,'operating',date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,'USD',7000)",(tenant,))
        c.execute("GRANT CONNECT ON DATABASE smarton TO vault_admin_issuer,owner_spend_approver")
    try:
        with connect('vault_admin_issuer') as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
            c.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(tenant,subject))
        with connect('owner_spend_approver') as c:c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,3000,repeat('a',64))")
    finally:
        with admin() as c:c.execute("REVOKE CONNECT ON DATABASE smarton FROM vault_admin_issuer,owner_spend_approver")
    return tenant,subject

def local_admin(db,sql_text,dbname="smarton"):
    return call("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1",
                "-U",ADMIN,"-d",dbname,"-c",sql_text).decode().strip()

def main():
    if os.environ.get("SMARTON_STRATEGY_READER_KEY_START_DISPOSABLE_ONLY")!="yes" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable review only")
    app_image,key_image=sys.argv[1:]
    suffix=secrets.token_hex(5);net="all19-reader-"+suffix;db=net+"-db";app=net+"-app";keybox=net+"-key"
    try:
      with tempfile.TemporaryDirectory(prefix="strategy-reader-key-") as td, ExitStack() as stack:
        root=Path(td);root.chmod(0o700)
        operator_roles={"customer_strategy_starter","customer_strategy_dispatcher"}
        fixture_boundary.CLOSED=tuple(fixture_boundary.CLOSED)+tuple(sorted(operator_roles-set(fixture_boundary.CLOSED)))
        certs(root)
        # Bootstrap scratch DB on loopback only. Restore exact private network
        # HBA and remove bridge attachment before actual reader startup.
        call("docker","run","--pull=never","-d","--name",db,"--network","bridge",
             "--publish","127.0.0.1:55443:5432","-e","POSTGRES_USER="+ADMIN,
             "-e","POSTGRES_DB=postgres","-e","POSTGRES_HOST_AUTH_METHOD=trust",PG)
        for _ in range(120):
            try:
                with psycopg.connect(**ADDR,user=ADMIN,dbname="postgres",connect_timeout=1):pass
                break
            except psycopg.Error:time.sleep(.3)
        else:raise AssertionError("scratch PG setup timeout")
        passwords,connect,admin,setup_count=install()
        tenant,subject=seed(connect,admin)
        passwords['vault_writer']=secrets.token_hex(32)
        with admin() as c:
            c.execute(sql.SQL('ALTER ROLE vault_writer PASSWORD {}').format(sql.Literal(passwords['vault_writer'])))
            c.execute('GRANT CONNECT ON DATABASE smarton TO vault_writer')
            check('actual_deepseek_role_kept_dormant',c.execute("SELECT rolpassword IS NULL AND NOT has_database_privilege(rolname,current_database(),'CONNECT') FROM pg_authid WHERE rolname='deepseek_vault_writer'").fetchone()==(True,))
            operator_passwords={r:"fixture_"+secrets.token_hex(24) for r in operator_roles}
            for role,password in operator_passwords.items():
                c.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
                check("operator_no_connect_before_customer_click_"+role,c.execute("SELECT NOT has_database_privilege(%s,current_database(),'CONNECT')",(role,)).fetchone()==(True,))
        with admin() as c:
            check("actual_prospective_catalog_exact_19_connect_roles",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND has_database_privilege(rolname,current_database(),'CONNECT')",(sorted(CUSTOMER_ROLES),)).fetchone()==(19,))
        call("docker","network","create","--internal","--subnet","172.30.194.0/24","--gateway","172.30.194.1",net)
        call("docker","network","connect","--alias",DB_HOST,net,db)
        # Private server/client certificate authority pinned by unchanged app.
        for name in ("server.crt","server.key","customer-client-ca.pem"):
            call("docker","cp",str(root/name),db+":/tmp/"+name)
        call("docker","exec",db,"/bin/sh","-ec","chown postgres:postgres /tmp/server.crt /tmp/server.key /tmp/customer-client-ca.pem; chmod 600 /tmp/server.key; chmod 644 /tmp/server.crt /tmp/customer-client-ca.pem")
        for param,value in (("ssl","on"),("ssl_cert_file","/tmp/server.crt"),("ssl_key_file","/tmp/server.key"),("ssl_ca_file","/tmp/customer-client-ca.pem")):
            local_admin(db,"ALTER SYSTEM SET "+param+"='"+value+"'","postgres")
        hba="local all all trust\n"+"".join("hostssl smarton "+r+" 172.30.194.0/24 scram-sha-256 clientcert=verify-full clientname=CN\n" for r in sorted(set(CUSTOMER_ROLES)|{"vault_writer"}|operator_roles))+"host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n"
        call("docker","exec","-i","-u","postgres",db,"/bin/sh","-ec",'f=$(psql -U "$POSTGRES_USER" -d postgres -Atc "SHOW hba_file"); cat > "$f"',data=hba.encode())
        local_admin(db,"SELECT pg_reload_conf()","postgres")
        for _ in range(60):
            if local_admin(db,"SHOW ssl","postgres")=="on":break
            time.sleep(.25)
        else:raise AssertionError("private scratch TLS not active")
        # Local admin remains disposable in-container only; no network admin.
        try:
            with psycopg.connect(**ADDR,user=ADMIN,dbname=DB,connect_timeout=3):pass
        except psycopg.Error:check("scratch_host_admin_tcp_closed",True)
        else:raise AssertionError("scratch host admin network remained open")
        call("docker","network","disconnect","-f","bridge",db)
        check("scratch_db_only_private_internal_network",set(json.loads(call("docker","inspect",db))[0]["NetworkSettings"]["Networks"])=={net})
        # Separate new split-profile OpenAI key service; reader receives only
        # fixed private route + gateway cert, never writer/master credentials.
        def mount_dir(label,files):
            folder=root/label;folder.mkdir(mode=0o700)
            stack.callback(lambda p=folder:subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(p)],capture_output=True,timeout=10))
            for n,data in files.items():private(folder/n,data)
            call("sudo","chown","-R","0:65534",str(folder));call("sudo","chmod","0750",str(folder))
            for n in files:call("sudo","chmod","0440",str(folder/n))
            return folder
        key_ip="172.30.194.253";ga=Authority()
        key_server_cert,key_server_key=ga.pair(KEY_SNI,ExtendedKeyUsageOID.SERVER_AUTH,(KEY_SNI,))
        gateway_pem,gateway_key=ga.pair("customer-key-gateway",ExtendedKeyUsageOID.CLIENT_AUTH)
        pin=lambda pem:sha256(x509.load_pem_x509_certificate(pem).public_bytes(Encoding.DER)).hexdigest()
        scope={"tenant":tenant,"subject":subject,"masterKeyVersion":"fixture-1","privateBind":key_ip,"gatewayCertificateSha256":pin(gateway_pem)}
        keys=mount_dir("split-key-service",{"scope.json":json.dumps(scope).encode(),"db-password":passwords["vault_writer"].encode(),"db-client.pem":(root/"vault_writer.crt").read_bytes(),"db-client.key":(root/"vault_writer.key").read_bytes(),"db-ca.pem":(root/"server-ca.pem").read_bytes(),"master.key":secrets.token_bytes(32),"view.key":secrets.token_bytes(32),"gateway-ca.pem":ga.pem,"server.pem":key_server_cert,"server.key":key_server_key})
        route=mount_dir("split-key-route",{"route.json":json.dumps({"privateAddress":key_ip,"serverCertificateSha256":pin(key_server_cert)}).encode(),"server-ca.pem":ga.pem,"gateway.pem":gateway_pem,"gateway.key":gateway_key})
        call("docker","run","--pull=never","-d","--name",keybox,"--network",net,"--ip",key_ip,"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","-e","SMARTON_STRATEGY_KEY_ENROLLMENT_ENABLE=1","-v",str(keys)+":/run/secrets/smarton-strategy-key-enrollment:ro",key_image)
        for _ in range(100):
            ki=json.loads(call("docker","inspect",keybox))[0]
            if not ki["State"]["Running"]:raise AssertionError("split strategy key service unavailable")
            try:
                with socket.create_connection((key_ip,8444),timeout=1):break
            except OSError:time.sleep(.25)
        else:raise AssertionError("split key service readiness")
        check("actual_split_strategy_key_nonroot_private",ki["Config"]["User"]=="65534:65534" and ki["HostConfig"]["ReadonlyRootfs"] and not ki["HostConfig"]["PortBindings"])
        # Synthetic pinned issuer TLS, no external DNS resolution.
        secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret);authority=Authority()
        ca=private(root/"issuer-ca.pem",authority.pem);ca.chmod(0o644)
        cert,key=authority.pair(IDP,ExtendedKeyUsageOID.SERVER_AUTH,(IDP,))
        certfile=private(root/"issuer.pem",cert);keyfile=private(root/"issuer.key",key)
        policy={"issuer":ISSUER,"authorization_endpoint":ISSUER+"/authorize","token_endpoint":ISSUER+"/token",
                "jwks_endpoint":ISSUER+"/jwks","client_id":CLIENT,"provider_ref":"smarton-customer",
                "keys":{"k1":idp.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
                "bindings":{"customer":{"tenant":tenant,"subject":subject},"other-tenant":{"tenant":"unbound-fixture","subject":subject}},
                "mfa_acr":[ACR]}
        b64=lambda b:base64.b64encode(b).decode()
        env={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1",
             "SMARTON_ORIGIN":ORIGIN,"SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt",
             "SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0","SMARTON_PROFILE_ENABLE":"1",
             "SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1",
             "SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1",
             "SMARTON_A13_CUSTOMER_ENABLE":"1","SMARTON_A13_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GM_READINESS_ENABLE":"1","SMARTON_GM_READINESS_READ_AUTHORIZED":"1",
             "SMARTON_GM_FINAL_STATUS_ENABLE":"1","SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED":"1",
             "SMARTON_GM_CUSTOMER_DRAFT_ENABLE":"1","SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED":"1","SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1",
             "SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED":"1",
             "SMARTON_RAILWAY_DB_CA_B64":b64((root/"server-ca.pem").read_bytes()),
             "SMARTON_CUSTOMER_OIDC_POLICY_B64":b64(json.dumps(policy,separators=(",",":")).encode()),
             "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":b64(secret.encode()),
             "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":b64(secrets.token_bytes(32)),
             "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32)),
             "SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE":"1"}
        for role in sorted(CUSTOMER_ROLES):
            r=role.upper()
            env["SMARTON_RAILWAY_DB_CLIENT_"+r+"_CERT_B64"]=b64((root/(role+".crt")).read_bytes())
            env["SMARTON_RAILWAY_DB_CLIENT_"+r+"_KEY_B64"]=b64((root/(role+".key")).read_bytes())
            env["SMARTON_DB_"+r]=f"host={DB_HOST} port=5432 dbname=smarton user={role} password={passwords[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem"
        check("actual_role_dsn_inventory_exact_19",len([k for k in env if k.startswith("SMARTON_DB_")])==19 and len([k for k in env if k.startswith("SMARTON_RAILWAY_DB_CLIENT_")])==38)
        appenv=private(root/"app.env","".join(k+"="+v+"\n" for k,v in env.items()).encode())
        gateway="172.30.194.1"
        with served(gateway,idp,str(certfile),str(keyfile)):
            call("docker","run","-d","--pull=never","--name",app,"--network",net,"--read-only","--cap-drop","ALL",
                 "--security-opt","no-new-privileges","--tmpfs","/run/secrets:uid=65534,gid=65534,mode=0700",
                 "--tmpfs","/tmp:mode=1777","--add-host",IDP+":"+gateway,"-v",str(ca)+":/etc/ssl/certs/ca-certificates.crt:ro",
                 "-v",str(route)+":/run/smarton-key-gateway:ro","--env-file",str(appenv),app_image)
            info=json.loads(call("docker","inspect",app))[0]
            check("actual_nonroot_private_customer_image",info["Config"]["User"]=="65534:65534" and info["HostConfig"]["ReadonlyRootfs"] and not info["HostConfig"]["PortBindings"] and set(info["NetworkSettings"]["Networks"])=={net})
            address=info["NetworkSettings"]["Networks"][net]["IPAddress"]
            def ask(path,host=HOST,headers=None,method="GET",body=None):
                c=http.client.HTTPConnection(address,8080,timeout=10)
                try:
                    c.request(method,path,body=body,headers={"Host":host,**({"X-Forwarded-Proto":"https","X-Forwarded-For":"192.0.2.1"} if host==HOST else {}),**(headers or {})});r=c.getresponse();return r.status,r.getheaders(),r.read()
                finally:c.close()
            for _ in range(150):
                try:
                    if ask("/health","healthcheck.railway.app")[0]==200:break
                except OSError:pass
                if not json.loads(call("docker","inspect",app))[0]["State"]["Running"]:raise AssertionError("actual all19 reader failed startup")
                time.sleep(.3)
            else:raise AssertionError("all19 reader health timeout")
            check("actual_all19_unchanged_reader_health",True)
            check("actual_all19_unchanged_reader_ready",ask("/ready")[0]==200)
            check("native_brand_exact_private_dns_mapping",call("docker","exec",app,"/usr/bin/python3","-Ic","import socket;print(socket.gethostbyname('identity.smarton.4you-tech.com'))").decode().strip()==gateway)
            check("actual_no_session_before_login",ask("/v1/session/status")[0]==401)
            ctx=ssl.create_default_context(cafile=str(ca))
            class FixtureHTTPS(http.client.HTTPSConnection):
                def connect(self):self.sock=ctx.wrap_socket(socket.create_connection((gateway,443),timeout=8),server_hostname=IDP)
            def fixture(method,target,body=None):
                c=FixtureHTTPS(IDP,443,timeout=8,context=ctx)
                try:
                    c.request(method,target,body=body,headers={"Content-Type":"application/x-www-form-urlencoded"} if body else {});r=c.getresponse();return r.status,r.getheaders(),r.read()
                finally:c.close()
            def login(who,wanted):
                cookies={};strict_names=set()
                def remember(headers):
                    for name,value in headers:
                        if name.lower()=="set-cookie":
                            jar=SimpleCookie();jar.load(value)
                            for k,m in jar.items():
                                cookies[k]=m.value
                                if m["samesite"].lower()=="strict":strict_names.add(k)
                def browser_headers(site="same-origin"):
                    values="; ".join(k+"="+v for k,v in cookies.items() if site!="cross-site" or k not in strict_names)
                    return {"Sec-Fetch-Site":site,**({"Cookie":values} if values else {})}
                before=len(idp.exchanges)
                status,headers,_=ask("/login",headers=browser_headers("none"))
                check("actual_browser_generation_bootstrap_"+who,status==303 and next((v for k,v in headers if k.lower()=="location"),"")=="/login")
                remember(headers)
                status,headers,_=ask("/login",headers=browser_headers())
                location=next((v for k,v in headers if k.lower()=="location"),"")
                check("actual_oidc_challenge_"+who,status==303 and location.startswith(ISSUER+"/authorize?"))
                remember(headers)
                u=urlsplit(location);status,_,html=fixture("GET",u.path+"?"+u.query)
                ticket=re.search(rb'name="ticket" value="([A-Za-z0-9_-]+)"',html)
                check("isolated_idp_exact_pkce_authorize_"+who,status==200 and ticket is not None)
                status,h,_=fixture("POST","/approve",urlencode({"ticket":ticket.group(1).decode(),"who":who}))
                loc=next((v for k,v in h if k.lower()=="location"),"")
                check("fixture_approval_redirect_"+who,status==303 and loc.startswith(ORIGIN+"/oidc/callback?"))
                u=urlsplit(loc);target=u.path+"?"+u.query
                status,h,_=ask(target,headers=browser_headers("cross-site"))
                check("signed_callback_verdict_"+who,status==wanted)
                check("valid_pkce_exchange_no_cookie_to_idp_"+who,len(idp.exchanges)==before+1 and idp.exchanges[-1] is True and idp.visits[-1]==(True,False))
                status,_,body=ask("/v1/session/status",headers=browser_headers())
                value=json.loads(body)
                if wanted==303:
                    check("approved_fixture_session_authenticated",status==200 and value.get("authenticated") is True and isinstance(value.get("viewTag"),str))
                    check("approved_callback_redirect",next((v for k,v in h if k.lower()=="location"),"")=="/customer/")
                else:
                    check("revoked_fixture_session_unauthenticated",status==401 and value=={"authenticated":False})
                check("one_shot_callback_replay_"+who,ask(target,headers=browser_headers("cross-site"))[0] in (403,409) and len(idp.exchanges)==before+1)
                return browser_headers,value.get("viewTag")
            approved_headers,tag=login("customer",303)
            revoked_headers,_=login("other-tenant",403)

            check("actual_wrong_subject_denied",ask("/v1/customer/strategy/request-status",headers=revoked_headers())[0]==401)
            kp="/customer/keys/"
            status,_,kb=ask(kp+"status",headers=approved_headers())
            check("actual_same_catalog_key_status",status==200 and json.loads(kb)["configured"] is False)
            check("actual_same_catalog_other_subject_key_denied",ask(kp+"status",headers=revoked_headers())[0]==403)
            key_tag=json.loads(kb)["viewTag"];fake_key="sk-fixture-"+secrets.token_urlsafe(35)
            write_headers={**approved_headers(),"Origin":ORIGIN,"Content-Type":"application/json","X-Smarton-Key-CSRF":"1","X-Smarton-Key-View":key_tag}
            write_body=lambda n:json.dumps({"apiKey":fake_key,"monthlyCapMinor":n,"consent":True}).encode()
            check("actual_same_catalog_shared_cap_over_denied",ask(kp+"rotate",method="POST",headers=write_headers,body=write_body(7001))[0]==403)
            check("actual_same_catalog_key_rotation",ask(kp+"rotate",method="POST",headers=write_headers,body=write_body(7000))[0]==200)
            status,_,kb=ask(kp+"status",headers=approved_headers())
            check("actual_same_catalog_key_status_secret_free",status==200 and json.loads(kb)["configured"] is True and json.loads(kb)["monthlyCapMinor"]==7000 and fake_key.encode() not in kb)
            read_headers={**approved_headers(),"X-Smarton-Session-View":tag}
            def read(path):
                result=ask(path,headers=read_headers)
                return result[0],json.loads(result[2])
            state="/v1/customer/strategy/request-status";draft="/v1/customer/strategy/approved-draft"
            check("customer_actual_request_none",read(state)==(200,{"state":"NONE"}))
            check("customer_actual_no_accepted_draft",read(draft)==(404,{}))
            status,value=read("/v1/customer/strategy/final-status")
            check("customer_actual_final_status_not_accepted",status==200 and value.get("state")!="ACCEPTED_SHOWN" and value.get("generationAuthorized") is False and value.get("executionAuthorized") is False)
            status,value=read("/v1/observations/gm/readiness")
            check("customer_actual_gm_readiness_not_ready",status==200 and value.get("allEvidenceReady") is False and value.get("generationAuthorized") is False)
            check("customer_actual_a13_read_no_approved_evidence",read("/v1/observations/a13/latest")==(404,{}))
            req="/v1/customer/strategy/request";key=secrets.token_hex(24)
            request_headers={**read_headers,"Origin":ORIGIN,"X-Smarton-CSRF":"1","X-Smarton-Request-Key":key}
            response=ask(req,headers=request_headers,method="POST")
            check("customer_actual_strategy_request_committed",response[0]==202 and json.loads(response[2])=={"status":"QUEUED"})
            check("customer_actual_strategy_request_queued",read(state)==(200,{"state":"QUEUED"}))
            check("customer_actual_no_fake_draft_after_request",read(draft)==(404,{}))
            check("customer_actual_other_subject_still_denied",ask(state,headers=revoked_headers())[0]==401)
            check("actual_no_provider_or_queue_jobs",local_admin(db,"SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch)::text||'|'||(SELECT count(*) FROM snapshot_v1.queue_job)::text")=="0|0")
            check("actual_no_activated_strategy_worker_roles",local_admin(db,"SELECT count(*) FROM pg_roles WHERE rolname IN ('customer_strategy_starter','customer_strategy_dispatcher','customer_strategy_limit_admin','gm_display_approver','role_attempt_runtime') AND has_database_privilege(rolname,current_database(),'CONNECT')")=="0")
            # Root FD operator fixture in distinct nonroot OS processes,
            # exact reviewed START/round methods over role-specific mTLS.
            db_private=json.loads(call("docker","inspect",db))[0]["NetworkSettings"]["Networks"][net]["IPAddress"]
            call("sudo","tee","-a","/etc/hosts",data=(db_private+" "+DB_HOST+"\n").encode())
            check("actual_operator_private_exact_db_dns",{x[4][0] for x in socket.getaddrinfo(DB_HOST,5432,type=socket.SOCK_STREAM)}=={db_private})
            def operator(mode,variant="normal"):
                role="customer_strategy_starter" if mode=="start" else "customer_strategy_dispatcher"
                plan={"purpose":"customer-strategy-operator-once-v1","mode":mode,"subject":subject,"expires_at":int(time.time())+180}
                if mode=="start":plan.update(request_key=key,minutes=240)
                else:plan.update(tenant=tenant)
                inp={"fixture":"disposable-strategy-operator-mtls-v1","plan":plan,"variant":variant,
                     "password":operator_passwords[role],"ca":(root/"server-ca.pem").read_text(),
                     "cert":(root/(role+".crt")).read_text(),"key":(root/(role+".key")).read_text()}
                answer=json.loads(call("sudo","-n",sys.executable,"-B",str(ROOT/"tests/postgres/customer_strategy_operator_root_fixture.py"),data=json.dumps(inp).encode(),timeout=90))
                check("actual_root_fd_operator_"+mode+"_"+variant+"_"+str(len(CHECKS)),answer.get("actual_root_fd_process") is True)
                return answer.get("outcome")
            local_admin(db,"GRANT CONNECT ON DATABASE smarton TO customer_strategy_starter,customer_strategy_dispatcher,customer_strategy_limit_admin")
            try:
                check("actual_operator_wrong_uid_denied",operator("start","wrong_uid")=="HOLD")
                check("actual_start_before_independent_window_denied",operator("start")=="REFUSED")
                win=call("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-U","customer_strategy_limit_admin","-d","smarton","-c","SELECT snapshot_v1.set_customer_strategy_run_window(240,clock_timestamp()+interval '1 day')").decode().strip()
                check("actual_independent_synthetic_window_approved",win=="1")
                check("actual_same_browser_request_start",operator("start")=="STARTED")
                check("actual_same_browser_start_replay_closed",operator("start")=="ALREADY")
                check("actual_same_browser_dispatch_round",operator("round")=="STARTED")
                stages=local_admin(db,"SELECT string_agg(x.stage||'|'||j.state,',' ORDER BY x.stage) FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key)")
                check("actual_same_product_exact_five_planned_jobs",stages=="A01|PLANNED,A02|PLANNED,A13|PLANNED,A14|PLANNED,GM|PLANNED")
                check("actual_same_product_customer_working",read(state)==(200,{"state":"WORKING"}))
                check("actual_same_product_no_fake_accepted_draft",read(draft)==(404,{}))
                check("actual_same_product_no_provider_grant_dispatch",local_admin(db,"SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch)::text||'|'||(SELECT count(*) FROM snapshot_v1.production_provider_approval)::text||'|'||(SELECT count(*) FROM snapshot_v1.role_attempt_grant)::text")=="0|0|0")
            finally:
                local_admin(db,"REVOKE CONNECT ON DATABASE smarton FROM customer_strategy_starter,customer_strategy_dispatcher,customer_strategy_limit_admin; ALTER ROLE customer_strategy_starter PASSWORD NULL; ALTER ROLE customer_strategy_dispatcher PASSWORD NULL")
            check("actual_operator_roles_closed_after_one_shot",local_admin(db,"SELECT count(*) FROM pg_roles WHERE rolname IN ('customer_strategy_starter','customer_strategy_dispatcher','customer_strategy_limit_admin') AND has_database_privilege(rolname,current_database(),'CONNECT')")=="0")

        print(json.dumps({"passed":len(CHECKS),"checks":CHECKS,"failed":0,"schemaSetupChecksSeparate":setup_count,
                          "actualReaderImage":True,"actualNewSplitKeyService":True,"actualIndependentStartAndRound":True,"configuredReaderRoles":19,"actualScopedRequest":True,
                          "actualAcceptedDraft":False,"actualNativeIdp":False,"privatePinnedBrandedIssuerFixture":True,
                          "actualManagedDBProfile":False,"actualProvider":False,"realCustomer":False,
                          "externalCalls":0,"providerCalls":0,"production":False},sort_keys=True))
    finally:
        for name in (app,keybox,db):subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=30)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=30)
if __name__=="__main__":main()
