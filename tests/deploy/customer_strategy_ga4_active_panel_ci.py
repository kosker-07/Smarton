"""Disposable same prospective catalog: native consent + actual three-role local
collector + same all-19 nonroot customer image/Chromium. No real Google, paid
provider, key activation, actual customer, live host, or installer claim.

The already-reviewed dormant installation and native collector fixture are
source-pinned, then only their *fixture* bootstrap is adapted. The application
files, collector/consent operator, provider transport, SQL proposals, HBA
runtime checks and product reader are unchanged. Browser reads actual receipt.
"""
from __future__ import annotations
from contextlib import ExitStack
from hashlib import sha1,sha256
from pathlib import Path
from urllib.parse import urlsplit
import base64,http.client,ipaddress,inspect,json,os,re,secrets,socket,subprocess,sys,tempfile,time
from psycopg import sql
import psycopg
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/"tests/postgres"))
import customer_strategy_ga4_dormant_pair_ci as dormant
import signed_in_customer_flow as front
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES

DBBOX="ga4-core-preflight-pg"
ADMIN="smarton_ci"
DATABASENAME="smarton"
DBHOST="smarton-customer-db.railway.internal"
IDP="identity.smarton.4you-tech.com"
HOST="smarton.4you-tech.com"
NETWORK="172.30.196.0/24"
GATEWAY="172.30.196.1"
COLLECTOR_SRC="e83cb49d184cc366e04c3e46672c242e3aac3dc0"
DORMANT_SRC="64f68b7205ffbe3e01de5404c40171436eb349a8"
BROWSER_SRC="85cc1c37108e6b3a99e565c361f76f39d4b63c60"
OPERATORS=frozenset(("snapshot_owner","snapshot_seed","connector_seed","ga4_binding_approver","connector_revoker"))
SIX=frozenset(dormant.ROLES)
PANEL=None
CHECKS=[]

def check(name,actual,expected=True):
    if name in CHECKS or actual!=expected:
        raise AssertionError(name+" unexpected result: "+repr(actual)[:180])
    CHECKS.append(name)

def cmd(*args,data=None,timeout=90):
    result=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    if result.returncode:raise RuntimeError("fixture command failed: "+str(args[:2])+" "+result.stderr.decode(errors="replace")[-500:])
    return result.stdout

def pinned(path,blob):
    raw=(ROOT/path).read_bytes()
    if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=blob:
        raise RuntimeError("exact fixture source pin: "+path)
    return raw.decode()

def safety():
    if (os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("GITHUB_REPOSITORY")!="kosker-07/Smarton"
        or os.environ.get("SMARTON_GA4_ACTIVE_PANEL_DISPOSABLE_ONLY")!="yes"
        or os.environ.get("CORE_CONSENT_NATIVE_REVIEW")!="yes"
        or (os.environ.get("PGHOST"),os.environ.get("PGPORT"),os.environ.get("PGUSER"),os.environ.get("PGPASSWORD"))
          !=("127.0.0.1","5432",ADMIN,"core_preflight_disposable_test_only")):
        raise RuntimeError("fresh combined scratch CI only")
    box=json.loads(cmd("docker","inspect",DBBOX))[0]
    if box["Name"]!="/"+DBBOX or box["HostConfig"]["PortBindings"]!={"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"5432"}]}:
        raise RuntimeError("fixture DB must publish loopback only")
    return box

def bootstrap(pg,pem):
    """The exact 65+29 dormant fixture first, with scratch bootstrap roles."""
    global PANEL
    safety()
    base=dormant.base
    base.ADDR={"host":"127.0.0.1","port":5432,"sslmode":"disable"}
    os.environ["SMARTON_STRATEGY_READER_KEY_START_DISPOSABLE_ONLY"]="yes"
    passwords,connect,admin,setup=dormant.install()
    # The already-reviewed consent surface is intentionally restricted to
    # fictional Lale/Okur. Use that exact fixture customer in BOTH services,
    # without altering the product guard or the prior reader source.
    seed_source=inspect.getsource(base.seed)
    anchor='tenant,subject,owner,operator="strategy-fixture","synthetic-customer","synthetic-owner","synthetic-operator"'
    if seed_source.count(anchor)!=1:raise AssertionError("exact fixture seed identity")
    seed_ns=dict(vars(base))
    exec(compile(seed_source.replace(anchor,'tenant,subject,owner,operator="Lale","Okur","synthetic-owner","synthetic-operator"',1),"<scratch consent-bound seed>","exec"),seed_ns)
    tenant,subject=seed_ns["seed"](connect,admin)
    check("combined_exact_shared_consent_customer_fixture",(tenant,subject),("Lale","Okur"))
    check("combined_exact_dormant_install_before_activation",len(dormant.CHECKS),29)
    other_subject="synthetic-other-person"
    other_tenant="synthetic-other-tenant"
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(other_tenant,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'viewer',true),(%s,%s,'viewer',true)",(tenant,other_subject,other_tenant,subject))
        host_ip=ipaddress.ip_address(c.execute("SELECT inet_client_addr()::text").fetchone()[0].split("/")[0])
        if host_ip.version!=4:raise AssertionError("fixture ipv4 bootstrap")
        check("combined_actual_schema_history",c.execute("SELECT count(*),max(version) FROM snapshot_v1.schema_migrations").fetchone(),(23,"024_a13_ga4_source_lineage"))
        check("combined_no_initial_ga4_receipt",c.execute("SELECT count(*) FROM snapshot_v1.ga4_live_observation").fetchone(),(0,))
        check("combined_no_initial_attempt_or_provider",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0))
        # The existing 19 reader identities already have individual passwords.
        # Only these explicit temporary fixture setup+six collector roles gain
        # CONNECT after the dormant proof. No strategy worker/provider grants.
        for role in sorted(OPERATORS|SIX):
            password=secrets.token_hex(32)
            passwords[role]=password
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
    pg.ROLES.update(passwords)
    # Native collector retains its actual host-local, certificate-only six DB
    # role connections. The customer app uses a distinct internal network and
    # exact 19 client certificates. Host scratch setup logins are explicit.
    dest=host_ip.compressed+"/32"
    hba=("local all all trust\n"
        +"".join("hostssl smarton "+r+" "+dest+" scram-sha-256 clientcert=verify-full clientname=CN\n" for r in sorted(SIX))
        +"".join("hostssl smarton "+r+" "+NETWORK+" scram-sha-256 clientcert=verify-full clientname=CN\n" for r in sorted(CUSTOMER_ROLES))
        +"".join("host all "+r+" "+dest+" scram-sha-256\n" for r in sorted(OPERATORS|{ADMIN}))
        +"host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n")
    cmd("docker","exec","-i","-u","postgres",DBBOX,"sh","-ec",'f=$(psql -U smarton_ci -d postgres -Atc "SHOW hba_file"); cat > "$f"',data=hba.encode())
    cmd("docker","exec","-u","postgres",DBBOX,"psql","-XAtw","-U",ADMIN,"-d","postgres","-v","ON_ERROR_STOP=1","-c","SELECT pg_reload_conf()")
    for _ in range(60):
        try:
            with pg.connect(ADMIN,pg.ADMIN_PASSWORD) as db:
                check("combined_actual_tls_server_on",db.execute("SHOW ssl").fetchone(),("on",))
            break
        except psycopg.OperationalError:time.sleep(.25)
    else:raise AssertionError("fixture TLS reload")
    # Prove no legacy fallback on one of the exact six and no direct reader
    # access from the operator's host-local route.
    for role in ("ga4_core_execution_source","ga4_customer_reader"):
        try:
            with psycopg.connect(host="127.0.0.1",port=5432,dbname="smarton",user=role,password=passwords[role],sslmode="disable",connect_timeout=3):pass
        except psycopg.OperationalError:check("combined_password_only_denied_"+role,True)
        else:raise AssertionError("combined password-only route admitted")
    PANEL=Panel(pg,pem,passwords,tenant,subject,other_tenant,other_subject,setup)
    # Do not pass our scratch gates as ambient authority to the exact
    # consent operator. Its own default-off/strict environment stays intact.
    os.environ.pop("SMARTON_GA4_ACTIVE_PANEL_DISPOSABLE_ONLY")
    os.environ.pop("SMARTON_STRATEGY_READER_KEY_START_DISPOSABLE_ONLY")
    return tenant,subject

class Panel:
    def __init__(self,pg,pem,passwords,tenant,subject,other_tenant,other_subject,setup):
        self.pg,self.pem,self.passwords=pg,pem,passwords
        self.tenant,self.subject=tenant,subject
        self.other_tenant,self.other_subject=other_tenant,other_subject
        self.setup=setup;self.stack=ExitStack();self.page=None;self.receipt=None
        self.net="combined-ga4-reader-"+secrets.token_hex(4)
        self.box=self.net+"-app"
        self.tmp=Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="combined-ga4-panel-")))
        self.tmp.chmod(0o700)

    def admin(self,q,args=()):
        with self.pg.admin_connect("smarton") as db:
            return db.execute(q,args).fetchall()

    def cleanup(self):
        self.stack.close()

    def retire(self):
        with self.pg.admin_connect("smarton") as c:
            for role in sorted(SIX|(OPERATORS-{"snapshot_owner"})):
                c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(role)))
                c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(role)))
            c.execute("ALTER ROLE snapshot_owner PASSWORD NULL")
            check("combined_six_GA4_fixture_authorities_retired",c.execute("SELECT count(*) FROM pg_authid r WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(r.oid, 'smarton','CONNECT')",(sorted(SIX),)).fetchone(),(6,))
            c.commit()

    def certs(self):
        for role in sorted(CUSTOMER_ROLES):
            prefix=self.pem/role
            if any(p.exists() for p in (prefix.with_suffix(".key"),prefix.with_suffix(".crt"))):
                raise AssertionError("reader certificate may not share collector key")
            cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+role,"-keyout",str(prefix)+".key","-out",str(prefix)+".csr")
            cmd("openssl","x509","-req","-days","1","-in",str(prefix)+".csr","-CA",str(self.pem/"ca.pem"),"-CAkey",str(self.pem/"ca.key"),"-CAserial",str(self.pem/"ca.srl"),"-extfile",str(self.pem/"client.ext"),"-out",str(prefix)+".crt")
            Path(str(prefix)+".key").chmod(0o600)
        pins={sha256(x509.load_pem_x509_certificate((self.pem/(r+".crt")).read_bytes()).public_bytes(Encoding.DER)).hexdigest() for r in sorted(CUSTOMER_ROLES|SIX)}
        check("combined_distinct_19_plus_six_mtls_certificates",len(pins),25)

    def start(self):
        self.certs()
        cmd("docker","network","create","--internal","--subnet",NETWORK,"--gateway",GATEWAY,self.net)
        self.stack.callback(lambda:subprocess.run(["docker","network","rm",self.net],capture_output=True,timeout=30))
        cmd("docker","network","connect","--alias",DBHOST,self.net,DBBOX)
        self.stack.callback(lambda:subprocess.run(["docker","network","disconnect","-f",self.net,DBBOX],capture_output=True,timeout=30))
        front.IDP=IDP;front.ISSUER="https://"+IDP
        front.AT={HOST:"127.41.7.3",IDP:GATEWAY}
        self.idp_secret=secrets.token_urlsafe(32)
        self.idp=front.TestIdentityProvider(self.idp_secret)
        ca=front.Authority()
        cert,key=ca.pair(IDP,ExtendedKeyUsageOID.SERVER_AUTH,(IDP,))
        browser_cert,browser_key=ca.pair(HOST,ExtendedKeyUsageOID.SERVER_AUTH,(HOST,))
        for name,data in (("issuer-ca.pem",ca.pem),("issuer.pem",cert),("issuer.key",key),("edge.pem",browser_cert),("edge.key",browser_key)):
            (self.tmp/name).write_bytes(data);(self.tmp/name).chmod(0o600)
        # The host fixture has a separate synthetic signed customer issuer at
        # the internal reader gateway; the native consent issuer remains at
        # its existing 127.0.0.2 test route and is never reused as customer login.
        (self.tmp/"issuer-ca.pem").chmod(0o644)
        policy={"issuer":front.ISSUER,"authorization_endpoint":front.ISSUER+"/authorize","token_endpoint":front.ISSUER+"/token",
                "jwks_endpoint":front.ISSUER+"/jwks","client_id":front.CLIENT,"provider_ref":"smarton-customer",
                "keys":{"k1":self.idp.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
                "bindings":{"customer":{"tenant":self.tenant,"subject":self.subject},
                            "other-tenant":{"tenant":self.other_tenant,"subject":self.subject},
                            "stranger":{"tenant":self.tenant,"subject":self.other_subject}},
                "mfa_acr":[front.ACR]}
        b64=lambda b:base64.b64encode(b).decode()
        env={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1","SMARTON_ORIGIN":front.ORIGIN,
             "SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt","SMARTON_DELIVERY_AUTHORIZED":"0",
             "SMARTON_GA4_ENABLE":"0","SMARTON_PROFILE_ENABLE":"1","SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1","SMARTON_A13_CUSTOMER_ENABLE":"1","SMARTON_A13_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GM_READINESS_ENABLE":"1","SMARTON_GM_READINESS_READ_AUTHORIZED":"1","SMARTON_GM_FINAL_STATUS_ENABLE":"1","SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED":"1",
             "SMARTON_GM_CUSTOMER_DRAFT_ENABLE":"1","SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED":"1","SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1",
             "SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED":"1",
             "SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1",
             "SMARTON_RAILWAY_DB_CA_B64":b64((self.pem/"ca.pem").read_bytes()),
             "SMARTON_CUSTOMER_OIDC_POLICY_B64":b64(json.dumps(policy,separators=(",",":")).encode()),"SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":b64(self.idp_secret.encode()),
             "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":b64(secrets.token_bytes(32)),"SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32))}
        for role in sorted(CUSTOMER_ROLES):
            upper=role.upper()
            env["SMARTON_RAILWAY_DB_CLIENT_"+upper+"_CERT_B64"]=b64((self.pem/(role+".crt")).read_bytes())
            env["SMARTON_RAILWAY_DB_CLIENT_"+upper+"_KEY_B64"]=b64((self.pem/(role+".key")).read_bytes())
            env["SMARTON_DB_"+upper]=f"host={DBHOST} port=5432 dbname=smarton user={role} password={self.passwords[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem"
        check("combined_exact_reader_credentials_no_collector_role",{k.removeprefix("SMARTON_DB_").lower() for k in env if k.startswith("SMARTON_DB_")},set(CUSTOMER_ROLES))
        epath=self.tmp/"reader.env";epath.write_text("".join(k+"="+v+"\n" for k,v in env.items()));epath.chmod(0o600)
        self.stack.enter_context(front.served(GATEWAY,self.idp,str(self.tmp/"issuer.pem"),str(self.tmp/"issuer.key")))
        cmd("docker","run","-d","--pull=never","--name",self.box,"--network",self.net,"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
            "--tmpfs","/run/secrets:uid=65534,gid=65534,mode=0700","--tmpfs","/tmp:mode=1777",
            "--add-host",IDP+":"+GATEWAY,"-v",str(self.tmp/"issuer-ca.pem")+":/etc/ssl/certs/ca-certificates.crt:ro","--env-file",str(epath),os.environ["CORE_CUSTOMER_PANEL_IMAGE"])
        self.stack.callback(lambda:subprocess.run(["docker","rm","-f",self.box],capture_output=True,timeout=30))
        info=json.loads(cmd("docker","inspect",self.box))[0]
        check("combined_reader_image_nonroot_internal",(info["Config"]["User"],info["HostConfig"]["ReadonlyRootfs"],info["HostConfig"]["PortBindings"] or {},set(info["NetworkSettings"]["Networks"])),("65534:65534",True,{}, {self.net}))
        self.address=info["NetworkSettings"]["Networks"][self.net]["IPAddress"]
        for _ in range(120):
            try:
                if self.ask("/health",host="healthcheck.railway.app")[0]==200:break
            except OSError:pass
            if not json.loads(cmd("docker","inspect",self.box))[0]["State"]["Running"]:raise AssertionError("actual combined reader stopped")
            time.sleep(.3)
        else:raise AssertionError("combined reader startup timeout")
        check("combined_actual_all19_reader_ready",self.ask("/ready")[0],200)
        check("combined_reader_dsn_no_provider_or_admin",cmd("docker","exec",self.box,"/usr/bin/python3","-Ic","import os; print(any(x.startswith(('OPENAI_','GOOGLE_','DEEPSEEK_')) for x in os.environ), 'SMARTON_DB_SNAPSHOT_OWNER' in os.environ, 'SMARTON_DB_GA4_CORE_EXECUTION_SOURCE' in os.environ)").decode().strip(),"False False False")
        def edge(environ,start):
            headers={k[5:].replace("_","-").title():v for k,v in environ.items() if k.startswith("HTTP_") and k not in ("HTTP_HOST","HTTP_CONNECTION")}
            if int(environ.get("CONTENT_LENGTH","0") or 0):raise AssertionError("reader proof is bodyless")
            path=environ["PATH_INFO"]+("?" + environ["QUERY_STRING"] if environ["QUERY_STRING"] else "")
            status,h,body=self.ask(path,method=environ["REQUEST_METHOD"],headers=headers,host=environ["HTTP_HOST"])
            start(str(status)+" "+http.client.responses[status],[(k,v) for k,v in h if k.lower() not in ("connection","date","server")]);return [body]
        self.stack.enter_context(front.served(front.AT[HOST],edge,str(self.tmp/"edge.pem"),str(self.tmp/"edge.key")))
        pins=",".join(base64.b64encode(sha256(x509.load_pem_x509_certificate(p).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode() for p in (cert,browser_cert))
        pw=self.stack.enter_context(sync_playwright())
        self.chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+pins,"--host-resolver-rules="+",".join("MAP "+n+" "+a for n,a in front.AT.items())+",MAP * ~NOTFOUND"])
        self.stack.callback(self.chrome.close)
        before=self.enter("tr","customer")
        try:self.read(before,"empty_before_collect",None)
        finally:before.close()

    def ask(self,path,host=HOST,method="GET",headers=None):
        c=http.client.HTTPConnection(self.address,8080,timeout=25)
        try:
            c.request(method,path,headers={"Host":host,**({"X-Forwarded-Proto":"https","X-Forwarded-For":"192.0.2.1"} if host==HOST else {}),**(headers or {})})
            r=c.getresponse();return r.status,r.getheaders(),r.read()
        finally:c.close()

    def enter(self,lang,who):
        text=front.TEXT[lang];context=self.chrome.new_context(service_workers="block",locale="tr-TR" if lang=="tr" else "en-GB",reduced_motion="reduce",viewport={"width":390 if lang=="tr" else 1440,"height":900})
        page=context.new_page();page.set_default_timeout(20000)
        try:
            btn=lambda v:page.get_by_role("button",name=v,exact=True)
            page.goto(front.ORIGIN+"/customer/",wait_until="domcontentloaded");btn(text["pick"]).click();btn(text["sign_in"]).click();page.wait_for_url(front.ISSUER+"/authorize?**")
            with page.expect_navigation(url=lambda u:u.startswith(front.ORIGIN+"/")):btn(who).click()
            btn(text["sign_out"]).wait_for()
            session=page.evaluate("async()=>await fetch('/v1/session/status').then(r=>r.json())")
            if session.get("authenticated") is not True:raise AssertionError("signed fixture identity not authenticated")
            return View(context,page,lang,text)
        except BaseException:context.close();raise

    def read(self,view,label,expected):
        page=view.page;lang=view.lang;text=view.text
        btn=lambda k:page.get_by_role("button",name=k,exact=True)
        say=lambda k:page.evaluate("async ([l,k])=>(await import('/customer/locale.mjs')).text(l,k)",[lang,k])
        tag="combined_panel_"+label
        page.get_by_role("navigation").get_by_role("button",name=text["views"][8],exact=True).click()
        path="/v1/observations/ga4/latest"
        # Fetch the exact same authenticated endpoint from the real Chromium
        # page, reading bytes in JS before any navigation. CDP may not retain
        # body bytes for the separate button fetch after a view re-render.
        query=lambda p:page.evaluate("""async p=>{const s=await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json());
            const r=await fetch(p,{cache:'no-store',credentials:'same-origin',headers:{'x-smarton-session-view':s.viewTag}});
            return [r.status,await r.json()]}""",p)
        response=query(path)
        with page.expect_response(lambda r:urlsplit(r.url).path==path) as event:btn(say("ga4.read")).click()
        check(tag+"_ui_http_status",event.value.status,404 if expected is None else 200)
        if expected is None:
            check(tag+"_http",response,[404,{}])
            page.locator(".ga4-block").get_by_text(say("ga4.unavailable"),exact=True).wait_for()
            check(tag+"_no_fake_metric",page.locator('[data-ga4-key="sessions"] dd').inner_text(),say("data.no_value"))
            check(tag+"_no_stale_day",page.locator('[data-ga4-key="day"] dd').inner_text(),say("data.no_value"))
        else:
            check(tag+"_http_exact",response,[200,expected])
            page.locator(".ga4-block").get_by_text(say("ga4.observed"),exact=True).wait_for()
            check(tag+"_actual_receipt_value",page.locator('[data-ga4-key="sessions"] dd').inner_text(),str(expected["sessions"]))
            check(tag+"_actual_receipt_day",page.locator('[data-ga4-key="day"] dd').inner_text(),expected["day"])
            shown=page.evaluate("n=>new Date(n*1000).toISOString().replace('T',' ').replace('.000Z','Z')",expected["asOf"])
            check(tag+"_actual_receipt_time",page.locator('[data-ga4-key="asOf"] dd').inner_text(),shown)
        check(tag+"_responsive",page.evaluate("document.documentElement.scrollWidth<=innerWidth"),True)
        page.get_by_role("navigation").get_by_role("button",name=text["views"][5],exact=True).click()
        source_http,result=query("/v1/customer/connections/status")
        with page.expect_response(lambda r:urlsplit(r.url).path=="/v1/customer/connections/status") as event:btn(say("source.refresh")).click()
        check(tag+"_source_cards_ui_http",event.value.status,200)
        status={"state":"OBSERVED","asOf":expected["asOf"]} if expected else {"state":"NOT_VERIFIED","asOf":None}
        check(tag+"_source_cards_exact",(source_http,result["sources"]["ga4"],result["sources"]["firebase"],result["readOnly"],result["providerRequestMade"]),(200,status,status,True,False))
        for kind in ("ga4","firebase"):page.locator('[data-source-key="'+kind+'"] dd').filter(has_text=say("source.observed" if expected else "source.unverified")).wait_for()
        check(tag+"_source_cards_no_provider_action",result["providerRequestMade"],False)

    def after_collect(self,action):
        rows=self.admin("""SELECT o.day::text,o.as_of,o.total,o.receipt_sha256,f.form,p.receipt_sha256=o.receipt_sha256
          FROM snapshot_v1.ga4_core_execution_run r JOIN snapshot_v1.ga4_live_observation o ON o.receipt_sha256=r.receipt_sha256
          JOIN snapshot_v1.ga4_live_request_form f ON (f.tenant_id,f.subject,f.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256)
          JOIN snapshot_v1.ga4_live_setup_proof p ON (p.tenant_id,p.subject,p.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256)
          WHERE r.action_sha256=%s AND r.phase='APPENDED' AND o.tenant_id=%s AND o.subject=%s""",(action,self.tenant,self.subject))
        if len(rows)!=1:raise AssertionError("one actual current collector receipt required")
        day,asof,total,self.receipt,form,exact=rows[0]
        check("combined_actual_pg16_form2_receipt",(total,form,exact),(21,2,True))
        self.expected={"source":"ga4_firebase","metric":"sessions","day":day,"asOf":asof,"sessions":total}
        for lang,who,want,label in (("tr","customer",self.expected,"own_tr"),("en","customer",self.expected,"own_en"),
                                    ("en","other-tenant",None,"cross_tenant"),("tr","stranger",None,"cross_person")):
            view=self.enter(lang,who)
            try:self.read(view,label,want)
            finally:view.close()
        check("combined_exact_single_observation_after_reads",self.admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(1,)])

    def stale_and_revoke(self):
        # Consent reviewer revocation stops future collection, but ordinary
        # read grant is still current. Do not infer deletion of historical data.
        view=self.enter("en","customer")
        try:
            self.read(view,"after_consent_revoked_existing_scoped_receipt",self.expected)
            # Adversarial stale read test only, in disposable DB. Change the
            # timestamp/day of the exact actual receipt under the scratch
            # superuser with triggers bypassed, then restore exact original
            # values; this is not a new canonical observation or provider run.
            condition=(self.tenant,self.subject,self.receipt)
            with self.pg.admin_connect("smarton") as c:
                c.execute("SET session_replication_role=replica")
                check("combined_stale_fixture_exact_row",c.execute("""UPDATE snapshot_v1.ga4_live_observation SET as_of=as_of-259200, day=day-3
                     WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s""",condition).rowcount,1)
                c.commit()
            try:self.read(view,"stale_receipt_refreshed_no_old_display",None)
            finally:
                with self.pg.admin_connect("smarton") as c:
                    c.execute("SET session_replication_role=replica")
                    check("combined_stale_fixture_restore_exact_row",c.execute("""UPDATE snapshot_v1.ga4_live_observation SET as_of=%s,day=%s::date
                         WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s""",(self.expected["asOf"],self.expected["day"],*condition)).rowcount,1);c.commit()
            self.read(view,"restored_actual_receipt",self.expected)
            # A real canonical scope revocation, not an admin-made display flag.
            with self.pg.connect("connector_revoker",self.pg.ROLES["connector_revoker"]) as db:
                self.pg.bind(db,self.tenant);db.execute("SELECT set_config('smarton.connector_subject',%s,true)",(self.subject,))
                check("combined_actual_connector_grant_revoke",db.execute("""UPDATE snapshot_v1.connector_grant SET active=false WHERE tenant_id=%s AND subject=%s AND account='acct' AND source='ga4_firebase' AND generation=1""",(self.tenant,self.subject)).rowcount,1);db.commit()
            self.read(view,"canonical_connector_revoked_no_old_display",None)
            check("combined_revoked_receipt_retained",self.admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation WHERE tenant_id=%s AND subject=%s AND receipt_sha256=%s",condition),[(1,)])
            check("combined_real_provider_dispatch_remains_zero",self.admin("SELECT count(*) FROM snapshot_v1.production_dispatch"),[(0,)])
        finally:view.close()
        check("combined_customer_signed_pkce_exact_once",(set(self.idp.visits),set(self.idp.exchanges),len(self.idp.exchanges)),({(True,False)},{True},len(self.idp.visits)))

class View:
    def __init__(self,context,page,lang,text):self.context,self.page,self.lang,self.text=context,page,lang,text
    def close(self):self.context.close()

def run():
    safety()
    if len(sys.argv)!=3:raise RuntimeError("collector and actual customer image tags required")
    collector,image=sys.argv[1:]
    os.environ["CORE_CUSTOMER_PANEL_IMAGE"]=image
    pinned("tests/deploy/customer_strategy_ga4_dormant_pair_ci.py",DORMANT_SRC)
    pinned("tests/postgres/signed_in_customer_flow.py",BROWSER_SRC)
    code=pinned("tests/postgres/ga4_core_collector_launcher_harness.py",COLLECTOR_SRC)
    def swap(old,new):
        nonlocal code
        if code.count(old)!=1:raise AssertionError("exact collector fixture hook differs")
        code=code.replace(old,new,1)
    # Reuse all existing native/collector proof behavior and execution; only
    # substitute the fresh prospective catalog bootstrap and add actual reader
    # checks at three precise points. No product source gets patched.
    swap("    pg.ensure_roles_and_database()","    tenant,subject=combined_bootstrap(pg,PEM)")
    swap('    with db("snapshot_owner") as c:migrate(c,expected_database=pg.DB)\n    pg.seed()\n    tenant,subject,actor="Lale","Okur","FixtureIndependentReviewer"','    actor="FixtureIndependentReviewer"')
    swap('    role_file("internal/db/ga4_answer_stream_v1.proposal.sql")\n    role_file("internal/db/ga4_setup_proof_v1.proposal.sql")','    # Already exact installed by the prospective 52-stage inventory.')
    swap('    role_file("internal/db/ga4_core_collector_preflight_v1.proposal.sql")\n    up="internal/db/ga4_core_consent_operator_v1.proposal.sql"\n    down="internal/db/ga4_core_consent_operator_v1_down.proposal.sql"\n    role_file(up);role_file(down);role_file(up)\n    expect("empty_rollback_reapply",admin("SELECT count(*) FROM snapshot_v1.ga4_core_consent_enrollment"),[(0,)])','    expect("combined_preinstalled_dormant_consent_empty",admin("SELECT count(*) FROM snapshot_v1.ga4_core_consent_enrollment"),[(0,)])\n    combined_panel().start()')
    swap('        role_file(execution_up);role_file(execution_down);role_file(execution_up)\n        expect("execution_empty_rollback_reapplied",True,True)','        expect("combined_preinstalled_execution_empty",admin("SELECT count(*) FROM snapshot_v1.ga4_core_execution_run"),[(0,)])')
    marker='                expect(\'actual_three_process_canonical_receipt\',admin("SELECT r.phase,o.total,f.form,p.receipt_sha256=o.receipt_sha256 FROM snapshot_v1.ga4_core_execution_run r JOIN snapshot_v1.ga4_live_observation o ON o.receipt_sha256=r.receipt_sha256 JOIN snapshot_v1.ga4_live_request_form f ON (f.tenant_id,f.subject,f.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256) JOIN snapshot_v1.ga4_live_setup_proof p ON (p.tenant_id,p.subject,p.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256) WHERE r.action_sha256=%s",(proof.action_sha256,)),[("APPENDED",21,2,True)])'
    swap(marker,marker+'\n                prior_wire=len(google.calls);combined_panel().after_collect(proof.action_sha256);expect("combined_customer_reads_zero_additional_provider_wire",len(google.calls),prior_wire)')
    marker2='        expect(\'only_one_observation_after_denial_and_replay\',admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(1,)])'
    swap(marker2,marker2+'\n        combined_panel().stale_and_revoke()')
    ns={"__name__":"combined_existing_collector_fixture","__file__":str(ROOT/"tests/postgres/ga4_core_collector_launcher_harness.py"),
        "combined_bootstrap":bootstrap,"combined_panel":lambda:PANEL}
    sys.argv=[ns["__file__"],collector]
    try:
        exec(compile(code,ns["__file__"],"exec"),ns)
        ns["main"]()
        check("combined_actual_collector_and_panel_same_db",PANEL is not None and PANEL.receipt is not None)
        PANEL.retire()
        print(json.dumps({"actual_combined_fresh_prospective_pg16":True,"actual_native_synthetic_consent":True,"actual_three_collector_processes":True,
            "actual_all19_customer_image":True,"actual_signed_customer_chromium":["tr","en"],"actual_current_form2_receipt":True,
            "schema_setup_checks":PANEL.setup,"collector_checks":len(ns["CHECKS"]),"panel_checks":CHECKS,"passed":len(CHECKS),"failed":0,
            "real_google_calls":0,"external_provider_calls":0,"actual_customer":False,"production":False},sort_keys=True),flush=True)
    finally:
        if PANEL is not None:PANEL.cleanup()

if __name__=="__main__":run()
