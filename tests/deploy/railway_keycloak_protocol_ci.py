#!/usr/bin/env python3
"""Disposable, fully local Keycloak/PG contract proof. No production credentials or external issuer.
Run on an isolated Linux Docker CI machine with images already pulled. Failure prints only stage.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, pathlib, re, secrets, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from html.parser import HTMLParser

KEYCLOAK="quay.io/keycloak/keycloak@sha256:0e7db0ed311b10b5e379c6a6315a6c107b05e58e4b2eeb3ee551a9d2c8400f4f"
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
STAGE="initialization"
def require(x):
    if not x: raise RuntimeError("proof failed")
def call(*args, **kw):
    r=subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=kw.get("timeout",180), check=False)
    require(r.returncode==0)
    return r.stdout
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
class Forms(HTMLParser):
    def __init__(self): super().__init__(); self.forms=[]; self.form=None
    def handle_starttag(self,t,a):
        a=dict(a)
        if t=="form": self.form={"id":a.get("id"),"action":a.get("action"),"fields":{}}; self.forms.append(self.form)
        if t=="input" and self.form is not None and a.get("name"): self.form["fields"][a["name"]]=a.get("value","")
    def handle_endtag(self,t):
        if t=="form": self.form=None
def b64(x): return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def unb(x): return base64.urlsafe_b64decode(x+"="*(-len(x)%4))
def otp(secret,step=0):
    ctr=(int(time.time())//30+step).to_bytes(8,"big")
    mac=hmac.new(secret.encode(),ctr,hashlib.sha1).digest()
    n=mac[-1]&15
    return f"{(int.from_bytes(mac[n:n+4],'big')&0x7fffffff)%1000000:06}"
def checkjwt(token,jwks,issuer,client,nonce):
    h,p,s=token.split("."); hdr=json.loads(unb(h)); c=json.loads(unb(p))
    require(hdr["alg"]=="RS256")
    keys=[k for k in jwks["keys"] if k["kid"]==hdr["kid"] and k["kty"]=="RSA" and k["alg"]=="RS256"]
    require(len(keys)==1); k=keys[0]; n=int.from_bytes(unb(k["n"]),"big"); e=int.from_bytes(unb(k["e"]),"big")
    sz=(n.bit_length()+7)//8; sig=unb(s); require(len(sig)==sz and int.from_bytes(sig,"big")<n)
    em=pow(int.from_bytes(sig,"big"),e,n).to_bytes(sz,"big")
    d=bytes.fromhex("3031300d060960864801650304020105000420")+hashlib.sha256((h+"."+p).encode()).digest()
    require(hmac.compare_digest(em,b"\0\1"+b"\xff"*(sz-len(d)-3)+b"\0"+d))
    require(c["iss"]==issuer and c["nonce"]==nonce and c["exp"]>time.time() and c["iat"]<=time.time()+10)
    require(c["aud"]==[client] if isinstance(c["aud"],list) else c["aud"]==client)
    now=int(time.time());require(type(c.get("auth_time")) is int and 0<=now-c["auth_time"]<=300 and 0<c["exp"]-c["iat"]<=600)
    require(c.get("acr")=="2" and "mfa" in c.get("amr",[]) and "pwd" in c.get("amr",[]) and c.get("sub"))
    return c
def protocol(descriptor):
    global STAGE
    STAGE="wait for private Keycloak discovery"
    p=pathlib.Path("/fixture")
    d=json.loads(pathlib.Path(descriptor).read_text())
    require(set(d)==set(('origin', 'issuer', 'endpoint', 'callback', 'client_id', 'csecret', 'pw', 'totp', 'totp2', 'totp3', 'totp4')))
    origin,issuer,endpoint,callback,client_id,csecret,pw,totp,totp2,totp3,totp4=(d[k] for k in ('origin', 'issuer', 'endpoint', 'callback', 'client_id', 'csecret', 'pw', 'totp', 'totp2', 'totp3', 'totp4'))
    ctx=ssl.create_default_context(cafile=str(p/"ca.pem"))
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    def opener(): return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),NoRedirect())
    def req(o,u,data=None,headers=None):
        require(u.startswith(origin+"/"))
        try: response=o.open(urllib.request.Request(u,data=None if data is None else urllib.parse.urlencode(data).encode(),headers=headers or {}),timeout=12)
        except urllib.error.HTTPError as e: response=e
        with response: return response.status,response.headers,response.read()
    end=time.monotonic()+240; last='not started'
    while time.monotonic()<end:
        try:
            status,_,raw=req(opener(),issuer+"/.well-known/openid-configuration")
            if status==200: break
            last='http status '+str(status)
        except urllib.error.URLError as exc:
            reason=exc.reason
            if isinstance(reason,ssl.SSLCertVerificationError):last='tls certificate verification code '+str(reason.verify_code)
            elif isinstance(reason,ConnectionRefusedError):last='connection refused'
            elif isinstance(reason,TimeoutError):last='transport timeout'
            else:last='other transport error'
        except Exception:last='other protocol error'
        time.sleep(1)
    else:
        print('discovery diagnostic: '+last); require(False)
    disc=json.loads(raw); require(disc["issuer"]==issuer and disc["token_endpoint"]==endpoint+"/token")
    status,_,raw=req(opener(),disc["jwks_uri"]); require(status==200); jwks=json.loads(raw)
    def form(response,required):
        status,h,b=response; require(status==200)
        fs=Forms(); fs.feed(b.decode()); matches=[f for f in fs.forms if required in f["fields"]]; require(len(matches)==1)
        f=matches[0]; require(f["action"]); return f
    def nav(o,r):
        for _ in range(8):
            status,h,_=r
            if status not in (301,302,303,307,308): return r
            url=h.get("Location",""); require(url)
            if url.startswith(callback+"?"): return r
            require(url.startswith(origin+"/")); r=req(o,url)
        require(False)
    def start(name,acr=None,challenge=True):
        o=opener(); v=secrets.token_urlsafe(64); nonce=secrets.token_urlsafe(24); state=secrets.token_urlsafe(24)
        q={"client_id":client_id,"redirect_uri":callback,"response_type":"code","scope":"openid","nonce":nonce,"state":state,"prompt":"login","max_age":"300"}
        if challenge: q.update(code_challenge=b64(hashlib.sha256(v.encode()).digest()),code_challenge_method="S256")
        if acr is not None: q["acr_values"]=acr
        r=nav(o,req(o,endpoint+"/auth?"+urllib.parse.urlencode(q)))
        return o,v,nonce,state,r
    def postform(o,f,values):
        q=f["fields"]; q.update(values); return nav(o,req(o,f["action"],q))
    def password(o,r,name):
        f=form(r,"username"); return postform(o,f,{"username":name,"password":pw})
    def code(r,state):
        require(r[0] in (302,303)); u=r[1].get("Location",""); require(u.startswith(callback+"?")); q=urllib.parse.parse_qs(urllib.parse.urlparse(u).query,strict_parsing=True,keep_blank_values=True,max_num_fields=4)
        require(set(q)=={"state","code","iss","session_state"} and all(len(v)==1 for v in q.values()) and q["state"]==[state] and q["iss"]==[issuer] and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",q["session_state"][0]) and q["code"][0]); return q["code"][0]
    def redeem(o,c,v,secret=csecret):
        return req(o,endpoint+"/token",{"grant_type":"authorization_code","client_id":client_id,"client_secret":secret,"redirect_uri":callback,"code":c,"code_verifier":v})
    STAGE="missing PKCE is refused"
    o,v,n,s,r=start("owner-test",challenge=False); require(r[0]>=400 or "error" in urllib.parse.parse_qs(urllib.parse.urlparse(r[1].get("Location","")).query))
    STAGE="password-only and wrong OTP cannot issue code"
    o,v,n,s,r=start("owner-test",acr="1"); r=password(o,r,"owner-test"); f=form(r,"otp")
    current={otp(totp,i) for i in range(-2,3)}; wrong=next(f"{i:06}" for i in range(1000000) if f"{i:06}" not in current)
    r=postform(o,f,{"otp":wrong}); f=form(r,"otp")
    STAGE="real OTP derives MFA/ACR and signed identity"
    r=postform(o,f,{"otp":otp(totp)}); c=code(r,s); status,_,raw=redeem(o,c,v); require(status==200)
    tok=json.loads(raw); require(tok.get("id_token")); claims=checkjwt(tok["id_token"],jwks,issuer,client_id,n)
    require(claims.get("preferred_username") in ("owner-test",None))
    STAGE="authorization code replay denied"
    status,_,raw=redeem(o,c,v); require(status==400 and json.loads(raw).get("error")=="invalid_grant")
    STAGE="no OTP enrolled cannot issue code"
    o,v,n,s,r=start("no-otp-test",acr="0"); r=password(o,r,"no-otp-test"); require(not (r[0] in (302,303) and "code" in urllib.parse.parse_qs(urllib.parse.urlparse(r[1].get("Location","")).query)))
    STAGE="wrong verifier denied"
    o,v,n,s,r=start("owner-test-pkce"); r=password(o,r,"owner-test-pkce"); f=form(r,"otp"); r=postform(o,f,{"otp":otp(totp2)}); c=code(r,s); status,_,raw=redeem(o,c,secrets.token_urlsafe(64)); require(status==400 and json.loads(raw).get("error")=="invalid_grant")
    def rejected_client(status,raw):
        denial=json.loads(raw); error=denial.get("error")
        if status!=401 or error!="unauthorized_client": print("client auth diagnostic: status "+str(status)+" code "+(error if error in ("unauthorized_client","invalid_client","invalid_grant") else "other"))
        require(status==401 and error=="unauthorized_client" and not any(k in denial for k in ("id_token","access_token","refresh_token")))
    STAGE="wrong confidential secret denied"
    o,v,n,s,r=start("owner-test-secret"); r=password(o,r,"owner-test-secret"); f=form(r,"otp"); r=postform(o,f,{"otp":otp(totp3)}); c=code(r,s); status,_,raw=redeem(o,c,v,secrets.token_urlsafe(32)); rejected_client(status,raw)
    STAGE="correct secret redeems previously denied fresh code"
    status,_,raw=redeem(o,c,v); require(status==200); checkjwt(json.loads(raw)["id_token"],jwks,issuer,client_id,n)
    STAGE="client_secret_basic forbidden"
    o,v,n,s,r=start("owner-test-basic"); r=password(o,r,"owner-test-basic"); f=form(r,"otp"); r=postform(o,f,{"otp":otp(totp4)}); c=code(r,s)
    basic=base64.b64encode((client_id+":"+csecret).encode()).decode();status,_,raw=req(o,endpoint+"/token",{"grant_type":"authorization_code","redirect_uri":callback,"code":c,"code_verifier":v},headers={"Authorization":"Basic "+basic});rejected_client(status,raw)
    STAGE="correct post method redeems previously denied fresh code"
    status,_,raw=redeem(o,c,v); require(status==200); checkjwt(json.loads(raw)["id_token"],jwks,issuer,client_id,n)
    print("PASS protocol")

def main(template):
    global STAGE
    suffix=secrets.token_hex(6); net="smarton-kc-"+suffix; pg=net+"-pg"; kc=net+"-kc"; scrub=[]
    # Caller must pre-pull; no pulls occur during execution.
    STAGE="verify pinned local images"
    for image in (PG,KEYCLOAK,"python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e"): call("docker","image","inspect",image)
    try:
      with tempfile.TemporaryDirectory(prefix="smarton-kc-proof-") as t:
        p=pathlib.Path(t); os.chmod(p,0o700)
        def write(name,text,mode=0o600):
            f=p/name; f.write_text(text); os.chmod(f,mode); return str(f)
        STAGE="generate ephemeral TLS and fixture secrets"
        # Private test CA never enters either container.
        call("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=SMARTon isolated CI CA","-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash","-keyout",str(p/"ca.key"),"-out",str(p/"ca.pem"))
        for name,host in (("db","smarton-test-pg"),("id","localhost")):
            call("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+host,"-keyout",str(p/(name+".key")),"-out",str(p/(name+".csr")))
            ext=write(name+".ext","subjectAltName=DNS:"+host+"\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n")
            call("openssl","x509","-req","-in",str(p/(name+".csr")),"-CA",str(p/"ca.pem"),"-CAkey",str(p/"ca.key"),"-CAcreateserial","-days","1","-extfile",ext,"-out",str(p/(name+".pem")))
            call("openssl","verify","-x509_strict","-purpose","sslserver","-verify_hostname",host,"-CAfile",str(p/"ca.pem"),str(p/(name+".pem")))
        os.chmod(p/"id.key",0o444); os.chmod(p/"id.pem",0o444); os.chmod(p/"ca.pem",0o444)
        dbpass=secrets.token_urlsafe(32); pgadmin=secrets.token_urlsafe(32); csecret=secrets.token_urlsafe(32); pw=secrets.token_urlsafe(24); totp=secrets.token_hex(10); totp2=secrets.token_hex(10); totp3=secrets.token_hex(10); totp4=secrets.token_hex(10);scrub=[dbpass,pgadmin,csecret,pw,totp,totp2,totp3,totp4]
        realm=json.loads(pathlib.Path(template).read_text()); client=realm["clients"][0]; client_id=client["clientId"]; callback="https://localhost:18444/oidc/callback"; origin="https://localhost:8443"; issuer=origin+"/realms/"+realm["realm"]; endpoint=issuer+"/protocol/openid-connect"
        client["redirectUris"]=[callback]; client["webOrigins"]=["https://localhost:18444"]; client["secret"]=csecret
        def user(name,seed):
            creds=[{"type":"password","value":pw,"temporary":False}]
            if seed: creds.append({"type":"otp","userLabel":"ephemeral-test","secretData":json.dumps({"value":seed}),"credentialData":json.dumps({"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})})
            return {"username":name,"enabled":True,"emailVerified":True,"firstName":"Fixture","lastName":"Owner","email":name+"@example.invalid","credentials":creds,"requiredActions":[]}
        realm["users"]=[user("owner-test",totp),user("owner-test-pkce",totp2),user("no-otp-test",None),user("owner-test-secret",totp3),user("owner-test-basic",totp4)]
        write("realm.json",json.dumps(realm),0o444)
        write("pg.env","POSTGRES_PASSWORD="+pgadmin+"\nPOSTGRES_DB=postgres\nPOSTGRES_USER=postgres\nAPP_DB_PASSWORD="+dbpass+"\n")
        write("pg-init.sh", """#!/bin/sh
set -eu
psql -X -v ON_ERROR_STOP=1 --username postgres --dbname postgres >/dev/null <<'SQL'
\\getenv dbpass APP_DB_PASSWORD
CREATE ROLE keycloak LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'dbpass';
CREATE DATABASE keycloak OWNER keycloak;
REVOKE CONNECT ON DATABASE keycloak FROM PUBLIC;
SQL
""",0o555)
        # PostgreSQL 16 hostssl only, actual JDBC validates dedicated CA and exact SAN.
        write("pg_hba.conf","local all postgres trust\nhostssl keycloak keycloak all scram-sha-256\nhost all all all reject\n",0o444)
        write("pg-start.sh",'''#!/bin/sh
set -eu
install -m 0600 -o postgres -g postgres /fixture/db.key /tmp/server.key
install -m 0644 -o postgres -g postgres /fixture/db.pem /tmp/server.crt
exec /usr/local/bin/docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key -c ssl_min_protocol_version=TLSv1.2 -c hba_file=/fixture/pg_hba.conf
''',0o555)
        STAGE="create no-egress isolated network and PostgreSQL"
        call("docker","network","create","--internal",net)
        pg_run=["docker","run","--pull=never","-d","--name",pg,"--network",net,"--network-alias","smarton-test-pg","--env-file",str(p/"pg.env")]
        for f in ("db.key","db.pem","ca.pem","pg-start.sh","pg_hba.conf"): pg_run+=["-v",str(p/f)+":/fixture/"+f+":ro"]
        pg_run+=["-v",str(p/"pg-init.sh")+":/docker-entrypoint-initdb.d/00-keycloak.sh:ro"]
        call(*pg_run,"--entrypoint","/fixture/pg-start.sh",PG)
        # Each container gets only its required fixture files; not a production role/ACL proof.
        for _ in range(90):
            if subprocess.run(["docker","exec",pg,"pg_isready","-h","127.0.0.1","-U","postgres"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0: break
            time.sleep(1)
        else: require(False)
        STAGE="deny plaintext and wrong SAN over actual PostgreSQL TCP"
        for conn in ("host=localhost port=5432 dbname=keycloak user=keycloak sslmode=disable","host=localhost hostaddr=127.0.0.1 port=5432 dbname=keycloak user=keycloak sslmode=verify-full sslrootcert=/fixture/ca.pem"):
            r=subprocess.run(["docker","exec",pg,"psql","-w","-XAt",conn,"-c","SELECT 1"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
            require(r.returncode!=0)
            require((b"pg_hba.conf" in r.stderr and b"encryption" in r.stderr) if "disable" in conn else (b"does not match host name" in r.stderr or b"does not match" in r.stderr))
        STAGE="start pinned production-mode Keycloak"
        write("kc.env","KC_DB=postgres\nKC_DB_URL=jdbc:postgresql://smarton-test-pg:5432/keycloak?sslmode=verify-full&sslrootcert=/tls/ca.pem\nKC_DB_USERNAME=keycloak\nKC_DB_PASSWORD="+dbpass+"\nKC_HOSTNAME="+origin+"\nKC_HOSTNAME_STRICT=true\nKC_HTTP_ENABLED=false\nKC_HTTPS_CERTIFICATE_FILE=/tls/id.pem\nKC_HTTPS_CERTIFICATE_KEY_FILE=/tls/id.key\nKC_HTTPS_PORT=8443\nKC_HEALTH_ENABLED=true\n")
        run=["docker","run","--pull=never","-d","--name",kc,"--network",net,"--env-file",str(p/"kc.env")]
        for f,target in (("ca.pem","/tls/ca.pem"),("id.key","/tls/id.key"),("id.pem","/tls/id.pem"),("realm.json","/opt/keycloak/data/import/realm.json")): run+=["-v",str(p/f)+":"+target+":ro"]
        call(*run,KEYCLOAK,"start","--import-realm")
        STAGE="isolated protocol sidecar"
        descriptor=write("parameters.json",json.dumps({k:v for k,v in zip(('origin','issuer','endpoint','callback','client_id','csecret','pw','totp','totp2','totp3','totp4'),(origin,issuer,endpoint,callback,client_id,csecret,pw,totp,totp2,totp3,totp4))}),0o600)
        require(call("docker","inspect","--format","{{json .HostConfig.PortBindings}}",kc).strip() in (b"{}",b"null"))
        kc_id=call("docker","inspect","--format","{{.Id}}",kc).decode().strip();require(re.fullmatch(r"[a-f0-9]{64}",kc_id))
        result=subprocess.run(["docker","run","--rm","--name",net+"-protocol","--pull=never","--network","container:"+kc_id,"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user",str(os.getuid())+":"+str(os.getgid()),"-e","PYTHONDONTWRITEBYTECODE=1","-v",str(pathlib.Path(__file__).resolve())+":/fixture/protocol.py:ro","-v",descriptor+":/fixture/parameters.json:ro","-v",str(p/"ca.pem")+":/fixture/ca.pem:ro","python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e","python","/fixture/protocol.py","--protocol","/fixture/parameters.json"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=420)
        for line in (result.stdout+result.stderr).decode(errors="replace").splitlines():
            if line=="PASS protocol" or re.fullmatch(r"FAIL stage: [A-Za-z0-9 /_-]{1,96}",line) or re.fullmatch(r"discovery diagnostic: [a-z0-9 /_-]{1,96}",line) or re.fullmatch(r"client auth diagnostic: status [0-9]{3} code [a-z_]{1,32}",line): print(line)
        require(result.returncode==0 and b"PASS protocol" in result.stdout)
        STAGE="actual Keycloak JDBC sessions are PostgreSQL TLS"
        result=call("docker","exec",pg,"psql","-XAt","-U","postgres","-d","keycloak","-c","SELECT count(*) FILTER(WHERE ssl),count(*) FILTER(WHERE NOT ssl) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE a.datname='keycloak' AND a.client_addr IS NOT NULL;").decode().strip()
        good,bad=map(int,result.split("|")); require(good>0 and bad==0)
        print("PASS: actual Keycloak 26.8.4 + PG16 TLS; missing PKCE, password-only, wrong/no OTP, ACR downgrade, signed MFA, wrong verifier, code replay")
    except Exception:
        # Public CI: only redact-safe startup diagnostics while no auth challenge
        # or token exists. Never print request/response bodies, fixture creds or JSON.
        if STAGE=="start pinned production-mode Keycloak":
            for name in (kc,pg):
                result=subprocess.run(["docker","inspect","--format","{{.State.Status}} {{.State.ExitCode}}",name],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
                print("container status",result.stdout.decode(errors="replace").strip()[:80])
                logs=subprocess.run(["docker","logs","--tail","100",name],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
                for line in (logs.stdout+logs.stderr).decode(errors="replace").splitlines():
                    if not re.search(r'ERROR|WARN|Exception|Caused by|FATAL|failed|Failed',line):continue
                    for v in scrub:
                        if v:line=line.replace(v,"<redacted>")
                    if re.search(r'(?i)secretData|password[=:]|client_secret[=:]|authorization[=:]|cookie[=:]|token[=:]|credentialData',line):continue
                    print("startup diagnostic:",line[:400])
        raise
    finally:
        for container in (net+"-protocol",kc,pg): subprocess.run(["docker","rm","-f","-v",container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        subprocess.run(["docker","network","rm",net],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--protocol": protocol(sys.argv[2])
        else: main(sys.argv[1])
    except Exception: print("FAIL stage: "+STAGE,file=sys.stderr); sys.exit(1)
