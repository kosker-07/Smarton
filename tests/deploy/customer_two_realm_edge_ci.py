"""Actual two independent native realm HTTPS issuers behind branded exact route. Scratch only."""
import hashlib,json,os,re,secrets,subprocess,tempfile,time,urllib.parse
from pathlib import Path
from internal.runtime.ga4_native_consent_profile import inactive_realm
ROOT=Path(__file__).resolve().parents[2]
EDGE=ROOT/"deploy/smarton/customer-two-realm-edge"
KC="quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
HOST="identity.smarton.4you-tech.com"
CHECKS=[]
def check(n,v):
    if not v or n in CHECKS:raise AssertionError(n)
    CHECKS.append(n)
def cmd(*a,ok=True,timeout=180):
    p=subprocess.run(a,capture_output=True,timeout=timeout)
    if (p.returncode==0)!=ok:raise AssertionError("scratch command "+str(a[:2])+" exit "+str(p.returncode))
    return p.stdout
def main():
    assert (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("SMARTON_TWO_REALM_EDGE_FIXTURE_ONLY"))==("true","kosker-07/Smarton","yes")
    assert os.geteuid()==0
    prefix="smarton-two-realm-"+secrets.token_hex(5)
    cn=prefix+"-customer";gn=prefix+"-consent";en=prefix+"-edge"
    nets=[prefix+"-c",prefix+"-g"]
    image="smarton-two-realm-edge:review"
    with tempfile.TemporaryDirectory(prefix=prefix) as td:
        root=Path(td);root.chmod(0o755)
        mount=root/"edge";mount.mkdir(mode=0o750);os.chown(mount,0,101)
        def protect(p,g):os.chown(p,0,g);p.chmod(0o440)
        def cert(d,name,host):
            d.mkdir(mode=0o755)
            ca=d/"ca.pem";key=d/"ca.key";csr=d/"csr.pem";crt=d/"server.pem";priv=d/"server.key"
            cmd("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+name,"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(key),"-out",str(ca))
            cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+host,"-keyout",str(priv),"-out",str(csr))
            ext=d/"ext";ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+host+"\n")
            cmd("openssl","x509","-req","-days","1","-in",str(csr),"-CA",str(ca),"-CAkey",str(key),"-CAcreateserial","-extfile",str(ext),"-out",str(crt))
            return ca,crt,priv
        base=json.loads((ROOT/"deploy/smarton/customer-idp/smarton-customers-realm.json").read_text())
        realms=[("smarton-customers","smarton-customer-panel",base,cn,nets[0],"smarton-customer-idp"),("smarton-ga4-consent","smarton-ga4-consent",inactive_realm(base),gn,nets[1],"smarton-ga4-consent-idp")]
        for n,(realm,client,config,container,net,alias) in enumerate(realms):
            d=root/("issuer"+str(n));ca,crt,key=cert(d,alias,HOST)
            config["enabled"]=True;config["clients"][0].update(enabled=True,secret=secrets.token_urlsafe(32));config["users"]=[]
            f=d/"realm.json";f.write_text(json.dumps(config))
            for p in (f,crt,key):protect(p,0)
            dest=mount/("customer-ca.pem" if n==0 else "consent-ca.pem");dest.write_bytes(ca.read_bytes());protect(dest,101)
        ca,crt,key=cert(root/"public","scratch-public",HOST)
        for src,name in ((crt,"public.pem"),(key,"public.key"),(EDGE/"activation-scope.txt","activation-scope.txt")):
            dest=mount/name;dest.write_bytes(src.read_bytes());protect(dest,101)
        scope=hashlib.sha256((mount/"activation-scope.txt").read_bytes()).hexdigest()
        cmd("docker","build","-q","-t",image,str(EDGE))
        check("image_has_openssl_tool",subprocess.run(["docker","run","--rm","--network","none","--entrypoint","/bin/sh",image,"-c",'set -- /opt/smarton-pki/lib/libc.musl-*.so.1; "$1" --library-path /opt/smarton-pki/lib /opt/smarton-pki/openssl version'],capture_output=True,timeout=20).returncode==0)
        check("actual_cold_entry_HOLD",subprocess.run(["docker","run","--rm","--network","none",image],capture_output=True,timeout=20).returncode==78)
        try:
            for net in nets:cmd("docker","network","create","--internal",net)
            for n,(realm,client,config,container,net,alias) in enumerate(realms):
                d=root/("issuer"+str(n))
                args=["docker","run","-d","--name",container,"--network",net,"--network-alias",alias]
                for name,target in (("realm.json","/opt/keycloak/data/import/fixture.json"),("server.pem","/run/fixture/server.pem"),("server.key","/run/fixture/server.key")):
                    args+=["--mount","type=bind,src="+str(d/name)+",dst="+target+",readonly"]
                args += [KC,"start-dev","--import-realm","--hostname=https://"+HOST,"--http-enabled=false","--https-certificate-file=/run/fixture/server.pem","--https-certificate-key-file=/run/fixture/server.key"]
                cmd(*args)
            check("actual_separate_issuers_no_host_ports",all(not json.loads(cmd("docker","inspect",x))[0]["HostConfig"]["PortBindings"] for x in (cn,gn)))
            opts=["--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--tmpfs","/tmp:mode=1777","--mount","type=bind,src="+str(mount)+",dst=/run/smarton-two-realm-edge,readonly","-e","SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE=1","-e","SMARTON_TWO_REALM_EDGE_APPROVAL_SHA256="+scope]
            # Even valid inventory cannot activate with an unapproved digest.
            p=subprocess.run(["docker","run","--rm","--network","none",*opts,"-e","SMARTON_TWO_REALM_EDGE_APPROVAL_SHA256="+"0"*64,image],capture_output=True,timeout=20)
            check("wrong_digest_HOLD",p.returncode==78)
            compose=ROOT/"deploy/smarton/compose.customer-two-realm-edge-review.yaml"
            env={**os.environ,"SMARTON_TWO_REALM_EDGE_ROOT":str(mount),"SMARTON_CUSTOMER_ISSUER_PRIVATE_NETWORK":nets[0],"SMARTON_CONSENT_ISSUER_PRIVATE_NETWORK":nets[1]}
            def dc(*a,enable=False):
                e={**env}
                if enable:e.update(SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE="1",SMARTON_TWO_REALM_EDGE_APPROVAL_SHA256=scope)
                r=subprocess.run(["docker","compose","-p",prefix,"-f",str(compose),*a],env=e,capture_output=True,timeout=100)
                if r.returncode!=0:raise AssertionError("actual edge Compose command "+str(a[:2])+" exit "+str(r.returncode))
                return r.stdout
            cfg=json.loads(dc("--profile","*","config","--format","json"))
            svc=cfg["services"]["two-realm-identity-edge"]
            check("edge_compose_default_off_private",svc["profiles"]==["two-realm-identity-review"] and not svc.get("ports") and svc["environment"]["SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE"]=="0" and svc["user"]=="101:101")
            dc("--profile","two-realm-identity-review","up","-d",enable=True)
            en=dc("--profile","two-realm-identity-review","ps","-q","two-realm-identity-edge",enable=True).decode().strip()
            edge_state=json.loads(cmd("docker","inspect",en))[0]
            if not edge_state["State"]["Running"]:
                log=subprocess.run(["docker","logs",en],capture_output=True,timeout=10).stderr
                print(json.dumps({"edge_exit":edge_state["State"]["ExitCode"],"hold":b"edge HOLD" in log,"missing_openssl":b"openssl: not found" in log,"nginx_emerg":b"emerg" in log}),flush=True)
                raise AssertionError("edge startup rejected before private TLS")
            check("actual_no_published_port",not edge_state["HostConfig"]["PortBindings"])
            ip=edge_state["NetworkSettings"]["Networks"][nets[0]]["IPAddress"];port="8443"
            def request(path,method="GET",host=HOST,extra=()):
                cmdline=["curl","--noproxy","*","--silent","--show-error","--max-time","15","--cacert",str(ca),"--resolve",HOST+":"+port+":"+ip,"--path-as-is","-H","Host: "+host,"-X",method,"-w","\\n%{http_code}",*extra,"https://"+HOST+":"+port+path]
                p=subprocess.run(cmdline,capture_output=True,timeout=20)
                if p.returncode:return 0,b""
                body,code=p.stdout.rsplit(b"\n",1);return int(code),body
            def discovery(realm):return "/realms/"+realm+"/.well-known/openid-configuration"
            for _ in range(100):
                if all(request(discovery(r[0]))[0]==200 for r in realms):break
                if not json.loads(cmd("docker","inspect",en))[0]["State"]["Running"]:
                    for x in (en,cn,gn):
                        st=json.loads(cmd("docker","inspect",x))[0]["State"];p=subprocess.run(["docker","logs",x],capture_output=True,timeout=10);log=p.stdout+p.stderr
                        print(json.dumps({"component":"edge" if x==en else "issuer","exit":st["ExitCode"],"running":st["Running"],"hold":b"edge HOLD" in log,"missing_openssl":b"openssl: not found" in log,"nginx_emerg":b"emerg" in log,"nginx_upstream":b"host not found in upstream" in log,"nginx_config":b"directive" in log,"keycloak_error":b"ERROR" in log,"permission":b"Permission denied" in log}),flush=True)
                    raise AssertionError("edge startup rejected")
                time.sleep(.5)
            else:raise AssertionError("two native HTTPS realm readiness")
            for realm,client,_,_,_,_ in realms:
                code,b=request(discovery(realm));data=json.loads(b)
                base="https://"+HOST+"/realms/"+realm
                check("actual_branded_discovery_"+realm,code==200 and data["issuer"]==base and data["authorization_endpoint"]==base+"/protocol/openid-connect/auth")
                code,b=request("/realms/"+realm+"/protocol/openid-connect/certs")
                check("actual_native_jwks_"+realm,code==200 and bool(json.loads(b)["keys"]))
                auth="/realms/"+realm+"/protocol/openid-connect/auth"
                check("wrong_client_"+realm,request(auth+"?client_id=unapproved")[0]==403)
                check("duplicate_client_"+realm,request(auth+"?client_id="+client+"&client_id=unapproved")[0]==403)
                redirect="https://consent.smarton.4you-tech.com/ga4/callback" if realm=="smarton-ga4-consent" else config_redirect()
                q=urllib.parse.urlencode({"client_id":client,"redirect_uri":redirect,"response_type":"code","scope":"openid","state":"fixture","nonce":"fixture","code_challenge":"A"*43,"code_challenge_method":"S256"})
                code,b=request(auth+"?"+q)
                check("actual_native_login_"+realm,code==200 and b"login" in b.lower() and b"password" in b.lower())
                assets=re.findall(rb'(?:href|src)="(/resources/[^"]+)"',b)
                if assets:
                    asset=assets[0].decode();edge_status=request(asset)[0]
                    private=[]
                    for n,up in enumerate((cn,gn)):
                        info=json.loads(cmd("docker","inspect",up))[0];addr=info["NetworkSettings"]["Networks"][nets[n]]["IPAddress"]
                        p=subprocess.run(["curl","--noproxy","*","--silent","--show-error","--max-time","8","--cacert",str(root/("issuer"+str(n))/"ca.pem"),"--resolve",HOST+":8443:"+addr,"-H","Host: "+HOST,"-o","/dev/null","-w","%{http_code}","https://"+HOST+":8443"+asset],capture_output=True,timeout=12)
                        private.append(int(p.stdout) if p.returncode==0 and p.stdout.isdigit() else 0)
                    safe_path=urllib.parse.urlsplit(asset).path
                    print(json.dumps({"asset_realm":realm,"asset_path":safe_path if re.fullmatch(r"/resources/[A-Za-z0-9_./-]+",safe_path) else "other","has_query":bool(urllib.parse.urlsplit(asset).query),"edge":edge_status,"native_customer":private[0],"native_consent":private[1]}),flush=True)
                check("actual_builtin_resources_"+realm,bool(assets) and edge_status==200)
                check("wrong_token_media_"+realm,request("/realms/"+realm+"/protocol/openid-connect/token","POST",extra=("-H","Content-Type: application/json","-d","{}"))[0]==415)
            for p in ("/admin/","/realms/master/.well-known/openid-configuration","/realms/other/protocol/openid-connect/certs","/realms/smarton-customers/account","/realms/smarton-customers/%2e%2e/master/protocol/openid-connect/certs","/resources/../admin"):
                check("blocked_"+p,request(p)[0]==404)
            check("wrong_public_host",request(discovery("smarton-customers"),host="unapproved.invalid")[0]==421)
            check("cross_realm_customer_to_consent",request("/realms/smarton-ga4-consent/protocol/openid-connect/auth?client_id=smarton-customer-panel")[0]==403)
            check("cross_realm_consent_to_customer",request("/realms/smarton-customers/protocol/openid-connect/auth?client_id=smarton-ga4-consent")[0]==403)
            check("edge_only_two_private_networks",set(json.loads(cmd("docker","inspect",en))[0]["NetworkSettings"]["Networks"])==set(nets))
            check("actual_issuer_networks_disjoint",all(set(json.loads(cmd("docker","inspect",x))[0]["NetworkSettings"]["Networks"])=={n} for x,n in zip((cn,gn),nets)))
            print(json.dumps({"two_native_realm_edge":True,"passed":len(CHECKS),"checks":CHECKS,"failed":0,"production":False,"external_provider_calls":0},sort_keys=True),flush=True)
        finally:
            if 'dc' in locals():dc("--profile","two-realm-identity-review","down",enable=True)
            for c in (en,gn,cn):subprocess.run(["docker","rm","-f",c],capture_output=True,timeout=30)
            for net in nets:subprocess.run(["docker","network","rm",net],capture_output=True,timeout=30)
def config_redirect():
    base=json.loads((ROOT/"deploy/smarton/customer-idp/smarton-customers-realm.json").read_text())
    return base["clients"][0]["redirectUris"][0]
if __name__=="__main__":main()
