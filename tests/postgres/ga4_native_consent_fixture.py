"""Isolated native Keycloak consent fixture. Never run against an existing IdP."""
import base64
from hashlib import sha256,sha1
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from io import BytesIO
import hmac,json,os,re,secrets,socket,ssl,struct,subprocess,tempfile,time,uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode,urlsplit,parse_qs,urljoin
from urllib.request import build_opener,HTTPSHandler,HTTPCookieProcessor,HTTPRedirectHandler,ProxyHandler,Request

import jwt
from internal.auth.oidc_identity import SubjectBinding
from internal.auth.oidc_callback import ExchangeRequest
from internal.runtime.public_oidc import ProviderPolicy,PinnedTokenExchange
from internal.runtime.ga4_core_consent import ISSUER,CLIENT,REDIRECT,PURPOSE,STATUS,VerifiedConsentMetadata
from internal.runtime.ga4_native_consent_profile import compile_action,inactive_realm,REALM,SCOPE_NAME
from internal.runtime.ga4_consent_surface_review import GA4ConsentSurfaceReview,ORIGIN,HOST,COOKIE

IDENTITY="identity.smarton.4you-tech.com"
ORIGIN_IDP="https://"+IDENTITY
PG="postgres:16@sha256:ecbbbb0453093dc78b6b392958709fe7a7c631c1e860f0123ef4938c2c5246ea"
KC="quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
class Forms(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.forms=[];self.current=None;self.text=[]
    def handle_starttag(self,tag,attrs):
        f=dict(attrs)
        if tag=="form":
            self.current={"action":f.get("action",""),"inputs":{},"buttons":set()};self.forms.append(self.current)
        if self.current is not None and tag=="input" and f.get("name"):
            if f.get("type") in ("submit","button"):self.current["buttons"].add(f["name"])
            else:self.current["inputs"][f["name"]]=f.get("value","")
        if self.current is not None and tag=="button" and f.get("name"):self.current["buttons"].add(f["name"])
    def handle_endtag(self,tag):
        if tag=="form":self.current=None
    def handle_data(self,data):self.text.append(data)

def call(cmd,ok=True,timeout=180):
    r=subprocess.run(cmd,capture_output=True,timeout=timeout)
    if ok and r.returncode:raise RuntimeError("native disposable command failed: "+str(cmd[:2]))
    return r

def otp(secret,counter):
    digest=hmac.new(secret.encode(),struct.pack(">Q",counter),sha1).digest();i=digest[-1]&15
    return f"{(int.from_bytes(digest[i:i+4],'big')&0x7fffffff)%1000000:06d}"

class NativeFixture:
    def __init__(self,root,pem,tenant,subject):
        if (os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("CORE_CONSENT_NATIVE_REVIEW")!="yes"
            or os.environ.get("GITHUB_REPOSITORY")!="kosker-07/Smarton"
            or {x[4][0] for x in socket.getaddrinfo(IDENTITY,443,type=socket.SOCK_STREAM)}!={"127.0.0.2"}):
            raise RuntimeError("isolated native fixture only")
        self.tmp=tempfile.TemporaryDirectory(prefix="smarton-native-ga4-")
        self.dir=Path(self.tmp.name);self.dir.chmod(0o755)
        self.suffix=secrets.token_hex(5);self.net="ga4-native-"+self.suffix
        self.db=self.net+"-pg";self.idp=self.net+"-kc"
        self.secret=secrets.token_urlsafe(32);self.admin_secret=secrets.token_urlsafe(32)
        self.user={"id":str(uuid.uuid4()),"name":"fixture-ga4-approver","password":secrets.token_urlsafe(32)+"-Az1!","otp":secrets.token_hex(20),"last":-1}
        self.deny_user={"id":str(uuid.uuid4()),"name":"fixture-ga4-denier","password":secrets.token_urlsafe(32)+"-Az1!","otp":secrets.token_hex(20),"last":-1}
        self.scope_id=None;self.count=0;self.presentation=None
        self.ctx=ssl.create_default_context(cafile=str(pem/"ca.pem"))
        self.api=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=self.ctx))
        base=json.loads((root/"deploy/smarton/customer-idp/smarton-customers-realm.json").read_bytes())
        realm=inactive_realm(base)
        assert realm["enabled"] is False and realm["clients"][0]["enabled"] is False and realm["users"]==[]
        realm["enabled"]=True;realm["clients"][0].update(enabled=True,secret=self.secret)
        def user(u):
            return {"id":u["id"],"username":u["name"],"enabled":True,"emailVerified":True,
                    "firstName":"Fixture","lastName":"Customer","email":u["name"]+"@example.invalid","requiredActions":[],
                    "credentials":[{"type":"password","value":u["password"],"temporary":False},
                      {"type":"otp","userLabel":"fixture authenticator","secretData":json.dumps({"value":u["otp"]}),
                       "credentialData":json.dumps({"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})}]}
        realm["users"]=[user(self.user),user(self.deny_user)]
        # All material below is freshly generated fictional fixture data. Keycloak
        # nonroot receives only this dedicated realm import and local TLS key.
        for name,raw in (("realm.json",json.dumps(realm).encode()),("idp.pem",(pem/"idp.pem").read_bytes()),("idp.key",(pem/"idp.key").read_bytes())):
            f=self.dir/name;f.write_bytes(raw);f.chmod(0o444)
        dbpw=secrets.token_urlsafe(32)
        dbenv=self.dir/"db.env";dbenv.write_text("POSTGRES_DB=smarton_ga4_identity\nPOSTGRES_USER=smarton_ga4_identity\nPOSTGRES_PASSWORD="+dbpw+"\n");dbenv.chmod(0o600)
        env=self.dir/"kc.env";env.write_text("KC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD="+self.admin_secret+
          "\nKC_DB=postgres\nKC_DB_URL=jdbc:postgresql://native-ga4-db:5432/smarton_ga4_identity\nKC_DB_USERNAME=smarton_ga4_identity\nKC_DB_PASSWORD="+dbpw+"\n");env.chmod(0o600)
        try:
            call(["docker","network","create",self.net])
            call(["docker","run","-d","--name",self.db,"--network",self.net,"--network-alias","native-ga4-db","--env-file",str(dbenv),PG])
            for _ in range(45):
                if call(["docker","exec",self.db,"pg_isready","-h","127.0.0.1","-U","smarton_ga4_identity"],ok=False).returncode==0:break
                time.sleep(1)
            else:raise RuntimeError("native identity DB readiness")
            args=["docker","run","-d","--name",self.idp,"--network",self.net,"--cap-drop","ALL","--security-opt","no-new-privileges",
                  "--publish","127.0.0.2:443:8443","--env-file",str(env)]
            for name,target in (("realm.json","/opt/keycloak/data/import/ga4-consent-fixture.json"),("idp.pem","/run/fixture/idp.pem"),("idp.key","/run/fixture/idp.key")):
                args+=["--mount",f"type=bind,source={self.dir/name},target={target},readonly"]
            args += [KC,"start-dev","--import-realm","--hostname="+ORIGIN_IDP,"--http-enabled=false","--https-certificate-file=/run/fixture/idp.pem","--https-certificate-key-file=/run/fixture/idp.key"]
            call(args,timeout=300)
            for _ in range(120):
                try:
                    status,_,raw=self.request(self.api,ISSUER+"/protocol/openid-connect/certs")
                    if status==200:break
                except Exception:pass
                time.sleep(1)
            else:raise RuntimeError("native issuer readiness")
            keys={x["kid"]:jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(x)) for x in json.loads(raw)["keys"] if x.get("use")=="sig" and x.get("alg")=="RS256"}
            if not keys:raise RuntimeError("native issuer key")
            self.policy=ProviderPolicy(issuer=ISSUER,authorization_endpoint=ISSUER+"/protocol/openid-connect/auth",
              token_endpoint=ISSUER+"/protocol/openid-connect/token",jwks_endpoint=ISSUER+"/protocol/openid-connect/certs",
              client_id=CLIENT,provider_ref=CLIENT,keys=keys,bindings={self.user["id"]:SubjectBinding(tenant,subject)},mfa_acr=frozenset({"2"}))
            cs=self.admin("GET","/clients?clientId="+CLIENT)
            assert type(cs) is list and len(cs)==1
            self.client_id=cs[0]["id"]
            assert cs[0]["consentRequired"] is True and cs[0]["directAccessGrantsEnabled"] is False and cs[0]["publicClient"] is False
        except BaseException:self.close();raise
        finally:dbenv.unlink(missing_ok=True);env.unlink(missing_ok=True)

    def close(self):
        for n in (self.idp,self.db):call(["docker","rm","-f","-v",n],ok=False)
        call(["docker","network","rm",self.net],ok=False);self.tmp.cleanup()

    def browser(self):
        return build_opener(ProxyHandler({}),NoRedirect(),HTTPCookieProcessor(CookieJar()),HTTPSHandler(context=self.ctx))

    def request(self,opener,url,method="GET",data=None,token=None):
        u=urlsplit(url)
        if u.scheme!="https" or u.netloc!=IDENTITY or u.fragment or not u.path.startswith(("/realms/","/admin/realms/")):
            raise ValueError("native local route only")
        headers={"Accept-Encoding":"identity"}
        if token is not None:headers["Authorization"]="Bearer "+token
        if data is not None:
            headers["Content-Type"]="application/json" if token is not None else "application/x-www-form-urlencoded"
            data=(json.dumps(data,separators=(",",":")) if token is not None else urlencode(data)).encode()
        req=Request(url,method=method,data=data,headers=headers)
        try:r=opener.open(req,timeout=8)
        except HTTPError as exc:r=exc
        with r:
            raw=r.read(262145)
            if len(raw)>262144:raise RuntimeError("native response size")
            return r.status,r.headers.get("Location"),raw

    def admin(self,method,path,data=None):
        status,_,raw=self.request(self.api,ORIGIN_IDP+"/realms/master/protocol/openid-connect/token","POST",
               {"grant_type":"password","client_id":"admin-cli","username":"fixture-admin","password":self.admin_secret})
        if status!=200:raise RuntimeError("native fixture admin token")
        token=json.loads(raw)["access_token"]
        status,_,raw=self.request(self.api,ORIGIN_IDP+"/admin/realms/"+REALM+path,method,data,token)
        if status not in (200,201,204):raise RuntimeError("native fixture admin action "+method+" "+str(status))
        return json.loads(raw) if raw else None

    def configure(self,fields,scope,peer,generation,expect):
        action,presentation,config=compile_action(fields,scope,self.policy,peer,generation)
        try:compile_action((*fields[:9],"999",*fields[10:]),scope,self.policy,peer,generation)
        except ValueError:expect("native_compiler_scope_drift_"+str(generation),True,True)
        else:raise AssertionError("native compiler accepted different property")
        if self.scope_id is not None:
            # Fresh identity per review; old cached native consent is not authority.
            self.admin("DELETE","/clients/"+self.client_id+"/optional-client-scopes/"+self.scope_id)
            self.admin("DELETE","/client-scopes/"+self.scope_id)
        self.admin("POST","/client-scopes",config)
        scopes=[x for x in self.admin("GET","/client-scopes") if x["name"]==SCOPE_NAME]
        assert len(scopes)==1
        new=scopes[0]["id"];assert new!=self.scope_id
        self.scope_id=new
        self.admin("PUT","/clients/"+self.client_id+"/optional-client-scopes/"+new)
        actual=self.admin("GET","/client-scopes/"+new)
        assert actual["attributes"]["consent.screen.text"]==presentation and actual["attributes"]["display.on.consent.screen"]=="true"
        mapper=actual["protocolMappers"];assert len(mapper)==1 and mapper[0]["protocolMapper"]=="oidc-hardcoded-claim-mapper"
        assert json.loads(mapper[0]["config"]["claim.value"])=={"decision":"approve","actionSha256":action.hex(),"purpose":PURPOSE}
        assert not any(x["name"]==SCOPE_NAME for x in self.admin("GET","/clients/"+self.client_id+"/default-client-scopes"))
        assert any(x["id"]==new for x in self.admin("GET","/clients/"+self.client_id+"/optional-client-scopes"))
        expect("native_actual_mapper_and_human_scope_"+str(generation),True,True)
        self.presentation=presentation
        return action

    @staticmethod
    def form(raw,field,button=False):
        parser=Forms();parser.feed(raw.decode("utf-8"))
        matching=[x for x in parser.forms if field in x["buttons" if button else "inputs"]]
        if len(matching)!=1:raise AssertionError("native expected form: "+field)
        f=matching[0];return urljoin(ISSUER+"/",f["action"]),dict(f["inputs"]),f["buttons"]," ".join(" ".join(parser.text).split())

    def follow_local(self,b,status,location,raw):
        for _ in range(6):
            if status not in (302,303) or location is None or urlsplit(location).netloc!=IDENTITY:return status,location,raw
            status,location,raw=self.request(b,location)
        raise AssertionError("too many native redirects")

    def login(self,url,user,decision,expect,label):
        q=parse_qs(urlsplit(url).query);assert q["client_id"]==[CLIENT] and q["prompt"]==["consent"]
        b=self.browser();status,loc,raw=self.request(b,url)
        status,loc,raw=self.follow_local(b,status,loc,raw)
        assert status==200 and loc is None
        action,fields,_,_=self.form(raw,"username");fields.update(username=user["name"],password=user["password"])
        status,loc,raw=self.request(b,action,"POST",fields);status,loc,raw=self.follow_local(b,status,loc,raw)
        assert status==200 and loc is None
        action,fields,_,_=self.form(raw,"otp");expect("native_password_alone_no_code_"+label,True,True)
        # Real realm forbids TOTP replay. Use next valid interval, never disable.
        counter=max(int(time.time())//30,user["last"]+1)
        until=time.time()+35
        while counter>int(time.time())//30+1:
            if time.time()>until:raise RuntimeError("native fresh OTP interval")
            time.sleep(.25)
        fields.update(otp=otp(user["otp"],counter));user["last"]=counter
        status,loc,raw=self.request(b,action,"POST",fields);status,loc,raw=self.follow_local(b,status,loc,raw)
        assert status==200 and loc is None,"native MFA did not stop at consent"
        action,fields,buttons,body=self.form(raw,"accept",button=True)
        expect("native_explicit_consent_and_exact_presentation_"+label,(self.presentation in body,"accept" in buttons,"cancel" in buttons),(True,True,True))
        fields[decision]="true"
        status,loc,raw=self.request(b,action,"POST",fields);status,loc,raw=self.follow_local(b,status,loc,raw)
        assert status in (302,303) and loc is not None
        u=urlsplit(loc);assert u._replace(query="").geturl()==REDIRECT and not u.fragment
        args=parse_qs(u.query,strict_parsing=True)
        assert args.get("state")==q["state"] and args.get("iss")==[ISSUER]
        if decision=="cancel":
            expect("native_denied_consent_no_code_"+label,("code" in args,args.get("error")),(False,["access_denied"]))
            return None
        assert len(args.get("code",[]))==1 and "error" not in args
        self.count+=1
        return {k:v[0] for k,v in args.items() if len(v)==1}

    def decline(self,expect):
        verifier=secrets.token_urlsafe(32)
        challenge=base64.urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip("=")
        query={"response_type":"code","client_id":CLIENT,"redirect_uri":REDIRECT,"scope":"openid "+SCOPE_NAME,
               "state":secrets.token_urlsafe(32),"nonce":secrets.token_urlsafe(32),"code_challenge":challenge,
               "code_challenge_method":"S256","prompt":"consent","smarton_action_sha256":"0"*64}
        url=self.policy.authorization_endpoint+"?"+urlencode(query)
        # No operator challenge or action authority on this rejected attempt.
        self.login(url,self.deny_user,"cancel",expect,"decline")

    def ceremony(self,op,fields,scope,generation,expect):
        os.environ["CORE_CONSENT_SURFACE_REVIEW"]="yes"
        app=GA4ConsentSurfaceReview(op,native_scope=(fields,scope,generation))
        def request(path,method="GET",query="",form=None,cookie=None,origin=None,site="same-origin"):
            raw=urlencode(form or {}).encode() if form is not None else b""
            env={"PATH_INFO":path,"REQUEST_METHOD":method,"QUERY_STRING":query,"HTTP_HOST":HOST,"wsgi.url_scheme":"https",
                 "HTTP_SEC_FETCH_SITE":site,"CONTENT_LENGTH":str(len(raw)),"wsgi.input":BytesIO(raw)}
            if form is not None:env["CONTENT_TYPE"]="application/x-www-form-urlencoded"
            if cookie is not None:env["HTTP_COOKIE"]=cookie
            if origin is not None:env["HTTP_ORIGIN"]=origin
            out=[];body=b"".join(app(env,lambda s,h:out.append((s,dict(h)))))
            return int(out[0][0].split()[0]),out[0][1],body
        tag=str(generation)
        status,headers,html=request("/ga4",site="none")
        expect("native_surface_exact_scope_"+tag,(status,self.presentation.encode() in html),(200,True))
        cookie=headers["Set-Cookie"].split(";",1)[0]
        csrf=re.search(rb"name='csrf' value='([A-Za-z0-9_-]+)'",html).group(1).decode()
        form={"action":op.action.hex(),"csrf":csrf,"decision":"approve"}
        expect("native_surface_wrong_action_"+tag,request("/ga4/approve","POST",form={**form,"action":"0"*64},cookie=cookie,origin=ORIGIN)[0],403)
        status,headers,_=request("/ga4/approve","POST",form=form,cookie=cookie,origin=ORIGIN)
        expect("native_surface_authorization_redirect_"+tag,status,303)
        pending=app._browser.pending;url=headers["Location"]
        params=parse_qs(urlsplit(url).query)
        expect("native_surface_bound_pkce_"+tag,(params["code_challenge"],params["smarton_action_sha256"],params["prompt"]),([pending.challenge],[op.action.hex()],["consent"]))
        # Caller-supplied request claim is deliberately wrong. The native scope
        # mapper and human display are fixed by the independent review, not it.
        if generation==1:url=url.replace(op.action.hex(),"0"*64)
        args=self.login(url,self.user,"accept",expect,tag)
        expect("native_surface_wrong_state_denied_"+tag,request("/ga4/callback",query=urlencode({**args,"state":secrets.token_urlsafe(32)}),cookie=cookie,site="cross-site")[0],403)
        status,_,body=request("/ga4/callback",query=urlencode(args),cookie=cookie,site="cross-site")
        proof=app.receipt
        expect("native_actual_signed_scope_verified_"+tag,(status,type(proof),proof.action_sha256,proof.execution_authorized),(200,VerifiedConsentMetadata,op.action,False))
        expect("native_surface_no_secret_output_"+tag,proof.token_sha256.hex().encode() not in body and pending.verifier.encode() not in body,True)
        expect("native_surface_callback_replay_denied_"+tag,request("/ga4/callback",query=urlencode(args),cookie=cookie,site="cross-site")[0],403)
        try:PinnedTokenExchange(self.policy,client_secret=self.secret)(ExchangeRequest(CLIENT,args["code"],pending.verifier,REDIRECT))
        except ValueError:expect("native_actual_authorization_code_replay_denied_"+tag,True,True)
        else:raise AssertionError("native code replay")
        return pending,args["code"],proof
