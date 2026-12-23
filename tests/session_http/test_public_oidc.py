import unittest,time,jwt,json
from io import BytesIO
from types import SimpleNamespace
from urllib.parse import urlsplit,parse_qs,urlencode
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,AuthorizationChallenge,ClaimedChallenge
from internal.auth.oidc_callback import ExchangeResult
from internal.auth.oidc_identity import SubjectBinding
from internal.contracts.service import Context,Service,Response,Submission
from internal.vault.customer_keys import VaultSessionBinding
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.session import _digest

ORIGIN="https://customer.example.invalid";ISSUER="https://issuer.example.invalid";NOW=int(time.time())
class ChallengeSpy(PostgresAuthorizationChallenges):
    def __init__(self):self.used=False;self.active=True
    def ready(self):return self.active
    def begin(self,provider_ref,browser_binding,*,ttl=300):
        self.binding=browser_binding
        return AuthorizationChallenge("s"*43,"n"*43,"p"*43)
    def claim(self,provider_ref,browser_binding,*,state,expected_nonce,pkce_verifier):
        if self.used or browser_binding!=self.binding or state!="s"*43:return None
        self.used=True;return ClaimedChallenge("n"*43,lambda value:value=="n"*43)
class GenerationsSpy(BrowserGenerations):
    def __init__(self):self.pointer=None;self.token="b"*43
    def ready(self):return True
    def bootstrap(self):self.pointer=BrowserPointer(0,None);return self.token
    def read(self,binding):return self.pointer if binding==self.token else None
    def begin(self,binding,expected):
        if self.read(binding) is None or self.pointer.generation!=expected:return None
        self.pointer=BrowserPointer(expected+1,None);return self.pointer
    def commit(self,binding,expected,session_digest):
        if self.read(binding)!=BrowserPointer(expected,None):return None
        self.pointer=BrowserPointer(expected,session_digest);return self.pointer
    def clear(self,binding,expected,session_digest):
        if self.read(binding)!=BrowserPointer(expected,session_digest):return None
        self.pointer=BrowserPointer(expected+1,None);return self.pointer
class Authority:
    def __init__(self):self.revoked=[]
    def issue(self,identity,ttl):return "t"*43
    def verify_digest(self,digest):return Context("tenant","subject",True,True) if digest==_digest("t"*43) and digest not in self.revoked else None
    def revoke_digest(self,digest):self.revoked.append(digest);return True
class PublicTest(unittest.TestCase):
    def setUp(self):
        def never():self.fail("unexpected DB")
        self.runtime=CustomerRuntime(ConnectionFactories(*([never]*8)),expected_database="fixture",allowed_origin=ORIGIN)
        self.runtime._authority=Authority();self.runtime._oidc=object();self.runtime._idp_ready=lambda:True
        self.runtime._boundary=SimpleNamespace(service=SimpleNamespace(queue_ready=lambda:True))
        self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.policy=ProviderPolicy(ISSUER,ISSUER+"/authorize",ISSUER+"/token",ISSUER+"/jwks","audience","fixture",
            {"key":self.key.public_key()},{"external":SubjectBinding("tenant","subject")},frozenset({"mfa"}))
        self.store=ChallengeSpy();self.calls=[];self.generations=GenerationsSpy();self.race=False
        def exchange(request):
            self.calls.append(request)
            if self.race:self.generations.begin(self.generations.token,self.generations.pointer.generation)
            return ExchangeResult(jwt.encode(dict(iss=ISSUER,aud="audience",sub="external",nonce="n"*43,iat=NOW-1,auth_time=NOW-2,exp=NOW+120,acr="mfa",amr=["pwd","mfa"]),self.key,algorithm="RS256",headers={"kid":"key"}))
        self.app=GenerationOIDC(self.runtime,generations=self.generations,policy=self.policy,challenges=self.store,cookie_key=b"c"*32,view_key=b"v"*32,exchange=exchange,enabled=lambda:True)
    def call(self,path,query="",**extra):
        env={"PATH_INFO":path,"QUERY_STRING":query,"REQUEST_METHOD":"GET","wsgi.url_scheme":"https",
             "HTTP_HOST":"customer.example.invalid","HTTP_SEC_FETCH_SITE":"same-origin","CONTENT_LENGTH":"0","wsgi.input":BytesIO(b""),**extra}
        headers=[];body=b"".join(self.app(env,lambda status,h:headers.append((status,h))))
        return int(headers[0][0].split()[0]),headers[0][1],body
    def login(self):
        code,h,body=self.call("/login");self.assertEqual((code,body),(303,b""));self.assertEqual(dict(h)["Location"],"/login")
        boot="; ".join(v.split(";",1)[0] for k,v in h if k=="Set-Cookie")
        self.assertTrue(any("SameSite=Strict" in v for k,v in h if k=="Set-Cookie"))
        code,h,body=self.call("/login",HTTP_COOKIE=boot);self.assertEqual(code,303)
        redirect=dict(h)["Location"];u=urlsplit(redirect);args=parse_qs(u.query)
        self.assertEqual(u.scheme+"://"+u.netloc+u.path,ISSUER+"/authorize")
        self.assertEqual(args["code_challenge_method"],["S256"])
        cookie=boot+"; "+"; ".join(v.split(";",1)[0] for k,v in h if k=="Set-Cookie")
        query=urlencode({"state":args["state"][0],"code":"opaque-code","iss":ISSUER})
        return cookie,query
    def test_vault_admin_exact_protected_binding_no_bearer(self):
        seen=[]
        def admin(ctx,op,body,binding):
            seen.append((ctx,op,binding))
            return Response(200,{"configured":True})
        self.runtime._boundary=SimpleNamespace(service=Service(lambda *_:Response(404),lambda *_:Submission.DENIED,lambda:True,lambda:True,vault_admin=admin))
        self.generations.pointer=BrowserPointer(1,_digest("t"*43))
        token=self.generations.token
        tag=self.app._tag(token,self.generations.pointer)
        raw=json.dumps({"apiKey":"sk-fixture-not-real-value","monthlyCapMinor":None}).encode()
        env={"REQUEST_METHOD":"POST","HTTP_COOKIE":"__Host-smarton-browser-session="+token,
          "HTTP_ORIGIN":ORIGIN,"HTTP_X_SMARTON_CSRF":"1","HTTP_X_SMARTON_SESSION_VIEW":tag,
          "CONTENT_TYPE":"application/json","CONTENT_LENGTH":str(len(raw)),"wsgi.input":BytesIO(raw)}
        path="/v1/admin/provider-key/rotate"
        self.assertEqual(self.call(path,**{**env,"HTTP_X_SMARTON_SESSION_VIEW":"wrong"})[0],409)
        self.assertEqual(self.call(path,**{**env,"HTTP_AUTHORIZATION":"Bearer synthetic-token"})[0],400)
        self.assertEqual(self.call(path,**{**env,"REQUEST_METHOD":"GET"})[0],405)
        code,headers,body=self.call(path,**env)
        self.assertEqual((code,json.loads(body)),(200,{"configured":True}))
        self.assertEqual(seen,[(Context("tenant","subject",True,True),"rotate",VaultSessionBinding(_digest(token),1,_digest("t"*43)))])
    def test_exact_redirect_binding_and_one_use(self):
        cookie,query=self.login()
        self.assertEqual(self.call("/oidc/callback",query)[0],403)
        self.assertEqual(self.call("/oidc/callback",query+"&code=again",HTTP_COOKIE=cookie)[0],400)
        self.assertEqual(self.call("/oidc/callback",query,HTTP_COOKIE=cookie.replace(self.generations.token,"x"*43))[0],409)
        self.assertEqual(self.calls,[])
        code,h,body=self.call("/oidc/callback",query,HTTP_COOKIE=cookie,HTTP_SEC_FETCH_SITE="cross-site")
        self.assertEqual((code,body),(303,b""));self.assertEqual(dict(h)["Location"],"/customer/");self.assertFalse(any(k=="Set-Cookie" for k,v in h))
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.call("/oidc/callback",query,HTTP_COOKIE=cookie)[0],409)
        self.assertEqual(len(self.calls),1)
    def test_hold_and_cross_site_start(self):
        self.assertEqual(self.call("/login",HTTP_SEC_FETCH_SITE="cross-site")[0],403)
        self.assertEqual(self.call("/login",HTTP_HOST="other.invalid")[0],403)
        self.store.active=False
        self.assertEqual(self.call("/login/status")[0],503)
        self.assertEqual(self.call("/login")[0],503)
        self.assertEqual(self.calls,[])

    def test_atomic_stale_callback_cannot_commit_or_emit_any_cookie(self):
        cookie,query=self.login();self.race=True
        code,h,body=self.call("/oidc/callback",query,HTTP_COOKIE=cookie)
        self.assertEqual(code,409);self.assertFalse(any(k=="Set-Cookie" for k,v in h))
        self.assertEqual(self.generations.pointer,BrowserPointer(2,None))
        self.assertEqual(self.runtime._authority.revoked,[_digest("t"*43)])
