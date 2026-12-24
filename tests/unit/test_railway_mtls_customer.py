import unittest
from types import SimpleNamespace
from internal.runtime.launch import load_configuration,_ROLES,compose_application
from internal.runtime.railway_mtls_customer import GATE,validate_environment,verified_mtls_factory

def env():
    roles=(*_ROLES,"oidc_challenge_runtime","browser_session_runtime")
    return {GATE:"1","SMARTON_ORIGIN":"https://smarton.4you-tech.com","SMARTON_DATABASE":"smarton",
            "SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt",
            "SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0",
            **{"SMARTON_DB_"+role.upper():role for role in roles}}

def parse(role):
    return {"host":"smarton-db.railway.internal","port":"5432","dbname":"smarton","user":role,
            "password":"test-role-"+role,"sslmode":"verify-full",
            "sslrootcert":"/run/secrets/smarton-db-ca.pem","connect_timeout":"5"}

class DB:
    def __init__(self,row):
        self.row=row;self.closed=False;self.autocommit=True
    def execute(self,_):return self
    def fetchone(self):return self.row
    def close(self):self.closed=True

class RuntimeGate(unittest.TestCase):
    def check(self,e):return validate_environment(e,load_configuration,parse)
    def test_distinct_customer_identity(self):
        config=self.check(env())
        self.assertTrue(config.identity_enabled)
        self.assertFalse(config.vault_configuration.customer_key_enabled)
        self.assertIn("browser_session_runtime",config.connections)
    def test_scope_rejects_owner_only_and_provider(self):
        for patch in ({GATE:"0"},{"SMARTON_OIDC_ENABLE":"0"},{"SMARTON_ORIGIN":"https://bed4book.com"},
            {"SMARTON_DELIVERY_AUTHORIZED":"1"},{"SMARTON_GA4_ENABLE":"1"},{"SMARTON_OWNER_USERNAME":"owner"},
            {"SMARTON_DB_ADMIN":"secret"},{"DEEPSEEK_API_KEY":"fake"},{"PGHOST":"bad"},
            {"SMARTON_DB_VAULT_WRITER":"vault_writer"}):
            with self.subTest(patch=list(patch)),self.assertRaises((ValueError,RuntimeError)):
                self.check(env()|patch)
    def test_missing_identity_role_denied(self):
        e=env();del e["SMARTON_DB_BROWSER_SESSION_RUNTIME"]
        with self.assertRaises(RuntimeError):self.check(e)
    def test_read_only_projections_require_existing_authority(self):
        e=env()|{"SMARTON_PROFILE_ENABLE":"1","SMARTON_DB_PROFILE_READER":"profile_reader"}
        self.assertTrue(self.check(e).profile_enabled)
        with self.assertRaises(RuntimeError):self.check(e|{"SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_DB_GA4_CUSTOMER_READER":"ga4_customer_reader"})

class MTLSRoleProof(unittest.TestCase):
    def setUp(self):
        self.config=SimpleNamespace(database="smarton",connections={"a":{},"b":{}})
        self.calls=[];self.fault=None
    def params(self,config,role):return {"user":role,"dbname":"smarton"},123
    def connect(self,**kwargs):
        role=kwargs["user"];row=("smarton",role,role,True,"CN="+role,123,True,True)
        actual=self.fault(row) if self.fault else row
        db=DB(actual);self.calls.append(db);return db
    def test_all_roles_proven_and_fresh_recheck(self):
        factory=verified_mtls_factory(self.config,self.params,self.connect)
        self.assertEqual(len(self.calls),2);self.assertTrue(all(x.closed for x in self.calls))
        db=factory("b")();self.assertFalse(db.closed);self.assertFalse(db.autocommit);db.close()
        self.assertEqual(len(self.calls),3)
        with self.assertRaises(ValueError):factory("not-configured")
    def test_tls_role_serial_acl_mismatch_denied_and_closed(self):
        for idx,value in ((0,"other"),(1,"other"),(2,"other"),(3,False),(4,"CN=other"),(5,124),(6,False),(7,False)):
            self.fault=lambda row,i=idx,v=value:row[:i]+(v,)+row[i+1:]
            with self.subTest(idx=idx),self.assertRaises(ValueError):
                verified_mtls_factory(self.config,self.params,self.connect)
            self.assertTrue(self.calls[-1].closed)
    def test_role_drift_after_startup_denied(self):
        factory=verified_mtls_factory(self.config,self.params,self.connect)
        self.fault=lambda row:row[:5]+(456,)+row[6:]
        with self.assertRaises(ValueError):factory("a")()
        self.assertTrue(self.calls[-1].closed)


class OriginalComposition(unittest.TestCase):
    def test_verified_customer_uses_original_oidc_not_owner_fallback(self):
        from unittest.mock import patch
        from cryptography.hazmat.primitives.asymmetric import rsa
        from internal.auth.oidc_identity import SubjectBinding
        from internal.runtime.public_oidc import ProviderPolicy,GenerationOIDC
        policy=ProviderPolicy(issuer="https://idp.example.invalid",authorization_endpoint="https://idp.example.invalid/authorize",
            token_endpoint="https://idp.example.invalid/token",jwks_endpoint="https://idp.example.invalid/jwks",
            client_id="fixture-client",provider_ref="fixture",keys={"fixture":rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()},
            bindings={"fixture-sub":SubjectBinding("fixture-tenant","fixture-user")},mfa_acr=frozenset(("mfa",)))
        config=validate_environment(env(),load_configuration,parse)
        opened=[];configured=[]
        def factory(role):
            configured.append(role)
            def never_connect():
                opened.append(role)
                raise AssertionError("no DB at composition")
            return never_connect
        def never_exchange(_):raise AssertionError("no provider at composition")
        with patch("internal.runtime.launch.load_provider_files",return_value=(policy,b"a"*32,b"b"*32,never_exchange)):
            app=compose_application(config,factory,None)
        self.assertIs(type(app),GenerationOIDC)
        self.assertEqual(opened,[])
        self.assertNotIn('vault_writer',configured)
        self.assertIn('browser_session_runtime',configured)
        self.assertIsNone(app._runtime._ga4_live)
        self.assertEqual(app._runtime._origin,"https://smarton.4you-tech.com")


class ReadOnlyBoundary(unittest.TestCase):
    def setUp(self):
        from internal.runtime.railway_mtls_customer import CustomerReadOnlyBoundary
        self.seen=[]
        def app(e,start):
            self.seen.append(e["PATH_INFO"])
            page=b'<div id="customer-root"></div>' if e["PATH_INFO"]=="/customer/" else b""
            start("200 OK",[("Content-Length",str(len(page)))]);return [page]
        self.boundary=CustomerReadOnlyBoundary(app,"https://smarton.4you-tech.com",{"/customer/main.mjs"})
    def request(self,path,method="GET",**extra):
        status=[]
        env={"smarton.gateway.peer_verified":True,"wsgi.url_scheme":"https","HTTP_HOST":"smarton.4you-tech.com",
             "PATH_INFO":path,"QUERY_STRING":"","REQUEST_METHOD":method}|extra
        self.boundary(env,lambda code,headers:status.append(code))
        return status[0]
    def test_only_customer_reads_and_logout(self):
        for path in ("/login","/login/status","/customer/","/customer/main.mjs","/v1/customer/strategy/approved-draft"):
            self.assertEqual(self.request(path),"200 OK")
        self.assertEqual(self.request("/v1/session/logout","POST"),"200 OK")
        before=len(self.seen)
        for path in ("/owner/login","/owner/assets","/v1/jobs","/v1/admin/provider-key/status","/v1/customer/strategy/approved-draft"):
            self.assertEqual(self.request(path,"POST"),"404 Not Found")
        self.assertEqual(len(self.seen),before)
    def test_direct_spoof_or_wrong_origin_never_reaches_customer(self):
        for extra in ({"smarton.gateway.peer_verified":False},{"wsgi.url_scheme":"http"},
            {"HTTP_HOST":"smarton-app-production.up.railway.app"},{"HTTP_X_FORWARDED_PROTO":"https"},
            {"HTTP_X_SMARTON_GATEWAY":"true"},{"HTTP_AUTHORIZATION":"forged"}):
            self.assertEqual(self.request("/login",**extra),"403 Forbidden")
        self.assertEqual(self.seen,[])
    def test_callback_only_query_and_validated_shape(self):
        self.assertEqual(self.request("/oidc/callback",QUERY_STRING="code=fixture&state=fixture"),"200 OK")
        self.assertEqual(self.request("/v1/session/status",QUERY_STRING="tenant=foreign"),"404 Not Found")

class ReadOnlyPage(unittest.TestCase):
    def ask(self,page,method="GET",status="200 OK"):
        from internal.runtime.railway_mtls_customer import CustomerReadOnlyBoundary
        def app(env,start):start(status,[("Content-Type","text/html"),("Content-Length",str(len(page)))]);return [b"" if method=="HEAD" else page]
        got=[];body=b"".join(CustomerReadOnlyBoundary(app,"https://smarton.4you-tech.com",{"/customer/"})({"smarton.gateway.peer_verified":True,"wsgi.url_scheme":"https","HTTP_HOST":"smarton.4you-tech.com","REQUEST_METHOD":method,"PATH_INFO":"/customer/"},lambda s,h:got.append((s,dict(h)))))
        return got[-1][0],int(got[-1][1]["Content-Length"]),body
    def test_the_real_page_is_marked_read_only(self):
        import pathlib
        page=(pathlib.Path(__file__).parents[2]/"web/customer/index.html").read_bytes();status,length,body=self.ask(page)
        self.assertEqual((status,length,body.count(b'data-read-only="1"')),("200 OK",len(body),1));self.assertEqual(body.replace(b' data-read-only="1"',b""),page)
        self.assertEqual(self.ask(page,"HEAD"),("200 OK",length,b""))
    def test_an_unknown_page_is_not_shown_unmarked(self):
        self.assertEqual(self.ask(b"<div id=other></div>"),("503 Service Unavailable",0,b""))

if __name__=="__main__":unittest.main()
