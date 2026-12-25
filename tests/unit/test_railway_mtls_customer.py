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

class StrategyRequestSwitch(unittest.TestCase):
    """Off unless both switches, its own login and the reader of the result are there."""
    def full(self):
        e=env()
        for name,role in (("PROFILE","profile_reader"),("GA4_CUSTOMER","ga4_customer_reader"),("A13_CUSTOMER","a13_customer_reader"),("GM_READINESS","gm_readiness_reader"),
                          ("GM_FINAL_STATUS","gm_final_status_reader"),("GM_CUSTOMER_DRAFT","gm_customer_draft_reader")):
            e["SMARTON_"+name+"_ENABLE"]="1";e["SMARTON_DB_"+role.upper()]=role
            if name!="PROFILE":e["SMARTON_"+name+"_READ_AUTHORIZED"]="1"
        return e
    ON={"SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED":"1","SMARTON_DB_CUSTOMER_STRATEGY_REQUESTER":"customer_strategy_requester"}
    def check(self,e):return validate_environment(e,load_configuration,parse)
    def test_closed_by_default(self):
        config=self.check(self.full());self.assertFalse(config.strategy_request_enabled);self.assertNotIn("customer_strategy_requester",config.connections)
    def test_open_only_when_complete(self):
        self.assertFalse(self.check(self.full()).accepted_display_enabled);self.assertTrue(self.check(self.full()|{"SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1"}).accepted_display_enabled)
        for wrong in ({"SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"yes"},{"SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1","SMARTON_GM_CUSTOMER_DRAFT_ENABLE":"0"}):
            with self.assertRaises(RuntimeError):self.check(self.full()|wrong)
        from internal.runtime.railway_owner_ingress_081 import route_ok,STRATEGY_STATE
        self.assertEqual([route_ok(STRATEGY_STATE+x,m,()) for x,m in (("","GET"),("","POST"),("","HEAD"),("?a=1","GET"),("/","GET"))],[True,False,False,False,False]);self.assertFalse(route_ok(STRATEGY_STATE,"GET",(),True))
        config=self.check(self.full()|self.ON);self.assertTrue(config.strategy_request_enabled);self.assertIn("customer_strategy_requester",config.connections)
        for missing in self.ON:
            with self.subTest(missing=missing),self.assertRaises(RuntimeError):self.check(self.full()|{k:v for k,v in self.ON.items() if k!=missing})
        with self.assertRaises(RuntimeError):self.check(env()|self.ON)
        with self.assertRaises(RuntimeError):self.check(self.full()|self.ON|{"SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"yes"})
    def test_routes(self):
        from email.message import Message
        from internal.runtime.railway_mtls_customer import CustomerReadOnlyBoundary
        from internal.runtime.railway_owner_ingress_081 import route_ok,_extract_headers,STRATEGY_REQUEST as path
        asked=[]
        def app(env,start):asked.append(env["PATH_INFO"]);start("202 Accepted",[("Content-Length","0")]);return [b""]
        def ask(method,may_ask,path=path,query=""):
            got=[];list(CustomerReadOnlyBoundary(app,"https://smarton.4you-tech.com",(),may_ask=may_ask)({"smarton.gateway.peer_verified":True,"wsgi.url_scheme":"https","HTTP_HOST":"smarton.4you-tech.com","REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":query},lambda status,headers:got.append(status)));return got[0][:3]
        self.assertEqual([ask("POST",x) for x in (False,None,1,"1")],["404"]*4);self.assertEqual(asked,[])
        self.assertEqual((ask("POST",True),ask("GET",True),ask("POST",True,query="a=1"),ask("POST",True,path="/v1/jobs")),("202","404","404","404"));self.assertEqual(asked,[path])
        self.assertFalse(route_ok(path,"POST",(),True))
        h=Message();h["Host"]="smarton.4you-tech.com";h["X-Smarton-Request-Key"]="a"*48
        self.assertEqual(_extract_headers(h,"POST",path)["x-smarton-request-key"],"a"*48)
        for other in (_extract_headers(h,"POST","/v1/session/logout"),_extract_headers(h,"GET","/owner/login",True),_extract_headers(h,"POST",path,True)):self.assertNotIn("x-smarton-request-key",other)
        h["Content-Length"]="2"
        with self.assertRaises(ValueError):_extract_headers(h,"POST",path)
    def test_answers(self):
        from internal.runtime.customer_strategy_request import CustomerStrategyRequest
        class Fixed(CustomerStrategyRequest):
            def __init__(self,row):self.row=row;self.calls=0
            def _call(self,digest=None,key=None):
                self.calls+=1
                if isinstance(self.row,Exception):raise self.row
                return self.row
        for row,wanted in (((202,),202),((401,),401),((403,),403),((409,),409),((429,),429),((200,),503),(None,503),((True,),503),(OSError(),503)):
            with self.subTest(row=row):
                api=Fixed(row);self.assertEqual(api.ask(b"x"*32,"a"*48).status,wanted);self.assertEqual(api.calls,1)
        api=Fixed((202,));self.assertEqual([api.ask(*x).status for x in ((b"x",'a'*48),(b"x"*32,"A"*48),(b"x"*32,None),(b"x"*32,"a"*48+"\n"))],[401,400,400,400]);self.assertEqual(api.calls,0)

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

    def test_actual_factory_refuses_unready_login_before_returning_boundary(self):
        from unittest.mock import patch
        from internal.runtime.public_oidc import GenerationOIDC
        from internal.runtime.railway_mtls_customer import create_application,CustomerReadOnlyBoundary
        from internal.runtime.launch import load_configuration
        cfg=load_configuration(env(),parse)
        # Reuse an actual class object and the real create_application function;
        # the isolated unit replaces DB configuration, not the admission gate.
        app=object.__new__(GenerationOIDC)
        with patch("internal.runtime.railway_mtls_customer.validate_environment",return_value=cfg), \
             patch("internal.runtime.railway_mtls_customer.verified_mtls_factory",return_value=object()), \
             patch("internal.runtime.launch.compose_application",return_value=app), \
             patch.object(GenerationOIDC,"_ready",return_value=False) as ready:
            with self.assertRaisesRegex(RuntimeError,"customer mTLS runtime rejected"):create_application()
            ready.assert_called_once_with()
        with patch("internal.runtime.railway_mtls_customer.validate_environment",return_value=cfg), \
             patch("internal.runtime.railway_mtls_customer.verified_mtls_factory",return_value=object()), \
             patch("internal.runtime.launch.compose_application",return_value=app), \
             patch.object(GenerationOIDC,"_ready",return_value=True) as ready:
            self.assertIs(type(create_application()),CustomerReadOnlyBoundary)
            ready.assert_called_once_with()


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

class FinalStatusSaysWhatIsShown(unittest.TestCase):
    def test_only_an_approved_display_changes_the_word(self):
        from types import SimpleNamespace as N
        from internal.contracts.service import Response
        from internal.runtime.gm_final_status_repository import with_display,project_gm_final_status
        body=lambda state:{"kind":"GM_FINAL_STATUS","state":state,"generationAuthorized":False,"executionAuthorized":False};asked=[]
        def drafts(status,display=True):return N(accepted_display=display,latest=lambda d:asked.append(d) or Response(status,{}))
        for state in ("ACCEPTED_STALE","NOT_AVAILABLE"):
            self.assertEqual(with_display(Response(200,body(state)),drafts(200),b"d"),Response(200,body("ACCEPTED_SHOWN")))
            for d in (drafts(404),drafts(401),drafts(503),drafts(200,False),None):self.assertEqual(with_display(Response(200,body(state)),d,b"d"),Response(200,body(state)))
        asked.clear()
        for state in ("REQUEST_PENDING","REVIEW_REQUIRED","ACCEPTED_CURRENT"):self.assertEqual(with_display(Response(200,body(state)),drafts(200),b"d"),Response(200,body(state)))
        for code in (401,403,503):self.assertEqual(with_display(Response(code,{}),drafts(200),b"d"),Response(code,{}))
        self.assertEqual(asked,[]);self.assertIsNone(project_gm_final_status(body("ACCEPTED_SHOWN"))) # the database itself never says it


class CustomerBudgetReadSwitch(unittest.TestCase):
    def test_exact_enable_authority_reader(self):
        enabled={"SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1","SMARTON_DB_CUSTOMER_BUDGET_READER":"customer_budget_reader"}
        read=lambda e:validate_environment(e,load_configuration,parse)
        off=read(env());self.assertFalse(off.customer_budget_enabled);self.assertNotIn("customer_budget_reader",off.connections)
        for key in enabled:
            with self.subTest(missing=key),self.assertRaises((ValueError,RuntimeError)):
                read(env()|{k:v for k,v in enabled.items() if k!=key})
        cfg=read(env()|enabled);self.assertTrue(cfg.customer_budget_enabled)
        self.assertIn("customer_budget_reader",cfg.connections);self.assertNotIn("vault_writer",cfg.connections)
        for extra in ({"SMARTON_DELIVERY_AUTHORIZED":"1"},{"SMARTON_GA4_ENABLE":"1"},{"SMARTON_DB_BUDGET_RUNTIME":"bad"}):
            with self.assertRaises((ValueError,RuntimeError)):read(env()|enabled|extra)

if __name__=="__main__":unittest.main()
