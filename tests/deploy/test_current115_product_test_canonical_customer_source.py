"""Closed source binding, exact existing adapter contract, no canonical PG writes."""
import contextlib,io,json,os,secrets,tempfile,time,unittest,inspect
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs,urlencode
from unittest.mock import patch
from internal.auth.oidc_callback import ExchangeRequest
from internal.contracts.service import Context,Response
from internal.runtime import current115_product_test_canonical_binding as b
from internal.runtime import current115_product_test_business_roles as r
from internal.runtime import current115_product_test_canonical_customer as a
from internal.runtime.current115_product_test_native_identity import compile_realm,parse_approval,canonical,digest
from internal.runtime.current115_product_test_profile import ISSUER,PROFILE,PURPOSE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,AUDIENCE,INSTALLER,INSTALLER_TREE
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK
from test_current115_product_test_native_precursor_source import user,scope
def fixture():
    now=int(time.time());customer=user("customer");reviewer=user("reviewer");realm=compile_realm(customer=customer,reviewer=reviewer,customer_secret=secrets.token_urlsafe(32),reviewer_secret=secrets.token_urlsafe(32))
    ir=canonical(scope(customer,reviewer,realm,now));identity=parse_approval(ir,expected_sha=digest(ir),now=now);i=identity.record()
    key="a"*48;request=b.request_sha(key);native_raw=("\n".join((b.SCOPE,"2234567890123456789","1"*64,b.PLAN,"10.234.23.0/28",request,str(now+120),PURPOSE))+"\n").encode()
    native=b.parse_native(native_raw,expected_sha=digest(native_raw),now=now)
    v=dict(purpose=b.BIND_PURPOSE,native_purpose=PURPOSE,profile=PROFILE,issuer=ISSUER,customer_origin=CUSTOMER_ORIGIN,review_origin=REVIEW_ORIGIN,customer_audience=CUSTOMER_AUDIENCE,reviewer_audience=AUDIENCE,installer_commit=INSTALLER,installer_tree=INSTALLER_TREE,native_approval_sha=native.digest,native_request_sha=request,identity_approval_sha=identity.digest,native_key_policy_sha="2"*64,product_identity_policy_sha="3"*64,business_cluster=native.cluster,profile_scope=b.SCOPE,profile_plan_sha=b.PLAN,profile_journal_sha=native.journal_sha,business_cidr=native.cidr,business_db_host=b.DB_HOST,business_db_ip="10.234.23.2",customer_business_ip="10.234.23.3",customer_ui_ip=i["app_ui_ip"],reviewer_ui_ip="10.234.22.4",customer_ui_ca_sha="5"*64,customer_ui_cert_sha="6"*64,reviewer_ui_ca_sha="7"*64,reviewer_ui_cert_sha="8"*64,source_archive_sha="9"*64,scratch_identity_commitment_sha="4"*64,product_environment_sha="4"*64,tenant=i["tenant"],actors=i["actors"],customer_external_sub=i["customer_external_sub"],reviewer_external_sub=i["reviewer_external_sub"],request_key=key,expires_at=now+100,fixture_only=True,provider_transport=False,product_receipt_authorized=False)
    def parse(value):
        raw=canonical(value);return b.parse_binding(raw,expected_sha=digest(raw),native=native,identity=identity,expected_native_policy_sha="2"*64,expected_reviewer_policy_sha="3"*64,expected_scratch_sha="4"*64,now=now)
    return v,parse,parse(v),native,identity
class Cases(unittest.TestCase):
    def test_exact_distinct_binding_and_shared_reviewer_inputs(self):
        v,parse,binding,native,identity=fixture()
        self.assertNotEqual(native.cluster,identity.record()["identity_db_cluster"])
        p=b.reviewer_policy_inputs(binding,public_spki={"k":"f"*64});self.assertEqual(p["business_native_approval_sha"],native.digest);self.assertEqual(p["native_identity_approval_sha"],identity.digest);self.assertEqual(p["native_key_policy_sha"],"2"*64);self.assertEqual(p["scratch_sha"],"4"*64)
        self.assertEqual(p["actors"]["subject"],v["actors"]["customer_subject"]);self.assertEqual(p["actors"]["proposed_metadata_reviewer_actor"],v["actors"]["metadata_reviewer_actor"]);self.assertEqual(len(set(p["actors"].values())),8)
        for k,w in (("native_purpose","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1"),("identity_approval_sha","a"*64),("native_key_policy_sha","a"*64),("product_identity_policy_sha","a"*64),("scratch_identity_commitment_sha","a"*64),("product_environment_sha","a"*64),("request_key","b"*48),("business_cluster",identity.record()["identity_db_cluster"]),("business_db_host","smarton-customer-db.railway.internal"),("customer_business_ip",v["business_db_ip"]),("reviewer_ui_ip",v["customer_ui_ip"]),("reviewer_ui_cert_sha",v["customer_ui_cert_sha"]),("product_receipt_authorized",True),("provider_transport",True),("expires_at",native.expires_at+1)):
            with self.assertRaises(Exception):parse({**v,k:w})
        self.assertEqual(b.REVIEWED_CANONICAL_CUSTOMER_PINS,())
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(Exception):b.gate()
    def test_exact_existing_adapter_apis_no_production_origin_change(self):
        from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
        from internal.auth.oidc_callback import AuthorizationCoordinator
        from internal.auth.session import PostgresSessionAuthority
        from internal.runtime.customer_strategy_request import CustomerStrategyRequest
        from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
        from internal.runtime.railway_mtls_customer import ORIGINS
        self.assertTrue(b.ROLES<=CUSTOMER_ROLES);self.assertEqual(ORIGINS,frozenset(("https://smarton.4you-tech.com",)))
        self.assertEqual(set(inspect.signature(PostgresAuthorizationChallenges).parameters),{"connections","expected_database"})
        self.assertTrue({"challenges","cookie_key","origin","callback_path","provider_ref","issuer","audience","keys","bindings","mfa_acr","exchange","issue_session","challenge_ttl","session_ttl","max_auth_age","max_token_age"}<=set(inspect.signature(AuthorizationCoordinator).parameters))
        self.assertEqual(set(inspect.signature(PostgresSessionAuthority).parameters),{"resolver","issuer","revoker","expected_database"})
        self.assertEqual(set(inspect.signature(CustomerStrategyRequest.ask).parameters),{"self","digest","key"})
        self.assertEqual(set(inspect.signature(CustomerStrategyRequest.status).parameters),{"self","digest"})
    def test_exact_five_role_material_no_owner_worker_or_extra(self):
        _,_,binding,_,_=fixture()
        d=dict(purpose=r.ROLE_MATERIAL_PURPOSE,binding_sha=binding.digest,db_ca_sha="1"*64,client_issuer_dn="CN=synthetic-test-client-ca",roles={k:dict(cert_sha="2"*64,key_sha="3"*64,password_sha="4"*64) for k in b.ROLES})
        raw=canonical(d);self.assertEqual(r.parse_material(raw,expected_sha=digest(raw),binding=binding),d)
        self.assertEqual(set(b.ROLES),{"oidc_challenge_runtime","session_issuer","session_resolver","session_revoker","customer_strategy_requester"})
        for bad in ({"owner_spend_approver":{}},{"role_attempt_runtime":{}},{"customer_strategy_limit_admin":{}}):
            x=canonical({**d,"roles":d["roles"]|bad})
            with self.assertRaises(Exception):r.parse_material(x,expected_sha=digest(x),binding=binding)
    def test_actual_local_one_shot_marker_not_canonical_authority(self):
        with tempfile.TemporaryDirectory() as td:
            marker=a.OneShotRequest(Path(td)/"request.sqlite");session="s"*43;key="a"*48;state,csrf=marker.open(session,key,int(time.time())+60)
            for bad in (("x"*43,key,state,csrf),(session,"b"*48,state,csrf),(session,key,"x"*43,csrf),(session,key,state,"x"*43)):
                with self.assertRaises(Exception):marker.claim(*bad)
            marker.claim(session,key,state,csrf)
            with self.assertRaises(Exception):marker.claim(session,key,state,csrf)
            with self.assertRaises(Exception):marker.open(session,key,int(time.time())+60)
            marker.queued(session,key);raw=(Path(td)/"request.sqlite").read_bytes();self.assertNotIn(session.encode(),raw);self.assertNotIn(state.encode(),raw);self.assertNotIn(csrf.encode(),raw);self.assertNotIn(key.encode(),raw)
    def test_customer_only_code_exchange_mock_exact_body(self):
        exchange=object.__new__(a.CustomerCodeExchange);exchange._ctx=None;exchange._ip="10.1.1.2";exchange._cert="0"*64;exchange._secret="x"*43;exchange.provider_ref="product-test-customer-"+32*"a";sent=[]
        class Fake:
            def __init__(self,*args,**kw):pass
            def request(self,*args,**kw):sent.append((args,kw))
            def getresponse(self):return SimpleNamespace(status=200,getheader=lambda k,d:"application/json",read=lambda size:b'{"id_token":"synthetic","token_type":"Bearer"}')
            def close(self):pass
        with patch.object(a,"HTTPSConnection",Fake):
            result=exchange(ExchangeRequest(exchange.provider_ref,"c"*32,"v"*43,CUSTOMER_CALLBACK));self.assertEqual(result.id_token,"synthetic")
            args,kw=sent[0];self.assertEqual(args,("POST",a.TOKEN_PATH));self.assertEqual(parse_qs(kw["body"].decode()),{"grant_type":["authorization_code"],"code":["c"*32],"client_id":[CUSTOMER_AUDIENCE],"client_secret":["x"*43],"redirect_uri":[CUSTOMER_CALLBACK],"code_verifier":["v"*43]})
            for bad in (ExchangeRequest("other","c"*32,"v"*43,CUSTOMER_CALLBACK),ExchangeRequest(exchange.provider_ref,"c"*32,"v"*43,REVIEW_ORIGIN+"/review/oidc/callback"),ExchangeRequest(exchange.provider_ref,"bad","v"*43,CUSTOMER_CALLBACK)):
                with self.assertRaises(Exception):exchange(bad)
            self.assertEqual(len(sent),1)
    def test_customer_request_wrapper_server_key_current_pg_contract_mock_only(self):
        v,_,_,_,_=fixture();session="s"*43;ctx=Context(v["tenant"],v["actors"]["customer_subject"],True,False)
        with tempfile.TemporaryDirectory() as td:
            marker=a.OneShotRequest(Path(td)/"request.sqlite");app=object.__new__(a.CanonicalCustomerRequestApp);app._v=v;app._request_gate=marker
            calls=[];app._authority=SimpleNamespace(verify=lambda token:ctx if token==session else None)
            app._request=SimpleNamespace(ask=lambda d,k:(calls.append((d,k)) or Response(202,{"status":"QUEUED"})))
            args=dict(host="customer.product-test.smarton.invalid",scheme="https",target=a.FORM,cookie_header=a.SESSION+"="+session)
            reply=app.handle(**args,method="GET");self.assertEqual(reply.status,200);self.assertEqual(calls,[])
            import re
            state=re.search(r'name="state_token" value="([^"]+)"',reply.body)[1];csrf=re.search(r'name="csrf_token" value="([^"]+)"',reply.body)[1]
            form=dict(state_token=state,csrf_token=csrf,choice="REQUEST_STRATEGY")
            def post(fields,origin=CUSTOMER_ORIGIN):return app.handle(**args,method="POST",origin=origin,content_type="application/x-www-form-urlencoded",body=urlencode(fields).encode("ascii"))
            self.assertEqual(post({**form,"request_key":"b"*48}).status,403);self.assertEqual(post(form,REVIEW_ORIGIN).status,403);self.assertEqual(calls,[])
            app._authority.verify=lambda _:Context("wrong",ctx.subject,True,False);self.assertEqual(post(form).status,403);self.assertEqual(calls,[])
            app._authority.verify=lambda _:ctx
            result=post(form);self.assertEqual((result.status,result.state),(202,"CANONICAL_REQUEST_QUEUED"));self.assertEqual(calls,[(a._digest(session),v["request_key"])])
            self.assertEqual(post(form).status,403);self.assertEqual(len(calls),1)
    def test_ambiguous_request_is_not_retried(self):
        v,_,_,_,_=fixture();session="s"*43;ctx=Context(v["tenant"],v["actors"]["customer_subject"],True,False)
        with tempfile.TemporaryDirectory() as td:
            app=object.__new__(a.CanonicalCustomerRequestApp);app._v=v;app._request_gate=a.OneShotRequest(Path(td)/"r.sqlite");app._authority=SimpleNamespace(verify=lambda _:ctx);calls=[]
            app._request=SimpleNamespace(ask=lambda d,k:(calls.append(True) or Response(503,{})))
            state,csrf=app._request_gate.open(session,v["request_key"],v["expires_at"])
            args=dict(host="customer.product-test.smarton.invalid",scheme="https",method="POST",target=a.FORM,cookie_header=a.SESSION+"="+session,origin=CUSTOMER_ORIGIN,content_type="application/x-www-form-urlencoded",body=urlencode(dict(state_token=state,csrf_token=csrf,choice="REQUEST_STRATEGY")).encode())
            self.assertEqual(app.handle(**args).state,"CANONICAL_REQUEST_UNKNOWN_HOLD");self.assertEqual(app.handle(**args).status,403);self.assertEqual(calls,[True])
if __name__=="__main__":unittest.main(verbosity=2)
