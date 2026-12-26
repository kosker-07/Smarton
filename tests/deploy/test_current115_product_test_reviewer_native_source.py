"""Local signed OIDC crypto/one-shot identity tests; no business role or action."""
import json,os,secrets,sqlite3,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs,urlsplit
from types import SimpleNamespace
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_product_test_native_identity import canonical,digest
from internal.runtime.current115_product_test_canonical_binding import parse_binding,reviewer_policy_inputs
from tests.deploy.current115_product_test_active_scope_contract import product_test_reviewer_policy_commitment
from tests.deploy import current115_product_test_reviewer_native as r
from test_current115_product_test_canonical_customer_source import fixture
class Cases(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time());v,_,old,native,identity=fixture();self.identity=identity
        self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048);self.keys={"test-key":self.key.public_key()}
        public={"test-key":digest(self.key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))}
        i=identity.record()
        dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":r.ISSUER,"audiences":[r.CUSTOMER_AUDIENCE,r.AUDIENCE],"subjects":[i["customer_external_sub"],i["reviewer_external_sub"]],"public":public}
        v["native_key_policy_sha"]=digest(canonical(dual))
        def parse(v):
            raw=canonical(v);return parse_binding(raw,expected_sha=digest(raw),native=native,identity=identity,expected_native_policy_sha=v["native_key_policy_sha"],expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=v["scratch_identity_commitment_sha"],now=self.now)
        v["product_identity_policy_sha"]=product_test_reviewer_policy_commitment(**reviewer_policy_inputs(parse(v),public_spki=public));self.binding=parse(v);self.policy=r.ReviewerPolicy.from_binding(self.binding,identity,self.keys,now=self.now);self.v=v
    def signed(self,expected_nonce,**kwargs):
        claims=dict(iss=r.ISSUER,sub=self.policy.external_sub,aud=r.AUDIENCE,azp=r.AUDIENCE,iat=self.now,exp=self.now+60,auth_time=self.now,nonce=expected_nonce,acr="2",amr=["pwd","mfa"]);claims.update(kwargs)
        return jwt.encode(claims,self.key,algorithm="RS256",headers={"kid":"test-key"})
    def test_default_closed_and_exact_distinct_policy(self):
        self.assertEqual(r.REVIEWED_PRODUCT_TEST_REVIEWER_NATIVE_PINS,())
        with self.assertRaises(Exception):r.gate()
        self.assertEqual(self.policy.identity_policy_sha,self.v["product_identity_policy_sha"]);self.assertNotEqual(self.policy.reviewer_actor,self.v["actors"]["customer_subject"])
        with self.assertRaises(Exception):r.ReviewerPolicy.from_binding(self.binding,self.identity,{"other":self.key.public_key()},now=self.now)
    def test_actual_signed_token_exact_audience_mfa_and_freshness(self):
        nonce=r.token();seen=[]
        with patch.object(r,"gate"):
            good=self.policy.verify(self.signed(nonce),purpose=r.INITIAL,expected_nonce=nonce,redeem_nonce=lambda n:seen.append(n) or True,clock=lambda:self.now)
            self.assertEqual(good,VerifiedIdentity(self.policy.tenant,self.policy.reviewer_actor,True));self.assertEqual(seen,[nonce])
            for changes in ({"aud":r.CUSTOMER_AUDIENCE},{"sub":self.v["customer_external_sub"]},{"acr":"1"},{"amr":["mfa"]},{"amr":["pwd","mfa","sms"]},{"auth_time":self.now-301},{"exp":self.now+301},{"nonce":r.token()}):
                seen.clear();self.assertIsNone(self.policy.verify(self.signed(nonce,**changes),purpose=r.INITIAL,expected_nonce=nonce,redeem_nonce=lambda n:seen.append(n) or True,clock=lambda:self.now));self.assertEqual(seen,[])
            seen.clear();self.assertIsNone(self.policy.verify(self.signed(nonce),purpose=r.STEPUP,expected_nonce=r.token(),redeem_nonce=lambda n:seen.append(n) or True,clock=lambda:self.now));self.assertEqual(seen,[])
            self.assertIsNone(self.policy.verify(self.signed(nonce),purpose=r.STEPUP,expected_nonce=nonce,redeem_nonce=lambda n:False,clock=lambda:self.now))
    def test_actual_local_initial_claim_once_and_signed_identity(self):
        with tempfile.TemporaryDirectory() as td,patch.object(r,"gate"):
            path=Path(td)/"initial.sqlite";s=r.InitialReviewerStore(path,self.policy,clock=lambda:self.now);browser=r.token();a=s.begin(browser)
            with self.assertRaises(Exception):s.claim(r.token(),a.state)
            nonce,pkce,until=s.claim(browser,a.state)
            self.assertEqual(a.nonce,nonce)
            with self.assertRaises(Exception):s.claim(browser,a.state)
            raw=self.signed(nonce);session=s.complete(raw,nonce=nonce,until=until)
            self.assertEqual(s.current(session),VerifiedIdentity(self.policy.tenant,self.policy.reviewer_actor,True));self.assertIsNone(s.current(r.token()))
            with self.assertRaises(Exception):s.complete(raw,nonce=nonce,until=until)
            with self.assertRaises(Exception):s.begin(browser)
            with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
                row=db.execute("SELECT phase,binding_sha,policy_sha FROM initial").fetchone();self.assertEqual(row,("VERIFIED",self.binding.digest,self.policy.identity_policy_sha))
            for secret in (browser,a.state,nonce,pkce,raw,session):self.assertNotIn(secret.encode(),path.read_bytes())
    def test_failed_signed_callback_consumed_no_retry_or_session(self):
        with tempfile.TemporaryDirectory() as td,patch.object(r,"gate"):
            s=r.InitialReviewerStore(Path(td)/"initial.sqlite",self.policy,clock=lambda:self.now);b=r.token();a=s.begin(b);nonce,_,until=s.claim(b,a.state)
            with self.assertRaises(Exception):s.complete(self.signed(nonce,aud=r.CUSTOMER_AUDIENCE),nonce=nonce,until=until)
            with self.assertRaises(Exception):s.claim(b,a.state)
            with self.assertRaises(Exception):s.complete(self.signed(nonce),nonce=nonce,until=until)
            # Even a direct second trusted completion cannot retry; no session.
            self.assertIsNone(s.current(r.token()))
    def test_actual_local_root_readonly_witness_not_product_authority(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as td,patch.object(r,"gate"):
            path=Path(td)/"initial.sqlite";s=r.InitialReviewerStore(path,self.policy,clock=lambda:self.now);browser=r.token();a=s.begin(browser);nonce,_,until=s.claim(browser,a.state);session=s.complete(self.signed(nonce),nonce=nonce,until=until)
            os.chown(path,65534,65534);a=path.lstat();ident=(a.st_dev,a.st_ino);session_sha=r.commitment(r.INITIAL,"session",session)
            before=path.read_bytes();w=r.observe_initial_identity(path,self.policy,session_sha,file_identity=ident,now=self.now)
            self.assertEqual((w.binding_sha,w.policy_sha,w.session_sha,w.expires_at),(self.binding.digest,self.policy.identity_policy_sha,session_sha,until));self.assertEqual(before,path.read_bytes())
            self.assertNotIn(session.encode(),path.read_bytes());self.assertNotIn(nonce.encode(),path.read_bytes())
            for wrong in ("f"*64,session_sha):
                with self.assertRaises(Exception):r.observe_initial_identity(path,self.policy,wrong,file_identity=ident if wrong!=session_sha else (0,0),now=self.now)
            with self.assertRaises(Exception):r.observe_initial_identity(path,self.policy,session_sha,file_identity=ident,now=until)
    def test_exact_reviewer_only_exchange_body_no_customer_secret(self):
        calls=[]
        class Fake:
            def __init__(self,*_,**__):pass
            def request(self,method,path,*,body,headers):calls.append((method,path,parse_qs(body.decode("ascii"))))
            def getresponse(self):return SimpleNamespace(status=200,getheader=lambda *a:"application/json",read=lambda n:b'{"id_token":"synthetic","token_type":"Bearer"}')
            def close(self):pass
        x=object.__new__(r.ReviewerExchange);x._ctx=None;x._secret="s"*43;x._ip="10.0.0.2";x._cert="1"*64
        with patch.object(r,"HTTPSConnection",Fake):self.assertEqual(x.exchange("synthetic-test-code","p"*43),"synthetic")
        self.assertEqual(len(calls),1);self.assertEqual(calls[0],("POST",r.TOKEN_PATH,{"grant_type":["authorization_code"],"code":["synthetic-test-code"],"client_id":[r.AUDIENCE],"client_secret":["s"*43],"redirect_uri":[r.CALLBACK],"code_verifier":["p"*43]}))
    def test_http_actual_server_state_and_no_action_route(self):
        with tempfile.TemporaryDirectory() as td,patch.object(r,"gate"):
            s=r.InitialReviewerStore(Path(td)/"initial.sqlite",self.policy,clock=lambda:self.now);exchange=object.__new__(r.ReviewerExchange)
            app=r.ReviewerInitialApp(s,exchange);host=urlsplit(r.REVIEW_ORIGIN).hostname
            def call(method,target,cookie=""):return app.handle(host=host,scheme="https",method=method,target=target,cookie_header=cookie)
            a=call("GET","/login");self.assertEqual((a.status,a.marker),(303,"REVIEWER_INITIAL_AUTH_REQUIRED"))
            p=parse_qs(urlsplit(a.location).query);self.assertEqual(p["client_id"],[r.AUDIENCE]);self.assertEqual(p["max_age"],["0"])
            cookies=a.cookies[0].split(";")[0];code="synthetic-code-for-local-test"
            cb=urlsplit(r.CALLBACK).path+"?"+__import__("urllib.parse",fromlist=["urlencode"]).urlencode({"code":code,"state":p["state"][0],"iss":r.ISSUER})
            with patch.object(r.ReviewerExchange,"exchange",return_value=self.signed(p["nonce"][0])) as x:
                good=call("GET",cb,cookies);self.assertEqual(good.status,303);self.assertEqual(x.call_count,1)
                self.assertEqual(call("GET",cb,cookies).status,403);self.assertEqual(x.call_count,1)
            sc=good.cookies[0].split(";")[0];self.assertEqual(call("GET",r.INITIAL_PAGE,sc).marker,"REVIEWER_INITIAL_IDENTITY_ONLY")
            self.assertEqual(call("POST","/review/metadata/decision",sc).status,403);self.assertEqual(call("GET","/review/metadata/decision",sc).status,404)
            self.assertEqual(call("GET","/review/oidc/callback?wrong",sc).status,403)
if __name__=="__main__":unittest.main(verbosity=2)
