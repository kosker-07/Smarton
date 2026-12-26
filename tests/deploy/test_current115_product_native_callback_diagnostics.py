"""Source-only callback rejection diagnostics, no real token exchange/authority."""
import ast,contextlib,io,json,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from urllib.parse import parse_qs,urlsplit
from internal.runtime.current115_metadata_reviewer_native_identity import reviewer_authorization_url,INITIAL_AUTH
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.runtime import current115_product_test_native_app as app
from internal.runtime.current115_product_test_profile import ISSUER,CUSTOMER_ORIGIN,AUDIENCE
from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE,Hold
import current115_product_test_native_scratch_supervisor as host
ROOT=Path(__file__).resolve().parents[2]
APP="internal/runtime/current115_product_test_native_app.py"
class Cases(unittest.TestCase):
    def test_actual_generated_jwt_contract_flags_no_claim_values(self):
        now=int(time.time());key=rsa.generate_private_key(public_exponent=65537,key_size=2048);other=rsa.generate_private_key(public_exponent=65537,key_size=2048);nonce="n"*43;sub="raw-synthetic-subject"
        claims=dict(iss=ISSUER,aud=CUSTOMER_AUDIENCE,sub=sub,iat=now,auth_time=now,exp=now+120,nonce=nonce,acr="2",amr=["pwd","mfa"])
        def observe(v,private=key):
            token=jwt.encode(v,private,algorithm="RS256",headers={"kid":"k"});o=app.token_contract(token,audience=CUSTOMER_AUDIENCE,subject=sub,nonce=nonce,keys={"k":key.public_key()},now=now)
            self.assertEqual(set(o),app.TOKEN_CONTRACT_FIELDS);self.assertTrue(all(type(x) is bool for x in o.values()));self.assertNotIn(sub,json.dumps(o));self.assertNotIn(token,json.dumps(o));return o
        self.assertTrue(all(observe(claims).values()))
        missing=dict(claims);missing.pop("auth_time");o=observe(missing);self.assertFalse(o["required_all"] or o["auth_time_present"] or o["signature_registered_claims"])
        self.assertFalse(observe({**claims,"aud":AUDIENCE})["audience_match"]);self.assertFalse(observe({**claims,"amr":["pwd"]})["mfa_present"]);self.assertFalse(observe({**claims,"nonce":"x"*43})["nonce_match"]);self.assertFalse(observe(claims,other)["signature_registered_claims"])
    def test_exchange_status_body_and_token_shape_mock_only(self):
        e=object.__new__(app.PinnedIssuerExchange);e._ctx=None;e._secrets={"customer":"x"*43};e._ip="10.1.1.2";e._cert="0"*64
        sent=[]
        for status,ctype,raw,phase in ((400,"application/json",b'{}',"status_content_type"),(200,"text/html",b"<raw-secret>","status_content_type"),(200,"application/json",b"not-json-raw-secret","json_decode"),(200,"application/json",b"{}","id_token_shape"),(200,"application/json",b'{"id_token":"raw-synthetic-token","token_type":"Bearer"}',"complete")):
            class Fake:
                def __init__(self,*args,**kw):pass
                def request(self,*args,**kw):sent.append((args,kw))
                def getresponse(self):return SimpleNamespace(status=status,getheader=lambda k,default:ctype,read=lambda n:raw)
                def close(self):pass
            d=app.callback_diagnostic()
            with patch.object(app,"HTTPSConnection",Fake):
                if phase=="complete":self.assertEqual(e.exchange("customer","a"*32,"b"*43,diagnostic=d),"raw-synthetic-token")
                else:
                    with self.assertRaises(Exception):e.exchange("customer","a"*32,"b"*43,diagnostic=d)
            args,kw=sent[-1];self.assertEqual(args,("POST",app.TOKEN_PATH));self.assertEqual(parse_qs(kw["body"].decode("ascii"),strict_parsing=True),{"grant_type":["authorization_code"],"code":["a"*32],"client_id":[CUSTOMER_AUDIENCE],"client_secret":["x"*43],"redirect_uri":[app.CUSTOMER_CALLBACK],"code_verifier":["b"*43]});self.assertEqual(d["http_status"],status);self.assertEqual(d["exchange_phase"],phase);self.assertNotIn("raw-secret",json.dumps(d));self.assertNotIn("raw-synthetic-token",json.dumps(d))
        before=len(sent)
        with patch.object(app,"HTTPSConnection",Fake):
            for mode,code,verifier in (("customer","bad", "b"*43),("customer","bad code"+"a"*32,"b"*43),("customer","a"*32,"invalid"),("wrong","a"*32,"b"*43),(None,"a"*32,"b"*43)):
                with self.assertRaises(Exception):e.exchange(mode,code,verifier,diagnostic=app.callback_diagnostic())
        self.assertEqual(len(sent),before)
        # Successful previous native callback sends the same fixed six fields,
        # including the actual claimed authorization code (not a new source).
        prev=ast.parse((ROOT/"internal/runtime/current115_metadata_reviewer_fixture_http.py").read_text())
        f=next(x for c in prev.body if isinstance(c,ast.ClassDef) and c.name=="FixtureCodeExchange" for x in c.body if isinstance(x,ast.FunctionDef) and x.name=="exchange")
        encoded=next(x for x in ast.walk(f) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=="urlencode")
        self.assertEqual({x.value for x in encoded.args[0].keys},{"grant_type","client_id","client_secret","redirect_uri","code_verifier","code"})
        print("EXACT_FIXED_CODE_PKCE_TOKEN_BODY_MATCH_PREVIOUS_NATIVE_CONTRACT",flush=True)
    def test_actual_local_login_request_exact_fresh_auth_contract(self):
        now=int(time.time())
        with tempfile.TemporaryDirectory() as td:
            store=app.LocalPrecursorStore(Path(td)/"state.sqlite",clock=lambda:now)
            a=object.__new__(app.NativePrecursorApp);a._store=store;a._v={"actors":{"customer_subject":"product-test-customer"},"expires_at":now+180}
            reply=a.handle(host="customer.product-test.smarton.invalid",method="GET",target="/login")
            self.assertEqual((reply.status,reply.state),(303,"INITIAL_NATIVE_LOGIN_REQUIRED"))
            q=parse_qs(urlsplit(reply.location).query,strict_parsing=True)
            old=parse_qs(urlsplit(reviewer_authorization_url(purpose=INITIAL_AUTH,server_state="a"*43,server_nonce="b"*43,pkce_challenge="c"*43)).query,strict_parsing=True)
            self.assertEqual(set(q),set(old));self.assertEqual(q["max_age"],old["max_age"]);self.assertEqual(q["max_age"],["0"])
            for k in ("response_type","scope","code_challenge_method","prompt","acr_values"):self.assertEqual(q[k],old[k])
            self.assertEqual(q["client_id"],[CUSTOMER_AUDIENCE]);self.assertEqual(q["redirect_uri"],[app.CUSTOMER_CALLBACK])
            print("EXACT_FRESH_NATIVE_REQUEST_MAX_AGE_ZERO",flush=True)
    def test_real_local_claimed_callback_refusal_reports_without_redeem_retry(self):
        now=int(time.time());key=rsa.generate_private_key(public_exponent=65537,key_size=2048);subject="raw-synthetic-subject"
        with tempfile.TemporaryDirectory() as td:
            store=app.LocalPrecursorStore(Path(td)/"a.sqlite",clock=lambda:now)
            binding=app.token();state,nonce,_=store.begin("customer",binding,now+120);calls=[]
            # Deliberately signed synthetic JWT missing required auth_time.
            token=jwt.encode(dict(iss=ISSUER,aud=CUSTOMER_AUDIENCE,sub=subject,iat=now,exp=now+120,nonce=nonce,acr="2",amr=["pwd","mfa"]),key,algorithm="RS256",headers={"kid":"k"})
            def exchange(mode,code,verifier,diagnostic=None):
                calls.append(True);diagnostic["exchange_phase"]="complete";return token
            a=object.__new__(app.NativePrecursorApp);a._store=store;a._exchange=SimpleNamespace(exchange=exchange);a._keys={"k":key.public_key()};a._v={"actors":{"customer_subject":"product-test-customer"},"tenant":"product-test-tenant","customer_external_sub":subject,"expires_at":now+180}
            args=dict(host="customer.product-test.smarton.invalid",method="GET",target="/oidc/callback?"+app.urlencode(dict(code="c"*32,state=state,iss=ISSUER)),cookie_header=app.INIT+"="+binding)
            out=io.StringIO()
            with contextlib.redirect_stdout(out):reply=a.handle(**args)
            self.assertEqual((reply.status,reply.state),(403,"HOLD"));self.assertEqual(calls,[True])
            data=json.loads(out.getvalue().removeprefix("PRODUCT_TEST_NATIVE_CALLBACK_DIAGNOSTIC "));self.assertEqual(data["phase"],"callback_verify");self.assertFalse(data["claim_contract"]["auth_time_present"] or data["redeem_attempted"] or data["verified"])
            self.assertNotIn(token,out.getvalue());self.assertNotIn(subject,out.getvalue());self.assertNotIn(state,out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(a.handle(**args).status,403)
            self.assertEqual(calls,[True])
    def test_root_exact_finite_callback_record_only(self):
        valid=app.callback_diagnostic();valid.update(phase="callback_verify",exchange_phase="complete",http_status=200,claim_contract={k:False for k in app.TOKEN_CONTRACT_FIELDS})
        for value,ok in ((valid,True),({**valid,"claim_contract":{"raw-secret":True}},False),({**valid,"http_status":"raw-secret"},False),({**valid,"raw":"raw-secret"},False)):
            out=io.StringIO();raw=b"raw-secret\nPRODUCT_TEST_NATIVE_CALLBACK_DIAGNOSTIC "+json.dumps(value).encode()+b"\n"
            with patch.object(host,"owned",return_value={}),patch.object(host.subprocess,"run",return_value=subprocess.CompletedProcess([],0,raw,b"raw-secret")),contextlib.redirect_stdout(out):host.app_callback_diagnostic("app","label")
            self.assertEqual(json.loads(out.getvalue())["observed"],ok);self.assertNotIn("raw-secret",out.getvalue())
    def test_original_exchange_and_callback_guards_unchanged(self):
        before=subprocess.run(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show","2a056365fd21aa40b95708eb3f5fdeddeb132b8a:"+APP],check=True,capture_output=True).stdout
        old=ast.parse(before);new=ast.parse((ROOT/APP).read_text())
        def function(tree,cls,name):return next(x for c in tree.body if isinstance(c,ast.ClassDef) and c.name==cls for x in c.body if isinstance(x,ast.FunctionDef) and x.name==name)
        for cls,name in (("PinnedIssuerExchange","exchange"),("NativePrecursorApp","handle")):
            a=function(old,cls,name);b=function(new,cls,name)
            def guards(node):return sorted(ast.dump(x,include_attributes=False) for x in ast.walk(node) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=="need")
            self.assertEqual(guards(a),guards(b))
        def calls(tree,name):return [x for x in ast.walk(tree) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id==name]
        x=calls(function(old,"NativePrecursorApp","handle"),"OIDCIdentityVerifier")[0];y=calls(function(new,"NativePrecursorApp","handle"),"OIDCIdentityVerifier")[0]
        self.assertEqual([ast.dump(k,include_attributes=False) for k in x.keywords if k.arg!="redeem_nonce"],[ast.dump(k,include_attributes=False) for k in y.keywords if k.arg!="redeem_nonce"])
if __name__=="__main__":unittest.main(verbosity=2)
