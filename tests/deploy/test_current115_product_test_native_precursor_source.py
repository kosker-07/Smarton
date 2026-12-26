"""Closed native precursor source checks; actual local SQLite and RSA only."""
from pathlib import Path
from uuid import uuid4
import hashlib,json,os,secrets,tempfile,time,unittest
from urllib.parse import urlencode
from unittest.mock import patch
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.auth.session import VerifiedIdentity
from internal.runtime import current115_product_test_native_identity as n
from internal.runtime import current115_product_test_native_app as a
import current115_product_test_native_browser as b
from internal.runtime.current115_product_test_profile import PURPOSE,PROFILE,ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,CALLBACK,ROLE_FIELDS
def user(role):return n.SyntheticUser(str(uuid4()),"product-test-"+role+"-"+secrets.token_hex(6),secrets.token_urlsafe(32)+"-Az1!",secrets.token_hex(20))
def actors():return {k:n.FIXED_ACTORS.get(k,"product-test-"+k.replace("_","-")) for k in ROLE_FIELDS}
def scope(customer,reviewer,realm,now):
    return dict(purpose=n.PRECURSOR_PURPOSE,parent_purpose=PURPOSE,profile=PROFILE,issuer=ISSUER,customer_origin=CUSTOMER_ORIGIN,review_origin=REVIEW_ORIGIN,customer_audience=n.CUSTOMER_AUDIENCE,reviewer_audience=AUDIENCE,test_only=True,product_authority=False,tenant="product-test-tenant",actors=actors(),customer_external_sub=customer.external_sub,reviewer_external_sub=reviewer.external_sub,identity_db_cluster="1234567890123456789",db_cidr="10.234.21.0/28",ui_cidr="10.234.22.0/28",db_ip="10.234.21.2",issuer_db_ip="10.234.21.3",issuer_ui_ip="10.234.22.2",app_ui_ip="10.234.22.3",realm_sha=n.digest(realm),db_ca_sha="1"*64,issuer_ca_sha="2"*64,issuer_cert_sha="3"*64,ui_ca_sha="4"*64,ui_cert_sha="5"*64,expires_at=now+300)
class Source(unittest.TestCase):
    def test_exact_cold_realm_and_independent_compilation(self):
        customer=user("customer");reviewer=user("reviewer");realm=n.compile_realm(customer=customer,reviewer=reviewer,customer_secret=secrets.token_urlsafe(32),reviewer_secret=secrets.token_urlsafe(32));v=json.loads(realm)
        self.assertEqual(v["realm"],n.REALM);self.assertTrue(v["enabled"]);self.assertEqual({u["id"] for u in v["users"]},{customer.external_sub,reviewer.external_sub})
        self.assertEqual({c["clientId"] for c in v["clients"]},{n.CUSTOMER_AUDIENCE,AUDIENCE})
        self.assertEqual({tuple(c["redirectUris"]) for c in v["clients"]},{(n.CUSTOMER_CALLBACK,),(CALLBACK,)})
        for c in v["clients"]:
            self.assertTrue(c["enabled"] and c["standardFlowEnabled"]);self.assertFalse(c["publicClient"] or c["directAccessGrantsEnabled"] or c["implicitFlowEnabled"] or c["serviceAccountsEnabled"])
            self.assertEqual(c["attributes"]["pkce.code.challenge.method"],"S256")
        cold=json.loads((n.ROOT/n.BASE_REALM).read_text());self.assertFalse(cold["enabled"]);self.assertEqual(cold["users"],[])
        self.assertEqual(n.REVIEWED_NATIVE_PRECURSOR_PINS,())
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(n.Hold):n.activation_guard()
    def test_independent_scope_exact_mismatch_and_projection(self):
        customer=user("customer");reviewer=user("reviewer");realm=n.compile_realm(customer=customer,reviewer=reviewer,customer_secret=secrets.token_urlsafe(32),reviewer_secret=secrets.token_urlsafe(32));now=int(time.time());v=scope(customer,reviewer,realm,now);raw=n.canonical(v)
        p=n.parse_approval(raw,expected_sha=n.digest(raw),now=now);lines=n.issuer_projection(p,realm).decode().splitlines()
        self.assertEqual(len(lines),9);self.assertEqual(lines[0],n.PRECURSOR_PURPOSE);self.assertEqual(lines[-1],"test-only")
        for k,w in (("parent_purpose","SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1"),("profile","current115-product-a01-metadata-v1"),("reviewer_audience","smarton-product-metadata-review-v1"),("product_authority",True),("test_only",False),("customer_external_sub",reviewer.external_sub),("ui_cidr",v["db_cidr"]),("issuer_ui_ip",v["app_ui_ip"]),("issuer_ca_sha",v["db_ca_sha"]),("expires_at",now)):
            x=n.canonical({**v,k:w})
            with self.assertRaises(Exception):n.parse_approval(x,expected_sha=n.digest(x),now=now)
        with self.assertRaises(n.Hold):n.issuer_projection(p,realm+b" ")
    def test_actual_local_digest_transactions_and_independent_signed_precursors(self):
        now=int(time.time());key=rsa.generate_private_key(public_exponent=65537,key_size=2048);customer=user("customer");reviewer=user("reviewer");actor_map=actors()
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"local.sqlite";store=a.LocalPrecursorStore(path,clock=lambda:now)
            def login(mode,material,aud,actor):
                binding=a.token();state,nonce,challenge=store.begin(mode,binding,now+120)
                with self.assertRaises(n.Hold):store.claim(mode,a.token(),state)
                nonce2,verifier,until=store.claim(mode,binding,state);self.assertEqual(nonce,nonce2);self.assertEqual(until,now+120)
                with self.assertRaises(n.Hold):store.claim(mode,binding,state)
                v=OIDCIdentityVerifier(issuer=ISSUER,audience=aud,keys={"synthetic":key.public_key()},bindings={material.external_sub:SubjectBinding("product-test-tenant",actor)},mfa_acr={"2"},redeem_nonce=lambda nonce:store.redeem(mode,nonce),clock=lambda:now)
                claims=dict(iss=ISSUER,aud=aud,sub=material.external_sub,iat=now,exp=now+120,auth_time=now,nonce=nonce,acr="2",amr=["pwd","mfa"])
                sign=lambda c:jwt.encode(c,key,algorithm="RS256",headers={"kid":"synthetic"})
                self.assertIsNone(v.verify(sign({**claims,"sub":reviewer.external_sub if mode=="customer" else customer.external_sub}),expected_nonce=nonce))
                auth=v.verify(sign(claims),expected_nonce=nonce);self.assertTrue(type(auth) is VerifiedIdentity and auth.mfa)
                self.assertIsNone(v.verify(sign(claims),expected_nonce=nonce))
                return store.session(mode,auth,actor,"product-test-tenant",now+120)
            cs=login("customer",customer,n.CUSTOMER_AUDIENCE,actor_map["customer_subject"]);rs=login("reviewer",reviewer,AUDIENCE,actor_map["metadata_reviewer_actor"])
            def counts():
                c=store._db()
                try:return c.execute("SELECT count(*) FROM precursor").fetchone()[0]
                finally:c.close()
            self.assertEqual(counts(),0)
            f,g=store.open_form("reviewer",rs,actor_map["metadata_reviewer_actor"])
            with self.assertRaises(n.Hold):store.consume("reviewer",rs,actor_map["metadata_reviewer_actor"],f,g,"REVIEW_PRECURSOR")
            c,d=store.open_form("customer",cs,actor_map["customer_subject"])
            for invalid in ((cs,c,a.token()),(rs,c,d),(cs,a.token(),d)):
                with self.assertRaises(n.Hold):store.consume("customer",invalid[0],actor_map["customer_subject"],invalid[1],invalid[2],"CONSENT_PRECURSOR")
            self.assertEqual(counts(),0)
            self.assertTrue(store.consume("customer",cs,actor_map["customer_subject"],c,d,"CONSENT_PRECURSOR"))
            self.assertTrue(store.consume("reviewer",rs,actor_map["metadata_reviewer_actor"],f,g,"REVIEW_PRECURSOR"));self.assertEqual(counts(),2)
            with self.assertRaises(n.Hold):store.consume("reviewer",rs,actor_map["metadata_reviewer_actor"],f,g,"REVIEW_PRECURSOR")
            raw=path.read_bytes();self.assertNotIn(cs.encode(),raw);self.assertNotIn(rs.encode(),raw);self.assertNotIn(c.encode(),raw);self.assertNotIn(d.encode(),raw)
            print("ACTUAL_LOCAL_TWO_SYNTHETIC_PRECURSOR_ROWS_NOT_PRODUCT_RECEIPT",flush=True)
    def test_browser_exact_authorize_and_no_product_operation(self):
        q=dict(client_id=AUDIENCE,response_type="code",scope="openid",redirect_uri=CALLBACK,state="a"*43,nonce="b"*43,code_challenge="c"*43,code_challenge_method="S256",acr_values="2",prompt="login",max_age="0")
        b.exact_authorize(b.AUTH+"?"+urlencode(q),audience=AUDIENCE,callback=CALLBACK)
        for k,v in (("client_id",n.CUSTOMER_AUDIENCE),("redirect_uri",n.CUSTOMER_CALLBACK),("code_challenge_method","plain"),("nonce",q["state"]),("max_age","300")):
            with self.assertRaises(n.Hold):b.exact_authorize(b.AUTH+"?"+urlencode({**q,k:v}),audience=AUDIENCE,callback=CALLBACK)
        self.assertRegex(b.otp("11"*20,1234),r"^[0-9]{6}$")
        self.assertIn("productConsentReceipt",Path(b.__file__).read_text())
if __name__=="__main__":unittest.main(verbosity=2)
