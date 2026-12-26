"""Pure exact fresh-browser protocol tests: never launches browser."""
from dataclasses import asdict
from hashlib import sha256
import base64,unittest
from urllib.parse import urlencode
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_browser as m

class Case(unittest.TestCase):
    def fixture(self):
        from uuid import UUID
        user=m.SyntheticUser(str(UUID(int=87654321)), "product-test-customer-"+"a"*12, "p"*43+"-Az1!", "b"*40)
        return dict(purpose=m.PURPOSE,scope_sha="d"*64,issuer_policy_sha="e"*64,issuer_ip="10.11.12.4",customer_ip="10.11.12.5",ui_cidr="10.11.12.0/24",issuer_pin=base64.b64encode(b"a"*32).decode(),customer_pin=base64.b64encode(b"b"*32).decode(),customer=asdict(user),expires_at=110)
    def parse(self,v,now=100):
        raw=m.canonical(v);return m.parse_plan(raw,expected_sha=m.digest(raw),now=now)
    def test_exact_plan_and_disjoint_peers(self):
        v=self.fixture();p=self.parse(v);self.assertEqual((p.scope_sha,p.expires_at),("d"*64,110))
        for x in (dict(v,customer_ip=v["issuer_ip"]),dict(v,customer_pin=v["issuer_pin"]),dict(v,expires_at=100),dict(v,expires_at=221),dict(v,extra=True),dict(v,customer=dict(v["customer"],username="product-test-reviewer-"+"a"*12))):
            with self.assertRaises((ValueError,RuntimeError)):self.parse(x)
    def test_exact_hash_only_event(self):
        token="a"*43;sha=m.session_digest_sha(token)
        self.assertEqual(sha,sha256(sha256(token.encode()).digest()).hexdigest())
        p=self.parse(self.fixture())
        enc=lambda b:base64.urlsafe_b64encode(b*32).rstrip(b"=").decode()
        state,nonce,pkce,binding=(enc(x) for x in (b"s",b"n",b"p",b"b"))
        url=m.AUTH+"?"+urlencode(dict(client_id=m.CUSTOMER_AUDIENCE,response_type="code",scope="openid",redirect_uri=m.CUSTOMER_CALLBACK,state=state,nonce=nonce,code_challenge=pkce,code_challenge_method="S256",acr_values="2",prompt="login",max_age="0"))
        nonce_sha,challenge=m.authorization_commitments(url,binding,p.issuer_policy_sha)
        self.assertEqual(nonce_sha,sha256(nonce.encode()).hexdigest());self.assertEqual(challenge[2],(b"p"*32).hex())
        w=m.FreshBrowserWitness(p.scope_sha,p.issuer_policy_sha,sha,nonce_sha,challenge);event=m.ready_event(w)
        self.assertEqual(event,m.EVENT+(" ".join((p.scope_sha,p.issuer_policy_sha,sha,nonce_sha,*challenge))+"\n").encode())
        for raw in (token,state,nonce,pkce,binding):self.assertNotIn(raw.encode(),event)
        with self.assertRaises((ValueError,RuntimeError)):m.ready_event(None)
    def test_exact_route_allowlist(self):
        for url,method in ((m.CUSTOMER_ORIGIN+"/login","GET"),(m.CUSTOMER_ORIGIN+m.CURRENT,"GET"),(m.CUSTOMER_CALLBACK+"?code=synthetic","GET"),(m.AUTH+"?synthetic","GET"),(m.ISSUER+"/login-actions/authenticate","POST")):
            self.assertTrue(m.route_allowed(url,method))
        for url,method in ((m.CUSTOMER_ORIGIN+"/strategy","GET"),(m.CUSTOMER_ORIGIN+m.CURRENT,"POST"),(m.CUSTOMER_ORIGIN+"/login?extra=1","GET"),(m.CUSTOMER_CALLBACK,"GET"),("https://example.invalid/","GET"),(m.AUTH+"#fragment","GET")):
            self.assertFalse(m.route_allowed(url,method))
    def test_dormant_gate_before_io(self):
        with patch.object(m.os,"open") as op,patch.object(m,"fresh_customer_browser") as browser:
            with self.assertRaises(Exception):m.read_plan("/tmp/fresh-customer-plan.json","a"*64)
            with self.assertRaises(Exception):m.event(None)
            op.assert_not_called();browser.assert_not_called()
if __name__=="__main__":unittest.main()
