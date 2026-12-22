"""Actual signed JWT + AES-GCM, disposable in-process challenge state fixture.

Real PostgreSQL claim/redeem is covered separately in challenge authority CI.
No provider exchange or credentials. No raw token/cookie is printed.
"""
import secrets
import time
import unittest
from threading import Lock,Barrier
from concurrent.futures import ThreadPoolExecutor
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from internal.auth.oidc_callback import AuthorizationCoordinator,ExchangeResult,_decode,_encode
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,_pkce
from internal.auth.oidc_identity import SubjectBinding
from internal.auth.session import VerifiedIdentity

_ORIGIN="https://panel.example.invalid"
_ISS="https://identity.example.invalid/issuer"
_AUD="smarton-fixture"
_ACR="urn:fixture:mfa"
_PROVIDER="pinned-fixture-policy"
_PATH="/oidc/callback"

class ChallengeFixture(PostgresAuthorizationChallenges):
    """Thread-safe digest-only mirror of claim semantics, NOT database evidence."""
    def __init__(self):
        super().__init__(lambda:None,expected_database="fixture")
        self.lock=Lock();self.rows={};self.calls=[];self.deny_claim=False;self.deny_redeem=False
    def _call(self,op,args):
        with self.lock:
            self.calls.append(op)
            if op=="issue":
                state,*tail=args
                if state in self.rows:return False
                self.rows[state]=(tuple(tail[:-1]),None,False)
                return True
            state=args[0]
            row=self.rows.get(state)
            if row is None:return False
            stored,claim,redeemed=row
            if op=="claim":
                if self.deny_claim or claim is not None or args[1:5]!=stored:return False
                self.rows[state]=(stored,args[5],False)
                return True
            if self.deny_redeem or redeemed or claim!=args[4] or args[1:4]!=(stored[0],stored[2],stored[3]):return False
            self.rows[state]=(stored,claim,True);return True

class CallbackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.foreign=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.now=int(time.time());self.key=secrets.token_bytes(32);self.binding=secrets.token_urlsafe(32)
        self.store=ChallengeFixture();self.exchanges=[];self.issued=[];self.exchange_behavior="good"
        self.session=secrets.token_urlsafe(32);self.code=secrets.token_urlsafe(40);self.claim_change={}
        self.coordinator=self.make();self.start=self.coordinator.begin(browser_binding=self.binding,request_origin=_ORIGIN)
        self.assertIsNotNone(self.start)
        self.cookie=self.start.set_cookie.split(";",1)[0].split("=",1)[1]
    def make(self,**kwargs):
        opts=dict(cookie_key=self.key,origin=_ORIGIN,callback_path=_PATH,provider_ref=_PROVIDER,
                  issuer=_ISS,audience=_AUD,keys={"k":self.private.public_key()},
                  bindings={"external":SubjectBinding("Tenant-A","viewer-a")},mfa_acr={_ACR},
                  exchange=self.exchange,issue_session=self.issue,clock=lambda:self.now,
                  challenge_ttl=300,session_ttl=300)
        opts.update(kwargs);return AuthorizationCoordinator(self.store,**opts)
    def exchange(self,request):
        self.exchanges.append(request)
        self.assertEqual(self.store.calls[-1],"claim") # single-thread normal path
        if self.exchange_behavior=="raise":raise RuntimeError("private")
        if self.exchange_behavior=="malformed":return {"id_token":"fake"}
        claims=dict(iss=_ISS,aud=_AUD,sub="external",iat=self.now-2,auth_time=self.now-3,
                    exp=self.now+120,nonce=self.start.nonce,acr=_ACR,amr=["mfa"])
        claims.update(self.claim_change)
        return ExchangeResult(jwt.encode(claims,self.foreign if self.exchange_behavior=="foreign" else self.private,
                                         algorithm="RS256",headers={"kid":"k"}))
    def issue(self,identity,ttl):
        self.issued.append((identity,ttl))
        return self.session
    def callback(self,coordinator=None,**kwargs):
        values=dict(browser_binding=self.binding,request_origin=_ORIGIN,cookie_value=self.cookie,
                    state=self.start.state,code=self.code)
        values.update(kwargs)
        return (coordinator or self.coordinator).callback(**values)
    def deny(self,*args,**kwargs):
        result=self.callback(*args,**kwargs)
        self.assertIsNone(result.session_token)
        self.assertIn("Max-Age=0",result.clear_cookie)
        return result
    def test_encrypted_transport_and_secure_cookie(self):
        self.assertTrue(self.start.set_cookie.startswith("__Host-smarton-oidc="))
        self.assertIn("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300",self.start.set_cookie)
        self.assertNotIn("Domain=",self.start.set_cookie)
        self.assertEqual(self.start.code_challenge_method,"S256")
        self.assertEqual(self.start.redirect_uri,_ORIGIN+_PATH)
        self.assertNotIn(self.start.state,self.cookie)
        self.assertNotIn(self.start.nonce,self.cookie)
        self.assertNotIn(self.start.state,repr(self.start))
        self.assertNotIn(self.start.nonce,_decode(self.cookie).decode("latin1"))
        self.assertEqual(set(self.store.calls),{"issue"})
    def test_complete_claim_exchange_redeem_issue_and_replay(self):
        r=self.callback()
        self.assertEqual(r.session_token,self.session)
        self.assertEqual(self.issued,[(VerifiedIdentity("Tenant-A","viewer-a",True),300)])
        self.assertEqual(self.store.calls,["issue","claim","redeem"])
        request=self.exchanges[0]
        self.assertEqual(request.provider_ref,_PROVIDER);self.assertEqual(request.redirect_uri,_ORIGIN+_PATH)
        self.assertEqual(request.code,self.code)
        self.assertEqual(_encode(_pkce(request.pkce_verifier)),self.start.code_challenge)
        for secret in (self.session,self.start.nonce,self.start.state,self.code,request.pkce_verifier):
            self.assertNotIn(secret,repr(r));self.assertNotIn(secret,repr(request))
        self.deny();self.assertEqual(len(self.exchanges),1);self.assertEqual(len(self.issued),1)
    def test_bad_state_code_origin_and_browser_never_exchange(self):
        for change in ({"state":secrets.token_urlsafe(32)},{"code":""},{"code":"bad code"},
                       {"request_origin":"https://wrong.invalid"},{"browser_binding":secrets.token_urlsafe(32)}):
            self.deny(**change)
        self.assertEqual(self.store.calls,["issue"])
        self.assertEqual(self.exchanges,[]);self.assertEqual(self.issued,[])
    def test_expired_cookie_never_claims(self):
        self.now+=300;self.deny()
        self.assertEqual(self.store.calls,["issue"])
    def test_tamper_and_noncanonical_cookie_never_claim(self):
        blob=bytearray(_decode(self.cookie));blob[-1]^=1
        for value in (_encode(blob),self.cookie+"=",self.cookie+"A",""*1,"x"*1025):
            self.deny(cookie_value=value)
        self.assertEqual(self.store.calls,["issue"])
    def test_cross_provider_origin_path_or_policy_rotation_denied(self):
        for change in ({"provider_ref":"other"},{"origin":"https://other.invalid"},{"callback_path":"/other"},
                       {"cookie_key":secrets.token_bytes(32)},{"audience":"different"},
                       {"keys":{"k":self.foreign.public_key()}},{"mfa_acr":{"different"}},
                       {"session_ttl":301},{"bindings":{"external":SubjectBinding("Tenant-B","viewer-b")}}):
            other=self.make(**change)
            self.deny(other,request_origin=change.get("origin",_ORIGIN))
        self.assertEqual(self.store.calls,["issue"])
    def test_bad_pkce_even_authenticated_cookie_denied_by_durable_tuple(self):
        # Simulate trusted-key corruption or wrong PKCE saved in an internally
        # authenticated envelope; durable authority still rejects the tuple.
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import json
        blob=_decode(self.cookie);aad=self.coordinator._aad(self.binding)
        payload=json.loads(AESGCM(self.key).decrypt(blob[:12],blob[12:],aad))
        payload["verifier"]=secrets.token_urlsafe(32)
        nonce=secrets.token_bytes(12)
        bad=_encode(nonce+AESGCM(self.key).encrypt(nonce,json.dumps(payload).encode(),aad))
        self.deny(cookie_value=bad);self.assertEqual(self.store.calls,["issue","claim"])
        self.assertEqual(self.exchanges,[])
    def test_concurrent_callback_only_one_exchange_and_session(self):
        barrier=Barrier(2)
        def one():
            barrier.wait(timeout=2)
            return self.callback().session_token
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies=[pool.submit(one),pool.submit(one)]
            values=[f.result(timeout=5) for f in replies]
        self.assertEqual(sum(v is not None for v in values),1)
        self.assertEqual(len(self.exchanges),1)
        self.assertEqual(len(self.issued),1)
    def test_malformed_exchange_burns_state_and_no_issue(self):
        self.exchange_behavior="malformed";self.deny();self.deny()
        self.assertEqual(len(self.exchanges),1);self.assertEqual(self.issued,[])
    def test_exchange_error_burns_state_and_no_retry(self):
        self.exchange_behavior="raise";self.deny();self.deny()
        self.assertEqual(len(self.exchanges),1);self.assertEqual(self.issued,[])
        self.assertEqual(self.store.calls,["issue","claim","claim"])
    def test_wrong_nonce_failed_signature_and_mfa_never_issue(self):
        for change,behavior in (({"nonce":secrets.token_urlsafe(32)},"good"),({},"foreign"),({"amr":["pwd"]},"good")):
            self.start=self.coordinator.begin(browser_binding=self.binding,request_origin=_ORIGIN)
            self.cookie=self.start.set_cookie.split(";",1)[0].split("=",1)[1]
            self.claim_change=change;self.exchange_behavior=behavior
            self.deny();self.deny()
        self.assertEqual(len(self.exchanges),3)
        self.assertNotIn("redeem",self.store.calls);self.assertEqual(self.issued,[])
    def test_claim_failure_and_redeem_failure_closed(self):
        self.store.deny_claim=True;self.deny();self.assertEqual(self.exchanges,[])
        self.store.deny_claim=False;self.store.deny_redeem=True
        self.deny();self.assertEqual(len(self.exchanges),1);self.assertEqual(self.issued,[])
        self.deny();self.assertEqual(len(self.exchanges),1)
    def test_invalid_session_issue_burns_challenge(self):
        other=self.make(issue_session=lambda *_: "bad-token")
        self.deny(other);self.deny(other)
        self.assertEqual(len(self.exchanges),1);self.assertIn("redeem",self.store.calls)
    def test_config_invalid_origins_and_keys(self):
        for change in ({"origin":"http://panel.example.invalid"},{"origin":"https://panel.example.invalid/x"},
                       {"origin":"https://user@panel.example.invalid"},{"origin":"https://panel..invalid"},
                       {"origin":"https://panel.example.invalid:65536"},{"cookie_key":b"short"},
                       {"callback_path":"//evil.example"},{"session_ttl":901}):
            with self.assertRaises(ValueError):self.make(**change)
