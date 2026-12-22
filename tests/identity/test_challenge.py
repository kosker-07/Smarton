import unittest,secrets,base64
from hashlib import sha256
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,_digest,_pkce

class Capture(PostgresAuthorizationChallenges):
    def __init__(self):
        super().__init__(lambda:None,expected_database="fixture")
        self.calls=[];self.result=True
    def _call(self,op,params):
        self.calls.append((op,params))
        return self.result

class ChallengeTests(unittest.TestCase):
    def setUp(self):
        self.store=Capture();self.binding=secrets.token_urlsafe(32);self.provider="pinned_provider_1"
    def test_only_digests_and_bounded_ttl(self):
        challenge=self.store.begin(self.provider,self.binding)
        self.assertEqual(len({challenge.state,challenge.nonce,challenge.pkce_verifier}),3)
        self.assertEqual(challenge.code_challenge,base64.urlsafe_b64encode(sha256(challenge.pkce_verifier.encode()).digest()).decode().rstrip("="))
        op,args=self.store.calls[-1]
        self.assertEqual(op,"issue")
        self.assertEqual(args,(_digest("state",challenge.state),_digest("nonce",challenge.nonce),
                              _pkce(challenge.pkce_verifier),_digest("browser",self.binding),
                              _digest("provider",self.provider),300))
        self.assertTrue(all(type(v) is bytes and len(v)==32 for v in args[:-1]))
        self.assertNotIn(challenge.nonce,repr(challenge))
    def test_claim_binds_callback_and_private_winner(self):
        c=self.store.begin(self.provider,self.binding)
        claim=self.store.claim(self.provider,self.binding,state=c.state,expected_nonce=c.nonce,pkce_verifier=c.pkce_verifier)
        op,params=self.store.calls[-1];self.assertEqual(op,"claim")
        self.assertEqual(params[:5],self.store.calls[0][1][:5])
        self.assertEqual(len(params[-1]),32)
        self.assertFalse(claim.redeem_nonce(secrets.token_urlsafe(32)))
        self.assertEqual(len(self.store.calls),2)
        self.assertTrue(claim.redeem_nonce(c.nonce))
        self.assertEqual(self.store.calls[-1],("redeem",(params[0],params[1],params[3],params[4],params[5])))
        self.assertNotIn(c.nonce,repr(claim))
    def test_invalid_and_unconfirmed_fail_closed(self):
        for ttl in (0,601,True,1.5):
            self.assertIsNone(self.store.begin(self.provider,self.binding,ttl=ttl))
        self.assertIsNone(self.store.begin("https://external.example",self.binding))
        self.assertIsNone(self.store.begin(self.provider,"raw"))
        self.assertEqual(self.store.calls,[])
        self.store.result=1 # truthy non-boolean cannot authorize
        self.assertIsNone(self.store.begin(self.provider,self.binding))
        self.store.result=True;c=self.store.begin(self.provider,self.binding)
        self.store.result=False
        self.assertIsNone(self.store.claim(self.provider,self.binding,state=c.state,expected_nonce=c.nonce,pkce_verifier=c.pkce_verifier))
    def test_storage_exception_never_discloses_private_error(self):
        def fail():raise ValueError("private")
        store=PostgresAuthorizationChallenges(fail,expected_database="fixture")
        self.assertIsNone(store.begin(self.provider,self.binding))
