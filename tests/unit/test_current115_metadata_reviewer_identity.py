"""Synthetic RS256/MFA identity proof only; no actual reviewer or durable DB."""
import time,unittest
from hashlib import sha256
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.current115_metadata_reviewer_identity import (
    AUDIENCE,APPROVE,ReviewChallenge,ReviewAction,action_commitment,policy_commitment,verify_and_record,
)
def h(v):return sha256(v.encode("ascii")).hexdigest()
class ReviewerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.now=int(time.time());self.nonce="n"*48
        self.issuer="https://synthetic-reviewer.example.test"
        self.keys={"review":self.key.public_key()}
        self.bindings={"independent-reviewer":SubjectBinding("tenant-a","reviewer-b"),
                       "different-actor":SubjectBinding("tenant-a","other-actor")}
        self.acr={"mfa-high"}
        policy=policy_commitment(issuer=self.issuer,keys=self.keys,bindings=self.bindings,mfa_acr=self.acr)
        self.scope=ReviewChallenge("tenant-a","customer-a","reviewer-b","owner-a","operator-a","worker-a","launch-reviewer","broker-a",
            h("intent"),h(self.nonce),policy,self.now+40)
        action_sha=action_commitment(tenant=self.scope.tenant,actor=self.scope.reviewer_actor,intent_sha=self.scope.intent_sha,nonce_sha=self.scope.nonce_sha,policy_sha=policy,expires_at=self.now+35)
        self.action=ReviewAction(self.scope.tenant,self.scope.reviewer_actor,self.scope.intent_sha,self.scope.nonce_sha,policy,APPROVE,self.now+35,action_sha)
        self.records=[]
    def token(self,**changes):
        claims=dict(iss=self.issuer,sub="independent-reviewer",aud=AUDIENCE,exp=self.now+30,
            iat=self.now,auth_time=self.now,nonce=self.nonce,acr="mfa-high",amr=["pwd","mfa"])
        claims.update(changes)
        return jwt.encode(claims,self.key,algorithm="RS256",headers={"kid":"review","typ":"JWT"})
    def record(self,evidence):
        if self.records:return False
        self.records.append(evidence);return True
    def verify(self,token=None,**kw):
        opts=dict(challenge=self.scope,action=self.action,token=self.token() if token is None else token,
            expected_nonce=self.nonce,issuer=self.issuer,keys=self.keys,bindings=self.bindings,
            mfa_acr=self.acr,record=self.record,clock=lambda:self.now)
        opts.update(kw);return verify_and_record(**opts)
    def test_verified_exact_identity_and_replay_callback(self):
        self.assertTrue(self.verify());self.assertEqual(len(self.records),1)
        ev=self.records[0]
        self.assertEqual((ev.tenant,ev.actor,ev.intent_sha,ev.nonce_sha),("tenant-a","reviewer-b",self.scope.intent_sha,self.scope.nonce_sha))
        self.assertEqual(ev.identity_sha,h("|".join(("smarton-metadata-review-identity-v1",ev.tenant,ev.actor,ev.intent_sha,ev.nonce_sha,ev.policy_sha,ev.action_sha))))
        self.assertFalse(self.verify());self.assertEqual(len(self.records),1)
    def test_bad_signature_audience_nonce_other_actor_mfa(self):
        good=self.token();parts=good.split(".");parts[2]=("A" if parts[2][0]!="A" else "B")+parts[2][1:];tampered=".".join(parts)
        for token in (self.token(aud="smarton-customer"),self.token(nonce="x"*48),self.token(sub="different-actor"),
                      self.token(amr=["pwd"]),self.token(iss="https://different.example.test"),self.token(exp=self.now-1),tampered):
            with self.subTest():self.assertFalse(self.verify(token))
        self.assertEqual(self.records,[])
    def test_authentication_without_explicit_exact_action_denies(self):
        self.assertFalse(self.verify(action=None))
        from dataclasses import replace
        for action in (replace(self.action,choice="DENY"),replace(self.action,intent_sha=h("other intent")),
                       replace(self.action,actor="other-actor"),replace(self.action,expires_at=self.now+60),
                       replace(self.action,action_sha=h("wrong action"))):
            self.assertFalse(self.verify(action=action))
        self.assertEqual(self.records,[])
    def test_untrusted_policy_expiry_and_recorder_denial(self):
        self.assertFalse(self.verify(bindings={"independent-reviewer":SubjectBinding("other-tenant","reviewer-b")}))
        self.assertFalse(self.verify(clock=lambda:self.now+41))
        self.assertFalse(self.verify(record=lambda _:False))
        self.assertEqual(self.records,[])
    def test_independent_actor_required(self):
        with self.assertRaises(ValueError):
            ReviewChallenge("tenant-a","customer-a","owner-a","owner-a","operator-a","worker-a","launch-reviewer","broker-a",
                h("intent"),h(self.nonce),self.scope.identity_policy_sha,self.now+40)
if __name__=="__main__":unittest.main()
