"""Actual RS256 cryptographic checks using generated offline synthetic keys."""
import time,unittest
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.current115_product_metadata_identity_receipt import (
    ProductReviewerBinding,inspect_product_reviewer_policy,AUDIENCE,
)
from internal.runtime.current115_product_reviewer_verifier import (
    ProductReviewerIdentityVerifier,observe_product_reviewer_cryptography,DECISION_STEP_UP,
)
ISSUER="https://reviewer.product-placeholder.org/oidc"
NONCE="synthetic-product-stepup-nonce-123456789012345"

class ProductReviewerCryptographicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.other=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.now=int(time.time())
        self.binding=ProductReviewerBinding("tenant-a","synthetic-external-reviewer","reviewer-a","customer-a",
            "owner-a","operator-a","worker-a","launch-a","config-a","broker-a")
        self.config=dict(issuer=ISSUER,expected_issuer=ISSUER,keys={"synthetic-key":self.key.public_key()},
            bindings={self.binding.external_sub:SubjectBinding(self.binding.tenant,self.binding.reviewer_actor)},
            binding=self.binding,mfa_acr={"2"})
        self.policy=inspect_product_reviewer_policy(**self.config,audience=AUDIENCE)
        self.nonces={(DECISION_STEP_UP,NONCE)}
        self.calls=0
    def redeem(self,purpose,nonce):
        self.calls+=1
        key=(purpose,nonce)
        if key not in self.nonces:return False
        self.nonces.remove(key)
        return True
    def token(self,**overrides):
        claims=dict(iss=ISSUER,sub=self.binding.external_sub,aud=AUDIENCE,exp=self.now+60,iat=self.now-1,
            auth_time=self.now-2,nonce=NONCE,acr="2",amr=["pwd","mfa"])
        claims.update(overrides)
        return jwt.encode(claims,self.key,algorithm="RS256",headers={"kid":"synthetic-key"})
    def observe(self,token,**overrides):
        args=dict(self.config,policy=self.policy,token=token,expected_nonce=NONCE,purpose=DECISION_STEP_UP,
            redeem_nonce=self.redeem,clock=lambda:self.now)
        args.update(overrides)
        return observe_product_reviewer_cryptography(**args)
    def test_actual_valid_signature_exact_actor_then_replay(self):
        token=self.token()
        first=self.observe(token)
        self.assertTrue(first.signature_and_policy_valid)
        self.assertFalse(first.execution_authorized)
        self.assertFalse(first.receipt_verified)
        self.assertFalse(hasattr(first,"identity"))
        self.assertFalse(self.observe(token).signature_and_policy_valid)
        self.assertEqual(self.calls,2)
    def test_actual_wrong_issuer_audience_actor_age_mfa_nonce_denied(self):
        bad=(
            dict(iss="https://other.product-placeholder.org/oidc"),dict(aud="smarton-metadata-review-v1"),
            dict(aud=[AUDIENCE,"other"]),dict(sub="unmapped-external-actor"),dict(exp=self.now-1),
            dict(auth_time=self.now-301),dict(amr=["pwd"]),dict(nonce="wrong-nonce-12345678901234567890123456"),
            dict(azp="other"),
        )
        for override in bad:
            with self.subTest(override=override):
                self.assertFalse(self.observe(self.token(**override)).signature_and_policy_valid)
        self.assertEqual(self.calls,0)
    def test_wrong_signature_and_policy_or_purpose_never_redeem(self):
        claims=jwt.decode(self.token(),options={"verify_signature":False})
        other=jwt.encode(claims,self.other,algorithm="RS256",headers={"kid":"synthetic-key"})
        self.assertFalse(self.observe(other).signature_and_policy_valid)
        self.assertFalse(self.observe(self.token(),expected_issuer="https://other.product-placeholder.org/oidc").signature_and_policy_valid)
        self.assertFalse(self.observe(self.token(),purpose="INITIAL_AUTH").signature_and_policy_valid)
        self.assertFalse(self.observe(self.token(),bindings={self.binding.external_sub:SubjectBinding("tenant-a","owner-a")}).signature_and_policy_valid)
        self.assertEqual(self.calls,0)
    def test_closed_actual_verifier_even_with_synthetic_valid_token(self):
        for enabled in (False,True):
            closed=ProductReviewerIdentityVerifier(enabled=enabled)
            self.assertEqual(closed.readiness(),"HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED" if enabled else "HOLD_DISABLED")
            self.assertIsNone(closed.verify(token=self.token(),expected_nonce=NONCE,purpose=DECISION_STEP_UP))
        self.assertEqual(self.calls,0)
