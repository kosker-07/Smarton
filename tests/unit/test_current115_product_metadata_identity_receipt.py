"""Offline policy/receipt shape tests, no real identity or durable receipt."""
import unittest
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric import rsa
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.current115_product_metadata_intent import inspect_product_context
from internal.runtime.current115_product_metadata_identity_receipt import (
    AUDIENCE,APPROVED_PRODUCT_ISSUER,APPROVED_PRODUCT_POLICY_SHA,ProductReviewerBinding,
    ProductReviewerIdentityConfiguration,inspect_product_reviewer_policy,inspect_product_receipt_shape,
)
from internal.runtime.current115_metadata_reviewer_identity import action_commitment,DOMAIN
from tests.unit.test_current115_product_metadata_profile import sample,kwargs
from tests.unit.test_current115_a01_metadata_review_intent import NOW

class ProductReviewerContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys={"review-key":rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()}
    def config(self):
        v=sample()
        b=ProductReviewerBinding(v["tenant_id"],"synthetic-review-sub",v["proposed_metadata_reviewer_actor"],
            v["subject"],v["owner_actor"],v["operator_actor"],v["worker_actor"],v["launch_reviewer_actor"],
            v["configuration_reviewer_actor"],v["proposed_broker_actor"])
        # Syntax-only value: no contacted or approved issuer.
        issuer="https://reviewer.product-placeholder.org/oidc"
        return dict(issuer=issuer,expected_issuer=issuer,audience=AUDIENCE,keys=self.keys,
            bindings={b.external_sub:SubjectBinding(b.tenant,b.reviewer_actor)},binding=b,mfa_acr={"2"})
    def test_closed_configuration_has_no_actual_issuer(self):
        self.assertIsNone(APPROVED_PRODUCT_ISSUER);self.assertIsNone(APPROVED_PRODUCT_POLICY_SHA)
        self.assertEqual(ProductReviewerIdentityConfiguration().readiness(),"HOLD_DISABLED")
        self.assertEqual(ProductReviewerIdentityConfiguration(enabled=True).readiness(),"HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED")
    def test_exact_issuer_audience_and_independent_mapping(self):
        good=self.config();b=good["binding"]
        for change in (dict(expected_issuer="https://other.product-placeholder.org/oidc"),
            dict(issuer="https://identity.metadata-reviewer.smarton.invalid/realms/smarton-metadata-reviewers-fixture",expected_issuer="https://identity.metadata-reviewer.smarton.invalid/realms/smarton-metadata-reviewers-fixture"),
            dict(audience="smarton-metadata-review-v1"),dict(bindings={b.external_sub:SubjectBinding(b.tenant,b.customer_subject)}),
            dict(bindings={b.external_sub:SubjectBinding("other",b.reviewer_actor)}),dict(bindings={}),dict(mfa_acr=set()),
            dict(keys={})):
            with self.assertRaises(ValueError):inspect_product_reviewer_policy(**dict(good,**change))
        with self.assertRaises(ValueError):
            ProductReviewerBinding(b.tenant,b.external_sub,b.owner_actor,b.customer_subject,b.owner_actor,b.operator_actor,b.worker_actor,b.launch_reviewer_actor,b.configuration_reviewer_actor,b.proposed_broker_actor)
        p=inspect_product_reviewer_policy(**good)
        self.assertFalse(p.execution_authorized)
        self.assertEqual(p.status,"HOLD_PRODUCT_REVIEW_IDENTITY_NOT_CONFIGURED")
    def test_receipt_shape_never_approval_and_rejects_stale_foreign_fixture(self):
        p=inspect_product_reviewer_policy(**self.config());v=sample();v["product_identity_policy_sha"]=p.commitment_sha256
        intent=inspect_product_context(v,**dict(kwargs(v),verified_identity_policy_sha=p.commitment_sha256))
        # Synthetic shape only, never inserted/treated as actual consent.
        a=dict(state_sha="a"*64,tenant_id=v["tenant_id"],subject=v["subject"],request_key=v["request_key"],
            reviewer_actor=p.binding.reviewer_actor,intent_sha=intent.commitment_sha256,nonce_sha="b"*64,
            policy_sha=p.commitment_sha256,choice="APPROVE_METADATA_ONLY",action_until=NOW+10)
        a["action_sha"]=action_commitment(tenant=a["tenant_id"],actor=a["reviewer_actor"],intent_sha=a["intent_sha"],
            nonce_sha=a["nonce_sha"],policy_sha=a["policy_sha"],expires_at=a["action_until"])
        d={k:a[k] for k in ("tenant_id","subject","request_key","reviewer_actor","intent_sha","nonce_sha","action_sha","action_until")}
        identity_sha=sha256("|".join((DOMAIN,a["tenant_id"],a["reviewer_actor"],a["intent_sha"],a["nonce_sha"],a["policy_sha"],a["action_sha"])).encode("ascii")).hexdigest()
        d.update(identity_policy_sha=p.commitment_sha256,identity_sha=identity_sha,expires_at=NOW+10)
        k=dict(intent=intent,policy=p,action=a,decision=d,now=NOW,consumed=False,revoked=False)
        result=inspect_product_receipt_shape(**k)
        self.assertFalse(result.execution_authorized);self.assertFalse(result.receipt_verified)
        for change in (dict(consumed=True),dict(revoked=True),dict(now=NOW+10),dict(action=dict(a,choice="DENY_METADATA_ONLY")),
            dict(action=dict(a,reviewer_actor=v["owner_actor"])),dict(decision=dict(d,intent_sha="d"*64)),
            dict(action=dict(a,policy_sha="d"*64)),dict(decision=dict(d,identity_policy_sha="d"*64)),dict(decision=dict(d,identity_sha="d"*64))):
            with self.assertRaises(ValueError):inspect_product_receipt_shape(**dict(k,**change))
        from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
        from tests.unit.test_current115_a01_metadata_review_intent import fixture
        with self.assertRaises(ValueError):inspect_product_receipt_shape(**dict(k,intent=prepare_review_intent(fixture(),now=NOW)))
