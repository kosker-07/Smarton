import unittest,json
from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
from internal.runtime.current115_product_metadata_intent import inspect_product_context
from internal.auth.session import VerifiedIdentity
from tests.deploy.current115_product_test_intent import prepare_product_test_intent,FIELDS
from tests.deploy.current115_product_test_profile_compiler import TEST_PROFILE,TEST_NATIVE_PURPOSE,TEST_INTENT_PURPOSE
from tests.unit.test_current115_a01_metadata_review_intent import fixture,NOW

def sample():
    v=fixture()
    v.update(review_profile=TEST_PROFILE,native_approval_purpose=TEST_NATIVE_PURPOSE,
        product_environment_sha=v["scratch_identity_commitment_sha"],product_identity_policy_sha="e"*64,
        run_policy_version=1,limit_version=1)
    return v
def kwargs(v):
    return dict(expected_test_environment_sha=v["scratch_identity_commitment_sha"],expected_test_policy_sha="e"*64,now=NOW)
class ProductTestIntentTests(unittest.TestCase):
    def test_exact_test_intent_not_fixture_or_normal_product(self):
        v=sample();result=prepare_product_test_intent(v,**kwargs(v))
        self.assertEqual(len(FIELDS),55)
        self.assertEqual(json.loads(result.canonical_record)["purpose"],TEST_INTENT_PURPOSE)
        self.assertFalse(result.execution_authorized);self.assertFalse(result.receipt_verified)
        with self.assertRaises(ValueError):prepare_review_intent(v,now=NOW)
        with self.assertRaises(ValueError):inspect_product_context(v,authenticated_customer=VerifiedIdentity(v["tenant_id"],v["subject"],True),
            verified_environment_sha=v["product_environment_sha"],verified_identity_policy_sha=v["product_identity_policy_sha"],now=NOW)
    def test_changed_protected_binding_and_versions_denied(self):
        v=sample()
        for bad in (fixture(),dict(v,fixture_only=False),dict(v,product_environment_sha="f"*64),dict(v,product_identity_policy_sha="f"*64),
            dict(v,run_policy_version=0),dict(v,limit_version=True),dict(v,run_policy_version=2147483648),dict(v,proposed_metadata_reviewer_actor=v["owner_actor"]),
            dict(v,requested_review_until=NOW-1),dict(v,actual_broker_epoch=1)):
            with self.assertRaises(ValueError):prepare_product_test_intent(bad,**kwargs(v))
