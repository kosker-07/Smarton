"""Offline product-test root scope contract; no canonical DB or native auth."""
import json,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_a01_metadata_review_intent import SCOPE,PLAN,prepare_review_intent
from tests.unit.test_current115_a01_metadata_review_intent import fixture,NOW
from tests.deploy.current115_product_test_active_scope_contract import (
 ACTORS,TEST_NATIVE_PURPOSE,SCOPE_POLICY_PURPOSE,SCOPE_SIGNATURE_DOMAIN,canonical,digest,
 parse_test_native_approval,product_test_reviewer_policy_commitment,parse_scope_policy,
 build_test_scope,verify_test_scope,
)
class ProductTestActiveScopeContractTests(unittest.TestCase):
    def setUp(self):
        v=fixture();self.actors={k:v[k] for k in ACTORS}
        raw=("\n".join((SCOPE,v["profile_cluster_identifier"],v["profile_journal_sha"],PLAN,"10.99.0.0/24",v["native_request_sha"],str(NOW+80),TEST_NATIVE_PURPOSE))+"\n").encode()
        self.native=parse_test_native_approval(raw,expected_sha=digest(raw),expected_request_sha=v["native_request_sha"],now=NOW)
        self.scratch={"approval_mount_sha":self.native.digest,"test_scratch":"synthetic-shape-only"}
        scratch_sha=digest(canonical(self.scratch,newline=False))
        self.identity_policy_sha=product_test_reviewer_policy_commitment(native_identity_approval_sha="a"*64,native_key_policy_sha="b"*64,
            business_native_approval_sha=self.native.digest,scratch_sha=scratch_sha,request_sha=v["native_request_sha"],
            reviewer_external_sub="11111111-2222-4333-8444-555555555555",tenant_id=v["tenant_id"],actors=self.actors,public_spki={"test-key":"c"*64})
        actual=dict(v)
        for key in ("proposed_metadata_reviewer_actor","proposed_broker_actor","native_approval_sha","native_approval_purpose","native_approval_until","scratch_identity_commitment_sha","requested_review_until","review_profile"):del actual[key]
        actual.update(run_policy_version=2,limit_version=3);self.actual=actual
        self.key=Ed25519PrivateKey.generate();self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        p=dict(purpose=SCOPE_POLICY_PURPOSE,native_approval_sha=self.native.digest,native_request_sha=v["native_request_sha"],
            scratch_sha=scratch_sha,identity_policy_sha=self.identity_policy_sha,native_identity_approval_sha="a"*64,native_key_policy_sha="b"*64,
            tenant_id=v["tenant_id"],request_key=v["request_key"],job_id=v["job_id"],nonce_sha="d"*64,
            root_operator_actor="independent-root",operator_max_until=NOW+45,review_window_seconds=35,signing_public_sha=digest(self.public),
            reviewer_decision_only=True,enrollment_authorized=False,transport_authorized=False,**self.actors)
        raw=canonical(p)
        self.policy=parse_scope_policy(raw,expected_sha=digest(raw),expected_public_sha=digest(self.public),native=self.native,
            identity_policy_sha=self.identity_policy_sha,native_identity_approval_sha="a"*64,native_key_policy_sha="b"*64,now=NOW)
    def test_distinct_scope_signature_and_policy_versions(self):
        raw=build_test_scope(policy=self.policy,native=self.native,actual_context=self.actual,actual_scratch=self.scratch,now=NOW)
        candidate=verify_test_scope(raw=raw,expected_sha=digest(raw),signature=self.key.sign(SCOPE_SIGNATURE_DOMAIN+raw),public=self.public,
            expected_public_sha=digest(self.public),policy=self.policy,native=self.native,actual_context=self.actual,actual_scratch=self.scratch,now=NOW+1)
        self.assertFalse(candidate.execution_authorized);self.assertFalse(candidate.enrollment_authorized)
        v=json.loads(json.loads(raw)["intent_text"])["intent"]
        self.assertEqual((v["run_policy_version"],v["limit_version"]),(2,3))
        self.assertEqual(v["product_identity_policy_sha"],self.identity_policy_sha)
        with self.assertRaises(ValueError):prepare_review_intent(v,now=NOW)
    def test_changed_actual_scope_and_signature_rejected(self):
        raw=build_test_scope(policy=self.policy,native=self.native,actual_context=self.actual,actual_scratch=self.scratch,now=NOW)
        k=dict(raw=raw,expected_sha=digest(raw),signature=self.key.sign(SCOPE_SIGNATURE_DOMAIN+raw),public=self.public,
            expected_public_sha=digest(self.public),policy=self.policy,native=self.native,actual_context=self.actual,actual_scratch=self.scratch,now=NOW+1)
        for changed in (dict(actual_context=dict(self.actual,run_policy_version=4)),dict(actual_context=dict(self.actual,owner_actor="wrong")),
                        dict(actual_scratch=dict(self.scratch,test_scratch="wrong")),dict(signature=b"x"*64)):
            with self.assertRaises(ValueError):verify_test_scope(**dict(k,**changed))
