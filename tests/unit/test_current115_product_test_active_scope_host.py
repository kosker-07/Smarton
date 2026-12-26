"""Pure active scope host binding tests; no actual identity or DB calls."""
import unittest
from dataclasses import replace
from internal.auth.session import VerifiedIdentity
from internal.contracts.service import Context
from tests.deploy.current115_product_test_active_scope_contract import (
 ACTORS,canonical,digest,product_test_reviewer_policy_commitment,
)
from tests.deploy.current115_product_test_active_scope_host import (
 FreshProductTestBusinessBinding,validate_binding_shape,require_reviewed_active_host,
 REVIEWED_ACTIVE_HOST_PINS,REVIEWED_NATIVE_BUSINESS_ADAPTER_PINS,REVIEWED_ACTIVE_POLICY_CATALOG_SHA,
 MEASURED_EMPTY_POLICY_MAP_SHA,MEASURED_EMPTY_POLICY_INVENTORY_SHA,POLICY_MAP_SHA,
)
class ProductActiveScopeHostTests(unittest.TestCase):
    def sample(self):
        actors=dict(zip(ACTORS,("customer-a","owner-a","operator-a","worker-a","launch-a","config-a","reviewer-a","broker-a")))
        k="a"*48;scratch={"approval_mount_sha":"b"*64,"test_only_shape":"synthetic"}
        scratch_sha=digest(canonical(scratch,newline=False))
        policy=product_test_reviewer_policy_commitment(native_identity_approval_sha="c"*64,native_key_policy_sha="d"*64,
            business_native_approval_sha="b"*64,scratch_sha=scratch_sha,request_sha=digest(k.encode("ascii")),
            reviewer_external_sub="11111111-2222-4333-8444-555555555555",tenant_id="tenant-a",actors=actors,public_spki={"key":"e"*64})
        return FreshProductTestBusinessBinding("b"*64,"c"*64,"d"*64,"f"*64,policy,scratch_sha,scratch,k,"tenant-a",actors,
            "11111111-2222-4333-8444-555555555555",{"key":"e"*64},Context("tenant-a","customer-a",True,True),
            VerifiedIdentity("tenant-a","reviewer-a",True),"1"*64,"2"*40,"3"*40,"4"*64)
    def test_exact_binding_shape_only_and_frozen_evidence_not_pin(self):
        self.assertTrue(validate_binding_shape(self.sample()))
        self.assertEqual(MEASURED_EMPTY_POLICY_MAP_SHA,POLICY_MAP_SHA)
        self.assertEqual(len(MEASURED_EMPTY_POLICY_INVENTORY_SHA),64)
        self.assertIsNone(REVIEWED_ACTIVE_POLICY_CATALOG_SHA)
        self.assertEqual(REVIEWED_ACTIVE_HOST_PINS,())
        self.assertEqual(REVIEWED_NATIVE_BUSINESS_ADAPTER_PINS,())
        with self.assertRaises(ValueError):require_reviewed_active_host()
    def test_wrong_fresh_identity_or_scope_policy_denies(self):
        b=self.sample()
        for bad in (replace(b,customer=Context("other","customer-a",True,True)),
            replace(b,reviewer=VerifiedIdentity("tenant-a","owner-a",True)),replace(b,identity_policy_sha="0"*64),
            replace(b,scratch_sha="0"*64),replace(b,request_key="b"*48),replace(b,actors=dict(b.actors,proposed_metadata_reviewer_actor="owner-a"))):
            with self.assertRaises(ValueError):validate_binding_shape(bad)
