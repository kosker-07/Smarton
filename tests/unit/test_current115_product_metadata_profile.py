import unittest
from hashlib import sha256
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_product_metadata_intent import (
    PROFILE,inspect_product_context,compare_product_context,REMOVED,
)
from internal.runtime.current115_product_metadata_repository import ProductMetadataRepository
from tests.unit.test_current115_a01_metadata_review_intent import fixture,NOW

def sample():
    v=fixture()
    for k in REMOVED: del v[k]
    v.update(review_profile=PROFILE,fixture_only=False,
        customer_request_sha=sha256(v["request_key"].encode("ascii")).hexdigest(),
        product_environment_sha="b"*64,product_identity_policy_sha="c"*64,
        run_policy_version=1,limit_version=1)
    return v

def kwargs(v):
    return dict(authenticated_customer=VerifiedIdentity(v["tenant_id"],v["subject"],True),
        verified_environment_sha="b"*64,verified_identity_policy_sha="c"*64,now=NOW)

class ProductMetadataProfileTests(unittest.TestCase):
    def test_default_off_and_explicit_unreviewed_hold(self):
        for enabled,want in ((False,"HOLD_DISABLED"),(True,"HOLD_PRODUCT_AUTHORITY_NOT_REVIEWED")):
            result=ProductMetadataRepository(enabled=enabled).prepare()
            self.assertEqual(result.state,want)
            self.assertIsNone(result.epoch)
            self.assertFalse(result.execution_authorized)
            self.assertFalse(result.legacy_binding_authorized)
        with self.assertRaises(TypeError):
            ProductMetadataRepository().prepare(approved=True)

    def test_fixture_and_extra_authority_rejected(self):
        v=sample()
        for bad in (fixture(),dict(v,fixture_only=True),dict(v,native_approval_sha="d"*64),
                    dict(v,actual_broker_epoch=1),dict(v,execution_authorized=True)):
            with self.assertRaises(ValueError):
                inspect_product_context(bad,**kwargs(v))

    def test_identity_and_environment_exact(self):
        v=sample();k=kwargs(v)
        for change in (dict(authenticated_customer={"tenant":v["tenant_id"],"subject":v["subject"],"mfa":True}),
            dict(authenticated_customer=VerifiedIdentity("wrong",v["subject"],True)),
            dict(authenticated_customer=VerifiedIdentity(v["tenant_id"],"wrong",True)),
            dict(authenticated_customer=VerifiedIdentity(v["tenant_id"],v["subject"],False)),
            dict(verified_environment_sha="d"*64),dict(verified_identity_policy_sha="d"*64)):
            with self.assertRaises(ValueError):
                inspect_product_context(v,**dict(k,**change))
        result=inspect_product_context(v,**k)
        self.assertFalse(result.execution_authorized)
        self.assertIsNone(result.broker_epoch)

    def test_stale_changed_and_replay_rejected(self):
        v=sample();k=kwargs(v);initial=inspect_product_context(v,**k)
        k["authenticated_reviewer"]=VerifiedIdentity(v["tenant_id"],v["proposed_metadata_reviewer_actor"],True)
        self.assertEqual(compare_product_context(initial,v,**k,review_receipt_consumed=False),initial)
        for changed in (dict(v,run_policy_version=2),dict(v,limit_version=2),dict(v,generation=2),
            dict(v,manifest_sha="e"*64),dict(v,source_sha="e"*64),dict(v,held_amount_minor=2,reserved_microusd=20000),
            dict(v,proposed_metadata_reviewer_actor=v["owner_actor"])):
            with self.assertRaises(ValueError):
                compare_product_context(initial,changed,**k,review_receipt_consumed=False)
        with self.assertRaises(ValueError):
            compare_product_context(initial,v,**dict(k,now=v["requested_review_until"]),review_receipt_consumed=False)
        for wrong in (VerifiedIdentity(v["tenant_id"],v["owner_actor"],True),VerifiedIdentity(v["tenant_id"],v["proposed_metadata_reviewer_actor"],False)):
            with self.assertRaises(ValueError):
                compare_product_context(initial,v,**dict(k,authenticated_reviewer=wrong),review_receipt_consumed=False)
        for replay in (True,None,0):
            with self.assertRaises(ValueError):
                compare_product_context(initial,v,**k,review_receipt_consumed=replay)
