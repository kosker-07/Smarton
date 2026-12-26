"""Dormant direct final decision metadata/custody source tests, no actual key."""
import unittest
from dataclasses import replace
from contextlib import nullcontext
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as m

class FinalDecisionCustodyTest(unittest.TestCase):
    def _intent(self,**change):
        value=dict(purpose=m.INTENT_PURPOSE,action=m.INTENT_ACTION,reviewed_recipe_sha="1"*64,fresh_auth_host_public_sha="ab"*32,fresh_source_policy_public_sha="cd"*32,independent_authorizer_actor=m.OPERATOR,tenant="product-test-tenant",expires_at=900,fixture_only=True,metadata_only=True,generation=0,owner_cap_micro=50000,roles=sorted(m.decision.PHASE2_ROLES),**{k:False for k in m.FALSE_FLAGS})
        value.update(change);return m.canonical(value)
    def _scope(self):
        raw=self._intent();intent=m.validate_final_intent(raw,expected_sha=m.digest(raw),expected_recipe_sha="1"*64,now=100)
        old=m.OldPublicCustodyObservation("a"*64,"b"*64,"c"*64,"d"*64,"e"*64,"f"*64,"0"*64,tuple((n,x*64,y*64) for n,x,y in (("policy","2","3"),("authorizer","4","5"),("signer","6","7"))))
        phase=m.decision.PhaseOne("8"*64,"a"*64,"job",210000000)
        actors=tuple(sorted({"owner_actor":"fixture-owner","metadata_reviewer_actor":"fixture-reviewer","operator_actor":"fixture-operator","customer_subject":"fixture-customer"}.items()))
        return m.FinalObservedScope(intent,phase,"b"*64,actors,old,"9"*64,"a1"*32,"b1"*32,"c1"*32,205,"d1"*32,195,"e1"*32,200,m.primitives.DirectoryIdentity(m.Path("/mock"),1,2))
    def test_distinct_intent_explicit_metadata_only(self):
        raw=self._intent();self.assertFalse(m.validate_final_intent(raw,expected_sha=m.digest(raw),expected_recipe_sha="1"*64,now=100).execution_authorized)
        self.assertEqual(m.validate_final_intent(raw,expected_sha=m.digest(raw),expected_recipe_sha="1"*64,now=100).fresh_auth_host_public_sha,"ab"*32)
        self.assertEqual(m.validate_final_intent(raw,expected_sha=m.digest(raw),expected_recipe_sha="1"*64,now=100).fresh_source_policy_public_sha,"cd"*32)
        for field in ("fresh_auth_host_public_sha","fresh_source_policy_public_sha"):
            missing=m.json.loads(raw);del missing[field];missing=m.canonical(missing)
            with self.assertRaises(ValueError):m.validate_final_intent(missing,expected_sha=m.digest(missing),expected_recipe_sha="1"*64,now=100)
        for change in (dict(fresh_source_policy_public_sha="bad"),dict(fresh_source_policy_public_sha="ab"*32),dict(fresh_source_policy_public_sha="1"*64),dict(fresh_auth_host_public_sha="bad"),dict(fresh_auth_host_public_sha="1"*64),dict(role_activation_authorized=True),dict(funding_authorized=True),dict(roles=[]),dict(expires_at=100),dict(generation=1)):
            v=self._intent(**change)
            with self.assertRaises(ValueError):m.validate_final_intent(v,expected_sha=m.digest(v),expected_recipe_sha="1"*64,now=100)
    def test_direct_decision_distinct_evidence_and_expiry(self):
        scope=self._scope();public=b"p"*32
        v=m.json.loads(m.unsigned_final_decision(scope,public,100))
        self.assertEqual(set(v),m.decision.FIELDS);self.assertEqual(v["expires_at"],195)
        self.assertEqual(v["fresh_identity_sha"],scope.reviewer_sha);self.assertEqual(v["fresh_customer_session_sha"],scope.customer_sha)
        with self.assertRaises(ValueError):m.unsigned_final_decision(replace(scope,customer_sha=scope.reviewer_sha),public,100)
        with self.assertRaises(ValueError):m.unsigned_final_decision(replace(scope,customer_until=99),public,100)
        raw,spki=m.require_new_public_disjoint(scope.old,public)
        with self.assertRaises(ValueError):m.unsigned_final_decision(replace(scope,preliminary_public_sha=raw,preliminary_spki_sha=spki),public,100)
        for pin in ("fresh_auth_host_public_sha","fresh_source_policy_public_sha"):
            with self.assertRaises(ValueError):m.unsigned_final_decision(replace(scope,intent=replace(scope.intent,**{pin:raw})),public,100)
            with self.assertRaises(ValueError):m.unsigned_final_decision(replace(scope,intent=replace(scope.intent,**{pin:scope.preliminary_public_sha})),public,100)
    def test_hard_hold_before_actual_provenance_or_keys(self):
        with patch.object(m,"observe_actual_final_scope") as observe,patch.object(m.Ed25519PrivateKey,"generate") as key,patch.object(m,"observe_exact_reaped_final_work") as reap:
            with self.assertRaises(ValueError):m.issue_final_decision(3,4,5)
            with self.assertRaises(ValueError):m.retire_final_owned_custody(3)
            observe.assert_not_called();key.assert_not_called();reap.assert_not_called()
    def test_private_first_on_unknown_public_inventory_mock(self):
        owned=object()
        with patch.object(m,"_retire_private") as private,patch.object(m.primitives,"_dir_fd",return_value=nullcontext(9)),patch.object(m.os,"listdir",return_value=["foreign"]),patch.object(m,"_unlink") as unlink:
            with self.assertRaises(ValueError):m._retire_directory(owned)
            private.assert_called_once_with(owned);unlink.assert_not_called()


    def test_readback_exact_metadata_and_hard_hold(self):
        scope=self._scope();public=b"p"*32;raw=m.unsigned_final_decision(scope,public,100);sig=b"s"*64
        sha=m.digest(raw);pub=m.digest(public);common=dict(scope_sha=m._scope_sha(scope),intent_sha=scope.intent.sha,decision_sha=sha,public_sha=pub)
        burn=m.canonical(dict(purpose=m.SIGN_PURPOSE,**common))
        complete=m.canonical(dict(purpose=m.COMPLETE_PURPOSE,**common,signature_sha=m.digest(sig)))
        with patch.object(m.primitives,"_verify_signature") as verify:
            result=m.verify_completed_publication_metadata(scope,public,raw,sig,complete,burn,self._intent(),101)
            self.assertFalse(result.execution_authorized);self.assertEqual(result.decision_sha,sha)
            verify.assert_called_once_with(public,m.decision.DOMAIN,raw,sig)
            for pin in ("fresh_auth_host_public_sha","fresh_source_policy_public_sha"):
                with self.assertRaises(ValueError):m.verify_completed_publication_metadata(replace(scope,intent=replace(scope.intent,**{pin:pub})),public,raw,sig,complete,burn,self._intent(),101)
            for bad in (b"wrong",complete+b"x"):
                with self.assertRaises(ValueError):m.verify_completed_publication_metadata(scope,public,raw,sig,bad,burn,self._intent(),101)
            with self.assertRaises(ValueError):m.verify_completed_publication_metadata(replace(scope,customer_until=100),public,raw,sig,complete,burn,self._intent(),101)
        with patch.object(m,"observe_exact_reaped_final_work") as reaped,patch.object(m,"observe_independent_publication_scope") as read:
            with self.assertRaises(ValueError):m.observe_completed_final_publication(3,4,5)
            reaped.assert_not_called();read.assert_not_called()

if __name__=="__main__":unittest.main()
