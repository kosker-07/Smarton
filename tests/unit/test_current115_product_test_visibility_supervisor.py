"""Offline generated Ed25519 signature contract, not actual operator approval."""
from dataclasses import replace
import json,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy.current115_product_test_visibility_supervisor import (
 POLICY_PURPOSE,PURPOSE,POLICY_MAP_SHA,SIGNATURE_DOMAIN,RegisteredScopeWitness,
 canonical,digest,verify_signature_contract,REVIEWED_SUPERVISOR_PINS,REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS,
)
NOW=1700000000
class VisibilitySupervisorTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.w=RegisteredScopeWitness("a"*64,"b"*64,"c"*64,"d"*64,"e"*64,"f"*64,"scope-root",
            ("customer","owner","operator","worker","launch","config","reviewer","broker"),NOW+50,"tenant","customer","a"*48,"b"*48,"reviewer")
        self.p=dict(purpose=POLICY_PURPOSE,scope_approval_sha=self.w.scope_approval_sha,intent_sha=self.w.intent_sha,
            identity_policy_sha=self.w.identity_policy_sha,scratch_sha=self.w.scratch_sha,policy_map_sha=POLICY_MAP_SHA,
            native_request_sha=self.w.native_request_sha,manifest_sha=self.w.manifest_sha,native_identity_profile_sha="1"*64,
            source_tree_sha="2"*40,installer_tree_sha="3"*40,topology_sha="4"*64,
            operator_actor="visibility-root",operator_max_until=NOW+40,signing_public_sha=digest(self.public))
        self.a={k:self.p[k] for k in ("scope_approval_sha","intent_sha","identity_policy_sha","scratch_sha","policy_map_sha","operator_actor")}
        self.a.update(purpose=PURPOSE,operator_until=NOW+30,visibility_only=True,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def check_candidate(self,p=None,a=None,signature=None,**overrides):
        p=canonical(self.p if p is None else p);a=canonical(self.a if a is None else a)
        kw=dict(policy_raw=p,expected_policy_sha=digest(p),approval_raw=a,expected_approval_sha=digest(a),
            signature=self.key.sign(SIGNATURE_DOMAIN+a) if signature is None else signature,public=self.public,
            expected_public_sha=digest(self.public),witness=self.w,expected_identity_profile_sha="1"*64,
            expected_source_tree_sha="2"*40,expected_installer_tree_sha="3"*40,expected_topology_sha="4"*64,now=NOW)
        kw.update(overrides);return verify_signature_contract(**kw)
    def test_exact_generated_signature_only_hold(self):
        value=self.check_candidate();self.assertFalse(value.receipt_authorized);self.assertFalse(value.execution_authorized)
        self.assertEqual(value.state,"HOLD_INDEPENDENT_VISIBILITY_ACTIVATION_REQUIRED")
        self.assertEqual(REVIEWED_SUPERVISOR_PINS,());self.assertEqual(REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS,())
    def test_wrong_scope_operator_expiry_tamper_and_purpose(self):
        for a in (dict(self.a,scope_approval_sha="0"*64),dict(self.a,receipt_authorized=True),
                  dict(self.a,operator_until=NOW),dict(self.a,operator_until=NOW+45),dict(self.a,purpose="other"),
                  dict(self.a,operator_actor="scope-root")):
            with self.assertRaises(ValueError):self.check_candidate(a=a)
        with self.assertRaises(ValueError):self.check_candidate(signature=b"x"*64)
        with self.assertRaises(ValueError):self.check_candidate(witness=replace(self.w,intent_sha="0"*64))
        with self.assertRaises(ValueError):self.check_candidate(expected_identity_profile_sha="0"*64)
        with self.assertRaises(ValueError):self.check_candidate(expected_topology_sha="0"*64)
