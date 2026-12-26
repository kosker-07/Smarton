"""Offline generated Ed25519 signature contract, not actual operator approval."""
from dataclasses import replace
import json,unittest,os,tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy.current115_product_test_visibility_supervisor import (
 POLICY_PURPOSE,PURPOSE,POLICY_MAP_SHA,SIGNATURE_DOMAIN,RegisteredScopeWitness,
 canonical,digest,verify_signature_contract,protected_candidate_from_fds,REVIEWED_SUPERVISOR_PINS,REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS,REVIEWED_VISIBILITY_POLICY_CATALOG_SHA,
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
        self.assertEqual(REVIEWED_SUPERVISOR_PINS,());self.assertEqual(REVIEWED_NATIVE_IDENTITY_ADAPTER_PINS,());self.assertIsNone(REVIEWED_VISIBILITY_POLICY_CATALOG_SHA)
    def test_wrong_scope_operator_expiry_tamper_and_purpose(self):
        for a in (dict(self.a,scope_approval_sha="0"*64),dict(self.a,receipt_authorized=True),
                  dict(self.a,operator_until=NOW),dict(self.a,operator_until=NOW+45),dict(self.a,purpose="other"),
                  dict(self.a,operator_actor="scope-root")):
            with self.assertRaises(ValueError):self.check_candidate(a=a)
        with self.assertRaises(ValueError):self.check_candidate(signature=b"x"*64)
        with self.assertRaises(ValueError):self.check_candidate(witness=replace(self.w,intent_sha="0"*64))
        with self.assertRaises(ValueError):self.check_candidate(expected_identity_profile_sha="0"*64)
        with self.assertRaises(ValueError):self.check_candidate(expected_topology_sha="0"*64)

    @unittest.skipUnless(os.geteuid()==0,"protected root FD test")
    def test_protected_exact_readonly_fds_and_wrong_mode(self):
        p=canonical(self.p);a=canonical(self.a);sig=self.key.sign(SIGNATURE_DOMAIN+a)
        with tempfile.TemporaryDirectory() as d:
            files=[Path(d)/x for x in ("policy","approval","signature","public")]
            for file,data in zip(files,(p,a,sig,self.public)):
                file.write_bytes(data);file.chmod(0o400)
            fds=[os.open(file,os.O_RDONLY|os.O_NOFOLLOW) for file in files]
            try:
                args=dict(policy_fd=fds[0],approval_fd=fds[1],signature_fd=fds[2],public_fd=fds[3],
                    expected_policy_sha=digest(p),expected_approval_sha=digest(a),expected_public_sha=digest(self.public),
                    witness=self.w,expected_identity_profile_sha="1"*64,expected_source_tree_sha="2"*40,
                    expected_installer_tree_sha="3"*40,expected_topology_sha="4"*64,now=NOW)
                self.assertFalse(protected_candidate_from_fds(**args).execution_authorized)
                files[1].chmod(0o600)
                with self.assertRaises(ValueError):protected_candidate_from_fds(**args)
            finally:
                for fd in fds:os.close(fd)
