"""Source-only metadata tests; no actual FD, process, keys, custody or signature."""
import unittest
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_phase2_public_history as m

class PublicHistoryTest(unittest.TestCase):
    def test_gate_precedes_read(self):
        with patch.object(m,"_issued_inventory") as read:
            with self.assertRaises(ValueError):m._capture(None)
            read.assert_not_called()
        with self.assertRaises(ValueError):
            m.capture_public_history_from_child(intent_fd=-1,intent_pin_fd=-1,locator_fd=-1,read_barrier_fd=-1,write_barrier_fd=-1)

    def test_exact_once_order(self):
        stage=0
        for frame in m.WHEN:
            old=stage;stage=m.next_when(stage,frame)
            self.assertEqual(stage,old+1)
            with self.assertRaises(ValueError):m.next_when(stage,frame)
        for frame in (b"",b"OBSERVE_STARTED\n",b"OLD_CAPTURED\nOLD_CAPTURED\n",b"OLD_CAPTURED",b"old_captured\n",{},True):
            with self.assertRaises(ValueError):m.next_when(0,frame)
        for stage in (-1,True,5,"0"):
            with self.assertRaises(ValueError):m.next_when(stage,m.WHEN[0])

    def test_signature_domain_exact_and_refusal(self):
        with patch.object(m,"Ed25519PublicKey") as cls:
            verify=cls.from_public_bytes.return_value.verify
            m._verify_signature(b"metadata",b"s"*64,b"p"*32,m.AUTH_DOMAIN)
            verify.assert_called_once_with(b"s"*64,m.AUTH_DOMAIN+b"metadata")
            verify.side_effect=ValueError("mock wrong domain")
            with self.assertRaises(ValueError):m._verify_signature(b"metadata",b"s"*64,b"p"*32,m.owner_module.DOMAIN)
            cls.reset_mock()
            with self.assertRaises(ValueError):m._verify_signature(b"metadata",b"s"*63,b"p"*32,m.AUTH_DOMAIN)
            cls.from_public_bytes.assert_not_called()

    def test_owner_commitment_equality_not_session(self):
        fields=("binding_sha","scratch_sha","native_approval_sha","identity_policy_sha","request_key","session_commitment_sha","signer_public_sha","independent_authorizer_actor","expires_at","owner_cap_micro","client_policy","start_roles","a01_roles")
        a={k:k for k in fields};a["actor_map"]={"owner_actor":"synthetic-owner","operator_actor":"synthetic-operator"}
        a["session_commitment_sha"]="a"*64
        expected=m._historical_owner_bytes(a)
        self.assertIn(b'"session_commitment_sha":"'+b"a"*64+b'"',expected)
        self.assertIn(b'"provider_authorized":false',expected)
        a["session_commitment_sha"]="b"*64
        self.assertNotEqual(expected,m._historical_owner_bytes(a))
        self.assertNotIn("verified",m.PublicHistory.__dataclass_fields__)
        self.assertNotIn("session_digest",m.PublicHistory.__dataclass_fields__)

    def test_native_map_canonical_rsa_spki_mock(self):
        class FakeRSA:
            key_size=2048
            def __init__(self,der):self.der=der
            def public_bytes(self,*args):return self.der
        raw=m.canonical({"kid1":"YWJj","kid2":"ZGVm"})
        with patch.object(m,"RSAPublicKey",FakeRSA),patch.object(m,"load_der_public_key",side_effect=FakeRSA):
            self.assertEqual(m._public_map_fingerprints(raw),(("kid1",m.digest(b"abc")),("kid2",m.digest(b"def"))))
            for bad in (b'{"kid1":"YWJj","kid1":"YWJj"}\n',m.canonical({"bad kid":"YWJj"}),m.canonical({"kid1":"YWJj","kid2":"YWJj"}),raw[:-1],m.canonical({"kid":"YWJj!"}),m.canonical({})):
                with self.assertRaises(ValueError):m._public_map_fingerprints(bad)
        with patch.object(m,"RSAPublicKey",FakeRSA),patch.object(m,"load_der_public_key",return_value=FakeRSA(b"other")):
            with self.assertRaises(ValueError):m._public_map_fingerprints(raw)
        short=FakeRSA(b"abc");short.key_size=1024
        with patch.object(m,"RSAPublicKey",FakeRSA),patch.object(m,"load_der_public_key",return_value=short):
            with self.assertRaises(ValueError):m._public_map_fingerprints(raw)

    def test_native_dual_policy_not_map_digest(self):
        # Constructed synthetic metadata only, no actual provenance.
        a=dict(tenant="test",actors={"a":"test-actor"},customer_external_sub="customer",reviewer_external_sub="reviewer",issuer=m.ISSUER,customer_audience=m.CUSTOMER_AUDIENCE,reviewer_audience=m.AUDIENCE)
        raw=m.canonical(a);identity=m.NativePrecursorApproval(raw,m.digest(raw))
        fps=(("kid",m.digest(b"dummy-spki")),)
        dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":identity.digest,"issuer":m.ISSUER,"audiences":[m.CUSTOMER_AUDIENCE,m.AUDIENCE],"subjects":["customer","reviewer"],"public":dict(fps)}
        b=dict(a,identity_approval_sha=identity.digest,native_key_policy_sha=m.digest(m.canonical(dual)))
        def binding(fields):
            raw=m.canonical(fields)
            return m.ProductTestCanonicalBinding(raw,m.digest(raw),None)
        self.assertEqual(m._dual_native_policy(identity,binding(b),fps),b["native_key_policy_sha"])
        b["native_key_policy_sha"]=m.digest(m.canonical({"kid":"ZHVtbXk="}))
        with self.assertRaises(ValueError):m._dual_native_policy(identity,binding(b),fps)
        b["native_key_policy_sha"]=m.digest(m.canonical(dual));b["reviewer_external_sub"]="wrong"
        with self.assertRaises(ValueError):m._dual_native_policy(identity,binding(b),fps)
        with patch.object(m,"protected_read") as read:
            with self.assertRaises(ValueError):m._old_native_public_history(None,None,None,0)
            read.assert_not_called()

if __name__=="__main__":unittest.main()
