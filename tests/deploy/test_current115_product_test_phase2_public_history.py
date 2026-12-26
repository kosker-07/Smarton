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

if __name__=="__main__":unittest.main()
