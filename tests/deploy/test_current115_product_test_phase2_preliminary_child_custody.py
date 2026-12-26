"""Source-only preliminary child custody tests; no actual key/sign/FD/host."""
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_preliminary_child_custody as m
from tests.deploy import current115_product_test_phase2_preliminary_observer as controller

class PreliminaryChildCustodyTest(unittest.TestCase):
    def _before(self):
        c=dict(binding_sha="a"*64,scratch_sha="b"*64,phase1_commitment="c"*64,retirement_sha="d"*64,phase1_permit_sha="e"*64,original_deadline_us=200000000,a01_job="job",generation=0,tenant="product-test-tenant",actor_map={"metadata_reviewer_actor":"synthetic-reviewer"},reviewer_actor="synthetic-reviewer",external_sub="fixture-sub",fresh_identity_approval_sha="1"*64,fresh_native_key_policy_sha="2"*64,fresh_reviewer_policy_sha="3"*64,issuer=m.native.ISSUER,audience=m.native.AUDIENCE)
        intent=m.custody.IntentMetadata("4"*64,"5"*64,190)
        return SimpleNamespace(scope_reference=m.canonical(c),scope_commitment_sha=m.custody.scope_reference_sha(c),intent=intent)
    def test_unsigned_exact_identity_only(self):
        before=self._before();raw=m._unsigned_instruction(before,"6"*64,180,100);v=m.json.loads(raw)
        self.assertEqual(v["purpose"],m.native.INSTRUCTION_PURPOSE)
        self.assertEqual(v["generation"],0)
        self.assertTrue(v["fixture_only"] and v["identity_only"])
        self.assertTrue(all(v[k] is False for k in m.custody.FALSE_FLAGS))
        with self.assertRaises(ValueError):m._unsigned_instruction(before,"6"*64,191,100)
        before.scope_commitment_sha="0"*64
        with self.assertRaises(ValueError):m._unsigned_instruction(before,"6"*64,180,100)
    def test_dormant_gate_before_resources(self):
        with patch.object(m.Ed25519PrivateKey,"generate") as gen,patch.object(m,"protected_read") as read,patch.object(m.os,"open") as op:
            for call in (lambda:m.capture_old_public_policy(3,None,None),lambda:m.observe_child_before(3,None,None,4,5),lambda:m.prepare_child_lock(3,None),lambda:m.prepare_and_issue_child_instruction(3,None,None,4,5),lambda:m.issue_child_stopped_scope(3,None,None,4,5)):
                with self.assertRaises(ValueError):call()
            gen.assert_not_called();read.assert_not_called();op.assert_not_called()
    def test_expired_scope_observation_retires_exact_private_first(self):
        owned=object();work=object();lease=object();retired=SimpleNamespace(history=SimpleNamespace(public=object()))
        with patch.object(m,"gate"),patch.object(controller,"require_preliminary_child_origin"),patch.object(m,"_hold",return_value=nullcontext(lease)),patch.object(m.lock,"assert_current"),patch.object(m,"_work",return_value=work),patch.object(m,"_owned_historical",return_value=(owned,b"owner")),patch.object(m,"observe_child_before",side_effect=ValueError("mock expiry")),patch.object(m.ops,"_retire_private") as retire:
            with self.assertRaises(ValueError):m.issue_child_stopped_scope(3,retired,None,4,5)
            retire.assert_called_once_with(owned)
    def test_wrong_owner_blocks_private_touch(self):
        with patch.object(m,"gate"),patch.object(controller,"require_preliminary_child_origin"),patch.object(m,"_hold",return_value=nullcontext(object())),patch.object(m.lock,"assert_current"),patch.object(m,"_work",return_value=object()),patch.object(m,"_owned_historical",side_effect=ValueError("mock foreign owner")),patch.object(m.ops,"_retire_private") as retire:
            with self.assertRaises(ValueError):m.issue_child_stopped_scope(3,None,None,4,5)
            retire.assert_not_called()
    def test_distinct_controller_hard_hold(self):
        for call in (lambda:controller.start_preliminary_child(work_fd=3,intent_fd=4,intent_pin_fd=5),lambda:controller.verify_preliminary_public_quiescent(None,None,sealed=False),lambda:controller.verify_preliminary_signer_absent(None,None),lambda:controller.verify_preliminary_child_absent(None),lambda:controller.verify_preliminary_custody_absent(None)):
            with self.assertRaises(ValueError):call()
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import FRAMES
        self.assertTrue(set(controller.WHEN+controller.ACK).isdisjoint(FRAMES))

    def test_actual_inner_current_reused_only_inside_each_complete_observation(self):
        import inspect
        source=inspect.getsource(m.observe_child_before)
        self.assertNotIn("verify_preliminary_child_current_again(",source)
        self.assertLess(source.index("_verified_scope(work,retired.history)"),source.index("observe_preliminary_independent_issuer(work_fd,retired)"))
        self.assertLess(source.index("read_reviewed_intent_fds(intent_fd,intent_pin_fd)"),source.index("observe_preliminary_independent_issuer(work_fd,retired)"))
        self.assertIn("observed.current==retired",source)
        self.assertIn("current,issuer=observed.current,observed.issuer",source)
        self.assertIn("require_preliminary_child_origin(stages=(3,4),work_fd=work_fd)",source)
        issue=inspect.getsource(m.prepare_and_issue_child_instruction)
        self.assertEqual(issue.count("observe_child_before(work_fd,retired,old,intent_fd,intent_pin_fd)"),3)
        self.assertLess(issue.index("prepare_child_lock(work_fd,retired)"),issue.index("with _hold(work_fd,retired)"))
        self.assertLess(issue.rindex("observe_child_before("),issue.index("sig=key.sign("))

if __name__=="__main__":unittest.main()
