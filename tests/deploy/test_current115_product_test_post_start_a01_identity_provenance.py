"""Focused source/mocked FD tests only; no actual retired/native/custody observation."""
import inspect,time,unittest
from unittest.mock import patch,call
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as m
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody

class Cases(unittest.TestCase):
    def test_default_hold_before_fd_and_missing_actual_source_imports(self):
        with patch.object(m,"_read_fd",side_effect=AssertionError("actual FD")),patch.object(m,"protected_read",side_effect=AssertionError("actual custody")):
            with self.assertRaises(ValueError):m.read_reviewed_intent_fds(None,None)
            with self.assertRaises(ValueError):m.observe_before_instruction(s=None,binding=None,scratch=None,runtime=None,retired=None,native=None,intent_fd=None,intent_pin_fd=None)
            with self.assertRaises(ValueError):m.observe_stopped_before_scope(s=None,binding=None,scratch=None,runtime=None,retired=None,native=None,dir=None,state=None,intent_fd=None,intent_pin_fd=None)
            with self.assertRaises(ValueError):m._read_issued_instruction(None,None,None)

    def test_exact_recipe_pin_set_no_caller_recipe(self):
        pins=tuple((path,"a"*40) for path in sorted(m.RECIPE_SOURCES))
        self.assertEqual(m.recipe_pin_sha(pins),m.digest(m.canonical(sorted([list(x) for x in pins]))))
        for bad in ((),pins[:-1],pins[:-1]+(pins[0],),pins[:-1]+(("other.py","a"*40),),pins[:-1]+((pins[-1][0],"bad"),)):
            with self.assertRaises(ValueError):m.recipe_pin_sha(bad)
        self.assertNotIn("expected_recipe_sha",inspect.signature(m.read_reviewed_intent_fds).parameters)
        self.assertNotIn("expected_intent_sha",inspect.signature(m.read_reviewed_intent_fds).parameters)

    def test_mocked_fixed_intent_pin_fd_order_and_rejection(self):
        # Mock-only comparison: no actual FD or custody. The recipe derives
        # from exact pins in future, not from intent metadata.
        recipe=m.digest(b"fixture-recipe");now=int(time.time())
        raw=m.canonical(dict(purpose=custody.INTENT_PURPOSE,action=m.child.INSTRUCTION_ACTION,reviewed_recipe_sha=recipe,
            independent_authorizer_actor=custody.OPERATOR,tenant="product-test-tenant",expires_at=now+300,fixture_only=True,identity_only=True,
            **{k:False for k in custody.FALSE_FLAGS}))
        pin=(m.digest(raw)+"\n").encode("ascii")
        with patch.object(m,"observation_gate"),patch("tests.deploy.current115_product_test_phase2_preliminary_observer._profile_preconditions"),patch.object(m,"_reviewed_recipe_manifest",return_value=recipe),patch.object(m,"_read_fd",side_effect=[pin,raw]) as read:
            intent=m.read_reviewed_intent_fds(7,8)
            self.assertFalse(intent.execution_authorized);self.assertEqual(intent.intent_sha,m.digest(raw))
            self.assertEqual(read.call_args_list,[call(8,65),call(7,8192)])
        with patch.object(m,"observation_gate"),patch("tests.deploy.current115_product_test_phase2_preliminary_observer._profile_preconditions"),patch.object(m,"_reviewed_recipe_manifest",return_value=recipe),patch.object(m,"_read_fd") as read:
            with self.assertRaises(ValueError):m.read_reviewed_intent_fds(7,7)
            read.assert_not_called()
        with patch.object(m,"observation_gate"),patch("tests.deploy.current115_product_test_phase2_preliminary_observer._profile_preconditions"),patch.object(m,"_reviewed_recipe_manifest",return_value=recipe),patch.object(m,"_read_fd",side_effect=[b"bad",raw]) as read:
            with self.assertRaises(ValueError):m.read_reviewed_intent_fds(7,8)
            read.assert_called_once_with(8,65)
        with patch.object(m,"observation_gate"),patch("tests.deploy.current115_product_test_phase2_preliminary_observer._profile_preconditions"),patch.object(m,"_reviewed_recipe_manifest",return_value=m.digest(b"other")),patch.object(m,"_read_fd",side_effect=[pin,raw]):
            with self.assertRaises(ValueError):m.read_reviewed_intent_fds(7,8)

    def test_fixed_observer_entrypoints_and_no_key_or_signature_writes(self):
        source=inspect.getsource(m.observe_before_instruction)
        self.assertLess(source.index("observation_gate()"),source.index("from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff"))
        self.assertEqual(source.count("verify_retired_identity_only_current(s,binding,scratch,runtime,retired)"),2)
        self.assertIn("observe_preliminary_issuer(native)",source)
        self.assertIn("fresh_policy(binding=binding",source)
        stopped=inspect.getsource(m.observe_stopped_before_scope)
        self.assertLess(stopped.index("observation_gate()"),stopped.index("from tests.deploy.current115_product_test_phase2_identity_preliminary_handoff"))
        self.assertNotIn("expected_identity_public_sha",inspect.signature(m.observe_stopped_before_scope).parameters)
        self.assertNotIn("expected_identity_instruction_sha",inspect.signature(m.observe_stopped_before_scope).parameters)
        self.assertIn("observe_stopped_reviewer(native,dir,state,seen.public_sha,seen.instruction_sha)",stopped)
        self.assertEqual(stopped.count("_read_issued_instruction(s,before,retired.old_public)"),2)
        public=inspect.getsource(m._read_issued_instruction)
        self.assertNotIn("identity-private.key",public)
        self.assertIn("Ed25519PublicKey.from_public_bytes(public).verify",public)
        all_source=inspect.getsource(m)
        for term in ("Ed25519PrivateKey",".sign(","_write_once(",".unlink(",".mkdir(",".write_bytes("):
            self.assertNotIn(term,all_source)
if __name__=="__main__":unittest.main(verbosity=2)
