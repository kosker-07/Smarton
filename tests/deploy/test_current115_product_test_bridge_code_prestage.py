"""Static-only source equivalence tests. No DB, identity, role or lease."""
import ast,inspect,marshal,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_owner_current_bridge as bridge
from tests.deploy import current115_product_test_continued_supervisor as supervisor
from tests.deploy import current115_product_test_live_owner_current_continuation as continuation

class Cases(unittest.TestCase):
    def test_static_compilation_exact_and_default_closed(self):
        sources=bridge.compile_owner_current_sources()
        with patch("builtins.exec",side_effect=AssertionError("early execution")), patch.object(bridge.time,"time",side_effect=AssertionError("early clock")), patch.object(bridge.secrets,"token_bytes",side_effect=AssertionError("early secret")):
            prepared=bridge._PreparedOwnerCurrentCode()
        for name,label in zip(bridge._BRIDGE_CODE_NAMES,bridge._BRIDGE_CODE_LABELS):
            self.assertEqual(marshal.dumps(prepared.code(name)),marshal.dumps(compile(sources[name],label,"exec")))
        with self.assertRaises(ValueError):prepared.code("unreviewed")
        with self.assertRaises(AttributeError):prepared._code=()
        with self.assertRaises(ValueError):bridge.prepare_owner_current_code()
        with self.assertRaises(ValueError):bridge.verify_prepared_owner_current_code(prepared)

    def test_supervisor_prestages_before_native_clock_and_passes_same_object(self):
        _,customer=supervisor.compile_continued_sources()
        self.assertEqual(customer.count("s.prepared_owner_current_code=prepare_owner_current_code()"),1)
        self.assertLess(customer.index("s.prepared_owner_current_code=prepare_owner_current_code()"),customer.index('s.stage="runtime_image"'))
        self.assertLess(customer.index("s.prepared_owner_current_code=prepare_owner_current_code()"),customer.index("continue_fresh(s=s,"))
        actual=inspect.getsource(supervisor.continue_fresh)
        self.assertIn("prepared_code=s.prepared_owner_current_code",actual)
        self.assertIn("prepared_code=prepared_code",inspect.getsource(continuation.continue_new_product_test_queued))
        live=inspect.getsource(bridge.run_product_test_owner_current)
        self.assertEqual(live.count("verify_prepared_owner_current_code(prepared_code)"),1)
        self.assertNotIn("compile_owner_current_sources()",live)
        self.assertEqual([n.args[0].args[0].value for n in ast.walk(ast.parse(live)) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="exec"],["start","handoff","profiles","prospective","claim_launch"])
        verify=inspect.getsource(bridge.verify_prepared_owner_current_code)
        self.assertIn("product_owner_current_guard()",verify)
        self.assertIn("for path in PINS:exact(path)",verify)
