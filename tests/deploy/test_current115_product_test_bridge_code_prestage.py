"""Static-only source equivalence tests. No DB, identity, role or lease."""
import ast,inspect,unittest
from types import CodeType
from unittest.mock import patch
from tests.deploy import current115_product_test_owner_current_bridge as bridge
from tests.deploy import current115_product_test_continued_supervisor as supervisor
from tests.deploy import current115_product_test_live_owner_current_continuation as continuation

class Cases(unittest.TestCase):
    def assert_code_equal(self,actual,expected):
        self.assertIs(type(actual),CodeType)
        self.assertIs(type(expected),CodeType)
        self.assertEqual(actual,expected)
        for field in ("co_code","co_filename","co_names","co_varnames","co_freevars","co_cellvars"):
            self.assertEqual(getattr(actual,field),getattr(expected,field))
        self.assertEqual(len(actual.co_consts),len(expected.co_consts))
        for a,b in zip(actual.co_consts,expected.co_consts):
            self.assertIs(type(a),type(b))
            if type(a) is CodeType:self.assert_code_equal(a,b)
            else:self.assertEqual(a,b)

    def test_static_compilation_exact_and_default_closed(self):
        sources=bridge.compile_owner_current_sources()
        with patch("builtins.exec",side_effect=AssertionError("early execution")), patch.object(bridge.time,"time",side_effect=AssertionError("early clock")), patch.object(bridge.secrets,"token_bytes",side_effect=AssertionError("early secret")):
            prepared=bridge._PreparedOwnerCurrentCode()
        for name,label in zip(bridge._BRIDGE_CODE_NAMES,bridge._BRIDGE_CODE_LABELS):
            self.assert_code_equal(prepared.code(name),compile(sources[name],label,"exec"))
        with self.assertRaises(ValueError):prepared.code("unreviewed")
        with self.assertRaises(AttributeError):prepared._code=()
        with self.assertRaises(ValueError):bridge.prepare_owner_current_code()
        with self.assertRaises(ValueError):bridge.verify_prepared_owner_current_code(prepared)

    def test_supervisor_prestages_before_native_clock_and_passes_same_object(self):
        _,customer=supervisor.compile_continued_sources()
        self.assertEqual(customer.count("s.prepared_owner_current_code=prepare_owner_current_code()"),1)
        self.assertLess(customer.index("s.prepared_owner_current_code=prepare_owner_current_code()"),customer.index('s.stage="runtime_image"'))
        self.assertLess(customer.index("s.prepared_owner_current_code=prepare_owner_current_code()"),customer.index("continue_fresh(s=s,"))
        actual=inspect.getsource(supervisor._continue_fresh)
        self.assertIn("prepared_code=s.prepared_owner_current_code",actual)
        self.assertIn("prepared_code=prepared_code",inspect.getsource(continuation._continue_new_product_test_queued))
        live=inspect.getsource(bridge._run_product_test_start_prefix)+"\n"+inspect.getsource(bridge.run_product_test_owner_current)
        self.assertEqual(live.count("verify_prepared_owner_current_code(prepared_code)"),1)
        self.assertNotIn("compile_owner_current_sources()",live)
        self.assertEqual([n.args[0].args[0].value for n in ast.walk(ast.parse(live)) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="exec"],["start","handoff","profiles","prospective","claim_launch"])
        verify=inspect.getsource(bridge.verify_prepared_owner_current_code)
        self.assertIn("product_owner_current_guard()",verify)
        self.assertIn("for path in PINS:exact(path)",verify)
