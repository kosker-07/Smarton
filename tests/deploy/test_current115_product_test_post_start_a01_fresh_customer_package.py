"""Source-only equivalence of the auth-only projections, no I/O."""
import ast,inspect,unittest
from pathlib import Path
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_exchange as exchange
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_app as app
from internal.runtime import current115_product_test_canonical_customer as original
from tests.deploy import current115_product_test_post_start_a01_phase_one_only as slim
from tests.deploy import current115_product_test_post_start_a01 as full

class Case(unittest.TestCase):
    def test_exact_auth_only_exchange_projection(self):
        for name in ("CustomerCodeExchange","Reply","token","opaque","cookie","fields"):
            self.assertEqual(ast.dump(ast.parse(inspect.getsource(getattr(exchange,name)))),ast.dump(ast.parse(inspect.getsource(getattr(original,name)))))
        self.assertIs(app.CustomerCodeExchange,exchange.CustomerCodeExchange)
        self.assertFalse(hasattr(exchange,"CustomerStrategyRequest"))
        self.assertFalse(hasattr(exchange,"CanonicalCustomerRequestApp"))
        with self.assertRaises(Exception):exchange.gate()
    def test_exact_phaseone_shape_and_no_host_operations(self):
        self.assertEqual(ast.dump(ast.parse(inspect.getsource(slim.PhaseOne))),ast.dump(ast.parse(inspect.getsource(full.PhaseOne))))
        self.assertFalse(hasattr(slim,"verify_phase1"))
        self.assertFalse(hasattr(slim,"verify_phase2"))
        for h in (slim.hexn,full.hexn):self.assertTrue(h("a"*64,64));self.assertFalse(h("g"*64,64))
    def test_exact_package_no_requester_module_or_listener(self):
        root=Path(__file__).resolve().parents[2];d=root/"deploy/smarton/customer-current115-product-test-post-start-fresh-auth"
        df=(d/"Dockerfile").read_text();entry=(d/"entry.py").read_text()
        self.assertNotIn("customer_strategy_request.py",df)
        self.assertNotIn("current115_product_test_canonical_customer.py",df)
        self.assertIn("tests/deploy/current115_product_test_post_start_a01_phase_one_only.py /app/tests/deploy/current115_product_test_post_start_a01.py",df)
        self.assertNotIn("HTTPServer",entry)
        self.assertIn("serve_private(scope_sha=",entry)
        self.assertNotIn("customer_strategy_request",df)
if __name__=="__main__":unittest.main()
