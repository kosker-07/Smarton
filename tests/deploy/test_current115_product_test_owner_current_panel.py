"""Source-only control boundary; no database role or session activation."""
import ast,inspect,os,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_owner_current_panel as p
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
class Tests(unittest.TestCase):
    def test_default_off_before_host_access(self):
        self.assertEqual(p.REVIEWED_PANEL_PINS,())
        class Trap:
            def __getattribute__(self,n):raise AssertionError("host accessed")
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(ValueError):p.ProductTestOwnerCurrentPanel(Trap(),None,None,None,None,None)
    def test_fixed_roles_no_existing_browser_login_mutation(self):
        self.assertEqual(p.TEMP_ROLES,(START_ROLES|A01_ROLES)-{"browser_session_runtime"})
        self.assertEqual(len(p.TEMP_ROLES),16)
        self.assertNotIn("browser_session_runtime",p.TEMP_ROLES)
        self.assertFalse({"customer_strategy_transport_broker","production_usage_reviewer","session_resolver"}&p.TEMP_ROLES)
        source=inspect.getsource(p.ProductTestOwnerCurrentPanel)
        self.assertIn("self._touched.update(roles-{BROWSER})",source)
        self.assertIn("need(self._state(BROWSER)==self._initial[BROWSER])",source)
        self.assertIn("need(role!=BROWSER)",source)
        self.assertIn("backend_start=%s AND usename=%s AND host(client_addr)=%s",source)
    def test_current_scope_and_retirement_are_distinct(self):
        source=inspect.getsource(p.ProductTestOwnerCurrentPanel)
        ast.parse(source)
        self.assertIn("customer_session_witness(key,digest)",source)
        self.assertIn("Context(self.tenant,self.subject,True,True)",source)
        self.assertIn("verified_reviewer_identity(binding)",source)
        self.assertIn("host(inet_client_addr()),host(inet_server_addr())",source)
        self.assertIn("self.host.restore_customer_only_phase()",source)
        self.assertIn("self.host.catalogue_retired()",source)
        self.assertNotIn("self._live()",inspect.getsource(p.ProductTestOwnerCurrentPanel.retire_product_test_owner_current_roles))
        self.assertNotIn("ALTER ROLE {} SET",source)
        for denied in ("resolve_customer_key_cipher(","consume_production_dispatch(","INSERT INTO snapshot_v1.queue_job","INSERT INTO snapshot_v1.customer_strategy_request","GRANT SELECT","GRANT EXECUTE"):
            self.assertNotIn(denied,source)
    def test_private_operator_pins_exact_start_peer_and_server(self):
        from tests.deploy.current115_product_test_peer_root_operator import compile_peer_operator
        args=dict(start_peer_ip="10.234.30.5",db_ip="10.234.30.10",private_cidr="10.234.30.0/28",issuer_dn="/CN=synthetic-start-ca")
        process,fixture=compile_peer_operator(**args)
        compile(process,"<private-root-operator>","exec");compile(fixture,"<private-fixture>","exec")
        self.assertIn("need(d['hostaddr']==START_PEER)",process)
        self.assertIn("CLIENT_ISSUER,START_PEER,SERVER_IP",process)
        self.assertIn("host=business.product-test.smarton.invalid hostaddr=10.234.30.5",fixture)
        self.assertIn("sslmode=verify-full",fixture)
        self.assertIn("CustomerStrategyStart",process)
        for bad in ({"start_peer_ip":"8.8.8.8"},{"db_ip":args["start_peer_ip"]},{"private_cidr":"8.8.8.0/24"},{"issuer_dn":"invalid"}):
            with self.assertRaises(ValueError):compile_peer_operator(**(args|bad))
if __name__=="__main__":unittest.main(verbosity=2)
