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
    def test_single_fresh_witness_per_contiguous_boundary_no_cache(self):
        from types import SimpleNamespace
        from internal.contracts.service import Context
        from test_current115_product_test_canonical_customer_source import fixture
        v,_,binding,_,_=fixture()
        obj=object.__new__(p.ProductTestOwnerCurrentPanel)
        obj.product_test_binding=binding;obj._scratch={"exact":"test-only"}
        obj._session=b"x"*32;obj._retired=False
        obj.tenant=v["tenant"];obj.subject=v["actors"]["customer_subject"]
        obj._permission=SimpleNamespace(request_key=v["request_key"],expires_at=v["expires_at"])
        context=Context(obj.tenant,obj.subject,True,True)
        checks=[];reads=[]
        obj.host=SimpleNamespace(verify_live_scope=lambda *x:checks.append(x) or True,
                                 customer_session_witness=lambda *x:reads.append(x) or context)
        with patch.object(p.time,"time",return_value=v["expires_at"]-10):
            # Old adjacent pair: two independent private process calls.
            d=obj.verify_fresh_product_test_customer_session_digest(v["request_key"])
            self.assertEqual(obj.verify_fresh_product_test_customer_session_context(v["request_key"],d),context)
            self.assertEqual(len(reads),2);self.assertEqual(len(checks),2)
            reads.clear();checks.clear()
            # New pair retains the same exact result in one fresh witness.
            self.assertEqual(obj.verify_fresh_product_test_customer_session(v["request_key"]),(d,context))
            self.assertEqual(reads,[(v["request_key"],d)]);self.assertEqual(len(checks),1)
            self.assertEqual(obj.verify_fresh_product_test_customer_session(v["request_key"]),(d,context))
            self.assertEqual(len(reads),2);self.assertEqual(len(checks),2)
            with self.assertRaises(ValueError):obj.verify_fresh_product_test_customer_session("foreign")
            self.assertEqual(len(reads),2)
            obj.host.customer_session_witness=lambda *_:Context(obj.tenant,obj.subject,True,False)
            with self.assertRaises(ValueError):obj.verify_fresh_product_test_customer_session(v["request_key"])
        with patch.object(p.time,"time",return_value=v["expires_at"]):
            with self.assertRaises(ValueError):obj.verify_fresh_product_test_customer_session(v["request_key"])
        self.assertEqual(len(reads),2)
    def test_adjacent_phase_proof_once_no_cached_acceptance(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from tests.deploy import current115_product_test_continued_host as h
        role="customer_strategy_starter"
        panel=object.__new__(p.ProductTestOwnerCurrentPanel)
        panel._phase="START";panel._active={role}
        panel.host=SimpleNamespace(role_material=Mock(return_value=None),verify_phase=Mock(side_effect=AssertionError("duplicate phase read")))
        with self.assertRaises(ValueError):panel._material(role)
        panel.host.role_material.assert_called_once_with(role,expected_phase="START")
        panel.host.verify_phase.assert_not_called()
        with self.assertRaises(ValueError):panel._material("foreign")
        panel.host.role_material.assert_called_once_with(role,expected_phase="START")
        host=object.__new__(h.ProductTestContinuedHost)
        host._phase="START";host._project=SimpleNamespace(permitted_roles={role})
        host._l=SimpleNamespace(phase_pki=SimpleNamespace(roles={role:None}))
        # Stop at the existing exact material type guard: no certificate or DB I/O.
        host.verify_phase=Mock(return_value=True)
        with patch.object(h,"gate"):
            for expected_phase in ("A01",None,True):
                with self.assertRaises(ValueError):host.role_material(role,expected_phase=expected_phase)
            with self.assertRaises(ValueError):host.role_material("foreign",expected_phase="START")
            host.verify_phase.assert_not_called()
            for _ in range(2):
                with self.assertRaises(ValueError):host.role_material(role,expected_phase="START")
            self.assertEqual(host.verify_phase.call_count,2)
            self.assertEqual([c.args for c in host.verify_phase.call_args_list],[("START",),("START",)])
            host.verify_phase.return_value=False
            with self.assertRaises(ValueError):host.role_material(role,expected_phase="START")
            self.assertEqual(host.verify_phase.call_count,3)
        later=inspect.getsource(h.ProductTestContinuedHost.run_root_operator)
        self.assertIn("need(material==self.role_material(role,expected_phase=self._phase))",later)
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
