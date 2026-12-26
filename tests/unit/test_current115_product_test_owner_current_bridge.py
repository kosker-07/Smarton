"""Offline exact source compiler checks; no actual grant/claim/current."""
import unittest
from tests.deploy.current115_product_test_owner_current_bridge import (
 compile_owner_current_sources,compile_product_test_operator_sources,product_owner_current_guard,
 REVIEWED_PRODUCT_TEST_OWNER_BRIDGE_PINS,REVIEWED_FRESH_CUSTOMER_ADAPTER_PINS,PRODUCT_DB_HOST,OP_GATE,OP_PROCESS_PURPOSE,A01_ROLES,
)
class ProductOwnerCurrentBridgeSourceTests(unittest.TestCase):
    def test_all_exact_fragments_compile_without_execution(self):
        sources=compile_owner_current_sources()
        self.assertEqual(set(sources),{"start","profiles","prospective","handoff","claim_launch"})
        for name,source in sources.items():compile(source,"<source-review-"+name+">","exec")
        self.assertEqual(REVIEWED_PRODUCT_TEST_OWNER_BRIDGE_PINS,())
        self.assertEqual(REVIEWED_FRESH_CUSTOMER_ADAPTER_PINS,())
        with self.assertRaises(ValueError):product_owner_current_guard()
    def test_genuine_session_actor_and_full_canonical_consent_helpers(self):
        sources=compile_owner_current_sources();a=sources["claim_launch"]
        self.assertEqual(a.count("d,context=panel.verify_fresh_product_test_customer_session(key)"),1)
        self.assertIn('check("product_test_actual_request_session_reverified",context,Context(t,s,True,True))',a)
        self.assertNotIn("panel.verify_fresh_product_test_customer_session_digest(key)",a)
        self.assertNotIn("panel.verify_fresh_product_test_customer_session_context(key,d)",a)
        import inspect
        from tests.deploy.current115_product_test_owner_current_bridge import run_product_test_owner_current
        bridge=inspect.getsource(run_product_test_owner_current)
        self.assertEqual(bridge.count("d,context=panel.verify_fresh_product_test_customer_session(key)"),1)
        self.assertLess(bridge.index("d,context=panel.verify_fresh_product_test_customer_session(key)"),bridge.index('common["run_start"](panel,key,check)'))
        self.assertIn("need(context==Context(panel.tenant,panel.subject,True,True))",bridge)
        self.assertNotIn('factory("session_resolver")',a)
        self.assertNotIn('factory("session_issuer")',a)
        self.assertNotIn('factory("session_revoker")',a)
        self.assertIn('factory("browser_session_runtime")',a)
        self.assertIn('product_test_browser_generation_exact_archived_RPC_no_table_access",gen.ready()',a)
        self.assertIn("browser_session_runtime",A01_ROLES)
        self.assertEqual(len(A01_ROLES),14)
        self.assertNotIn("authority.issue(VerifiedIdentity(",a)
        self.assertIn('panel.product_test_binding.record()["actors"]["worker_actor"]',a)
        self.assertIn('panel.product_test_binding.record()["actors"]["configuration_reviewer_actor"]',a)
        self.assertIn('panel.product_test_binding.record()["actors"]["launch_reviewer_actor"]',a)
        for required in ("A01AtomicHold","positive_exact_HELD_one_minor_zero_settled","derive_manifest_a01","claim_actual_lease_generation","claim_current_exact_authority","approve_manifest_launch","PRESEND","launch_beyond_original_lease_refused","capture_product_test_current"):
            self.assertIn(required,a)
        self.assertIn("set_customer_strategy_run_window",sources["start"])
        self.assertIn("bridge_exact_five_planned_zero_generation",sources["start"])
        self.assertIn("repo.approve_import",sources["profiles"])
        self.assertIn("repo.import_profile",sources["profiles"])
        self.assertIn("prepare_manifest",sources["prospective"])
        self.assertIn("smarton-managed-late-source-v1",sources["handoff"])
    def test_no_transport_or_seeded_request_history(self):
        sources=compile_owner_current_sources()
        for source in (sources["start"],sources["claim_launch"]):
            for denied in ("INSERT INTO snapshot_v1.customer_strategy_request","INSERT INTO snapshot_v1.customer_strategy_run","INSERT INTO snapshot_v1.queue_job","INSERT INTO snapshot_v1.role_attempt","INSERT INTO snapshot_v1.manifest_broker_binding","consume_production_dispatch(","resolve_customer_key_cipher("):
                self.assertNotIn(denied,source)
        self.assertIn("product_test_presend_zero_dispatch_usage",sources["claim_launch"])
    def test_distinct_root_fd_operator_host_and_purpose(self):
        process,fixture=compile_product_test_operator_sources()
        compile(process,"<product-test-operator-process>","exec")
        compile(fixture,"<product-test-root-fd-fixture>","exec")
        self.assertIn("HOST='"+PRODUCT_DB_HOST+"'",process)
        self.assertIn("GATE='"+OP_GATE+"'",process)
        self.assertIn(OP_PROCESS_PURPOSE,process)
        self.assertNotIn("smarton-customer-db.railway.internal",process)
        self.assertIn("CustomerStrategyStart",process)
        self.assertIn("CustomerStrategyDispatch",process)
        self.assertIn("verify-full",process)
        self.assertIn("/proc/self/fd/5",process)
        self.assertIn("host="+PRODUCT_DB_HOST,fixture)
        self.assertIn("private_process.write_text",fixture)
