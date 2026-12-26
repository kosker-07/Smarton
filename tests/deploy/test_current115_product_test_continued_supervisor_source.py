"""Exact compiled fresh continuation source only; no execution or authority."""
import ast,unittest
from pathlib import Path
from tests.deploy import current115_product_test_continued_supervisor as s
class Cases(unittest.TestCase):
    def test_exact_frozen_customer_path_and_final_new_scope_hook(self):
        i,c=s.compile_continued_sources();compile(i,"<identity>","exec");compile(c,"<customer>","exec")
        old=s.exact(s.CUSTOMER_SOURCE,s.CUSTOMER_BLOB)
        self.assertEqual(c.count("continue_fresh(s=s,binding=binding"),1)
        self.assertLess(c.index("actual_exact_one_canonical_queued_no_execution_or_receipt"),c.index("continue_fresh(s=s,binding=binding"))
        self.assertLess(c.index("continue_fresh(s=s,binding=binding"),c.index("del session_digest"))
        self.assertIn('socket_dir=short_socket_path(s.work);socket_parent=mkdir(socket_dir.parent,0o700,0,0);socket_dir=mkdir(socket_dir,0o700,70,70)',c)
        self.assertIn('mount(socket_dir,"/var/run/postgresql",False)',c)
        self.assertIn("tests/deploy/current115_product_test_continued_customer_operator.py",c)
        self.assertEqual(c.count("s.operator_stage=prepare_operator_stage("),1)
        self.assertLess(c.index("s.operator_stage=prepare_operator_stage("),c.index("native=fresh_identity_only()"))
        self.assertIn("retire_operator_stage(self.operator_stage)",c)
        self.assertIn("SMARTON_CURRENT115_PRODUCT_TEST_CONTINUED_CUSTOMER_ONLY_PREP_POLICY_V1",c)
        self.assertIn('policy["business_entitlement_until"]=int(time.time())+600',c)
        self.assertIn("apply_continued_customer_policy(policy_db",c)
        self.assertIn('until=min(native["expires_at"],int(time.time())+240)',c)
        self.assertNotIn("tests/deploy/current115_product_test_business_operator.py",c)
        self.assertIn('customer-current115-product-test-continued-customer/Dockerfile',i)
        self.assertIn('customer-current115-product-test-reviewer-native/Dockerfile',i)
        self.assertIn('customer-current115-product-test-private-phase-relay/Dockerfile',i)
        # Exact security-critical original customer browser path through
        # canonical queued request is retained byte-for-byte.
        a=old[old.index('        s.stage="customer_app_start"'):old.index("        # Customer-only positive ends here.")]
        self.assertIn(a,c)
    def test_exact_historical_check_equality_to_installer_boolean(self):
        seen=[];check=s.continued_check_adapter(lambda n,v:seen.append((n,v)))
        check("actual-true",True);check("exact-tuple",("RUNNING",1),("RUNNING",1));check("expected-false",False,False)
        self.assertEqual(seen,[("actual-true",True),("exact-tuple",True),("expected-false",True)])
        with self.assertRaises(AssertionError):check("false",False)
        with self.assertRaises(AssertionError):check("mismatch",("RUNNING",0),("RUNNING",1))
        self.assertEqual(len(seen),3)
    def test_closed_source_and_independent_signer_required(self):
        self.assertEqual(s.REVIEWED_CONTINUED_SUPERVISOR_PINS,())
        with self.assertRaises(Exception):s.gate()
        code=(Path(__file__).resolve().parents[2]/"tests/deploy/current115_product_test_continued_supervisor.py").read_text()
        self.assertIn("independently_authorize_fresh_continuation",code)
        self.assertNotIn("Ed25519PrivateKey.generate",code)
        self.assertIn('dir=mkdir(s.work/"reviewer",0o750,0,65534)',code)
        self.assertIn('relay_image=native["relay_image"],relay_image_id=native["relay_image_id"]',code)
        self.assertIn("expires_at=min(until,observed.expires_at)",code)
        self.assertIn('write(s.work/"customer-only-public.key",pub)',code)
        self.assertIn("panel.retire_product_test_owner_current_roles()",code)
if __name__=="__main__":unittest.main(verbosity=2)
