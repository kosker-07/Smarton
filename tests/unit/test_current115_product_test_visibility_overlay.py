"""Static test-only visibility scope proposal; no SQL install or activation."""
import unittest,re
from tests.deploy.current115_product_test_visibility_overlay import (
 visibility_install_proposal,visibility_retirement_proposal,POLICY_MAP_SHA,PURPOSE,activation_ready,REVIEWED_VISIBILITY_ACTIVATION_PINS,S,
)
from tests.deploy.current115_product_test_current_policy_map import POLICY_MAP
from tests.unit.test_current115_product_stepup_sql_structure import lex

class ProductTestVisibilityProposalTests(unittest.TestCase):
    def test_exact_policy_install_retire_and_closed_default(self):
        install=visibility_install_proposal();retire=visibility_retirement_proposal()
        for source in (install,retire):
            parts,bodies=lex(source)
            for body in bodies:lex(body,allow_dollar=False)
            self.assertEqual(parts[0],"BEGIN");self.assertEqual(parts[-1],"COMMIT")
            self.assertEqual(parts.count("BEGIN"),1);self.assertEqual(parts.count("COMMIT"),1)
            self.assertIsNone(re.search(r"^\s*GRANT\b",source,re.M|re.I))
        self.assertFalse(activation_ready());self.assertEqual(REVIEWED_VISIBILITY_ACTIVATION_PINS,())
        self.assertIn(POLICY_MAP_SHA,install);self.assertIn(PURPOSE,install)
        for table,p in POLICY_MAP.items():
            self.assertEqual(install.count("CREATE POLICY product_test_current_read ON snapshot_v1."+table+" "),1)
            self.assertEqual(retire.count("DROP POLICY product_test_current_read ON snapshot_v1."+table+";"),1)
            self.assertEqual(install.count("CREATE POLICY product_test_current_lock_only ON snapshot_v1."+table+" "),int(p.row_lock))
            self.assertEqual(retire.count("DROP POLICY product_test_current_lock_only ON snapshot_v1."+table+";"),int(p.row_lock))
        self.assertEqual(install.count("WITH CHECK(false)"),sum(p.row_lock for p in POLICY_MAP.values()))
        self.assertIn("SELECT false $f$",retire)
    def test_separate_approval_scope_expiry_and_revoke(self):
        install=visibility_install_proposal()
        for required in ("scope_approval_sha","identity_policy_sha","scratch_sha","visibility_only",
                         "receipt_authorized","enrollment_authorized","transport_authorized",
                         "session_user<>'snapshot_owner'","inet_client_addr() IS NOT NULL",
                         "visibility_revoked","b.operator_approval_until","customer_strategy_limit:",
                         "smarton_metadata:","product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL)"):
            self.assertIn(required,install)
        self.assertIn("session_user='customer_strategy_metadata_review_service'",install)
        self.assertIn("has_function_privilege(session_user,to_regprocedure('"+S+".observe_current()'),'EXECUTE')",install)
        self.assertIn("has_any_column_privilege",install)
        self.assertNotIn("CREATE OR REPLACE FUNCTION snapshot_v1.",install)
        self.assertNotIn("INSERT INTO current115_metadata_admission_v1.review_decision",install)
        self.assertNotIn("INSERT INTO current115_metadata_admission_v1.enrollment",install)
    def test_no_generic_scope_or_role_impersonation(self):
        source=visibility_install_proposal()
        self.assertIn("CREATE FUNCTION "+S+".observe_current() RETURNS boolean",source)
        self.assertIn("current_proof(v->>'tenant_id',v->>'subject',v->>'request_key'",source)
        self.assertNotIn("SET SESSION AUTHORIZATION",source)
        self.assertNotIn("GRANT EXECUTE",source)
        self.assertIn("to_regrole('customer_strategy_metadata_review_service') IS NOT NULL",visibility_retirement_proposal())
