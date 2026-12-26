"""Exact source and pure drift checks for read-only batched role/policy proofs."""
import inspect,json,unittest
from tests.deploy import current115_product_test_owner_current_panel as p
from tests.deploy import current115_product_test_owner_current_signer as s
from test_current115_product_test_canonical_customer_source import fixture
class Cases(unittest.TestCase):
    def test_exact_role_vector_projection_and_complete_order(self):
        self.assertEqual(p.ROLE_VECTOR_SQL,p.ROLE_SQL.replace("SELECT a.rolcanlogin","SELECT a.rolname,a.rolcanlogin",1).replace("WHERE a.rolname=%s","WHERE a.rolname=ANY(%s::name[]) ORDER BY a.rolname",1))
        roles=sorted(p.TEMP_ROLES|{"snapshot_seed","snapshot_owner",p.BROWSER})
        # Shape-only synthetic rows for completeness/order negatives;
        # actual role flags are separately validated in original predicates.
        vector=[tuple([r]+[None]*11) for r in roles]
        self.assertEqual(p.exact_original_role_vector(vector),vector)
        for bad in (vector[:-1],vector+[vector[-1]],list(reversed(vector)),vector[:1]+vector[:1]+vector[2:],[(roles[0],)]+vector[1:],[[*vector[0]]]+vector[1:]):
            with self.assertRaises(ValueError):p.exact_original_role_vector(bad)
        body=inspect.getsource(p.ProductTestOwnerCurrentPanel._prepare_local_and_original_roles)
        for required in ("need(not any(old[3:8]))","need(old[0] and not old[1] and old[2] and not old[8])","need(old[1] and not old[2] and not old[8])","else:mark_owner","need(old[1])","[(19,)]"):
            self.assertIn(required,body)
        self.assertLess(body.index('SET TRANSACTION READ ONLY'),body.index('ROLE_VECTOR_SQL'))
        self.assertLess(body.index('[(19,)]'),body.index('ALTER ROLE'))
        self.assertNotIn("self._state(role)",body)
    def test_exact_policy_vector_order_and_every_negative(self):
        _,_,binding,_,_=fixture();queries=s.canonical_policy_queries(binding)
        self.assertEqual(len(queries),7)
        self.assertIn("valid_until>clock_timestamp()",queries[0]);self.assertIn("duty='POLICY'",queries[1]);self.assertIn("duty='START'",queries[2])
        self.assertIn("customer_strategy_owner",queries[3]);self.assertIn("queue_grant",queries[4]);self.assertIn("max_open=1 AND max_day=1",queries[5]);self.assertIn("rolpassword IS NOT NULL",queries[6])
        self.assertEqual(s.canonical_policy_vector_sql(binding),"SELECT json_build_array("+",".join("("+q+")" for q in queries)+")::text")
        expected=list(s.EXPECTED_CANONICAL_POLICY_VECTOR);self.assertTrue(s.canonical_policy_vector_current(json.dumps(expected)))
        for bad in ([v+1 if i==j else v for j,v in enumerate(expected)] for i in range(len(expected))):
            self.assertFalse(s.canonical_policy_vector_current(json.dumps(bad)))
        for bad in (None,b"[]","[]",json.dumps(expected+[0]),json.dumps([True]+expected[1:]),"{bad}",json.dumps([str(x) for x in expected])):
            self.assertFalse(s.canonical_policy_vector_current(bad))
        body=inspect.getsource(s._actual_queued)
        self.assertIn("canonical_policy_vector_current(read_only(runtime,canonical_policy_vector_sql(binding)))",body)
        self.assertEqual(body.count("read_request(runtime,binding,1)"),2)
    def test_enrollment_queries_before_and_after_separate_writes(self):
        body=inspect.getsource(p.ProductTestOwnerCurrentPanel._enroll_exact_approved_actors)
        self.assertEqual(body.count('SET TRANSACTION READ ONLY'),2)
        self.assertEqual(body.count('with self.admin_connect("smarton") as c:'),2)
        self.assertEqual(body.count('INSERT INTO snapshot_v1.membership'),1)
        self.assertEqual(body.count('INSERT INTO snapshot_v1.customer_strategy_principal'),1)
        self.assertIn('with self.connect("snapshot_seed") as c:',body)
        self.assertIn('with self.connect("snapshot_owner") as c:',body)
        self.assertLess(body.index('owner_panel_enroll_other_memberships'),body.index('with self.connect("snapshot_seed")'))
        self.assertLess(body.index('with self.connect("snapshot_owner")'),body.index('owner_panel_enroll_verify'))
if __name__=="__main__":unittest.main(verbosity=2)
