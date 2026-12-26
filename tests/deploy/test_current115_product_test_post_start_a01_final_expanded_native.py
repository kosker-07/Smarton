"""Separate final expanded-native source checks, no Docker/TLS/actual host."""
import unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_expanded_native as m
class Cases(unittest.TestCase):
    def test_final_locator_distinct_purpose_no_old_reuse(self):
        value=dict(purpose=m.PURPOSE,binding_sha="a"*64,scratch_sha="b"*64,phase1_commitment="c"*64,retirement_sha="d"*64,original_deadline_us=200000000,
                   native_token="123456abcdef",native_work_dev=7,native_work_ino=19,operator_policy_sha="e"*64,approval_sha="f"*64,native_key_policy_sha="1"*64,
                   reviewer_ui_ca_sha="2"*64,reviewer_ui_cert_sha="3"*64,execution_authorized=False)
        def check(v):
            return m.parse_metadata(m.canonical(v),binding_sha=value["binding_sha"],scratch_sha=value["scratch_sha"],phase1_commitment=value["phase1_commitment"],retirement_sha=value["retirement_sha"],original_deadline_us=value["original_deadline_us"],now=100)
        self.assertEqual(check(value).record(),value)
        with self.assertRaises((ValueError,RuntimeError)):check(value|{"purpose":"SMARTON_CURRENT115_PRODUCT_TEST_PHASE2_NATIVE_RESOURCE_LOCATOR_V1"})
        with self.assertRaises((ValueError,RuntimeError)):check(value|{"execution_authorized":True})
    def test_fresh_tls_signed_five_and_cross_class_disjoint(self):
        names=("db_ca_sha","issuer_ca_sha","issuer_cert_sha","ui_ca_sha","ui_cert_sha","reviewer_ui_ca_sha","reviewer_ui_cert_sha")
        old=tuple((k,format(i+1,"064x"),format(i+11,"064x")) for i,k in enumerate(names[:5]))
        fresh=tuple((k,format(i+21,"064x"),format(i+31,"064x")) for i,k in enumerate(names))
        old_jwt=(("old","9"*64),);fresh_jwt=(("new","8"*64),)
        signed=m.canonical([list(x) for x in fresh[:5]])
        self.assertTrue(m._compare_fresh_fingerprints(fresh,fresh_jwt,old,old_jwt,signed))
        bad_rows=[m.canonical([list(x) for x in fresh[1:6]]),m.canonical([list(x) for x in fresh[:5][::-1]]),m.canonical([list(x) for x in ((fresh[0][0],fresh[0][1],"7"*64),*fresh[1:5])])]
        for bad in bad_rows:
            with self.assertRaises((ValueError,RuntimeError)):m._compare_fresh_fingerprints(fresh,fresh_jwt,old,old_jwt,bad)
        for bad_jwt in ((("new",old[0][2]),),(("new",fresh[0][2]),),(("new",old_jwt[0][1]),)):
            with self.assertRaises((ValueError,RuntimeError)):m._compare_fresh_fingerprints(fresh,bad_jwt,old,old_jwt,signed)
        for collision in (old_jwt[0][1],old[0][2],fresh_jwt[0][1]):
            extra=(*fresh[:6],(fresh[6][0],fresh[6][1],collision))
            with self.assertRaises((ValueError,RuntimeError)):m._compare_fresh_fingerprints(extra,fresh_jwt,old,old_jwt,signed)
    def test_hold_before_actual_fresh_issuer_tls_or_container(self):
        with patch.object(m,"owned") as owned,patch.object(m,"protected_read") as read,patch.object(m,"_tls_leaf") as tls,patch.object(m.resident,"retained_native_inputs") as inputs:
            with self.assertRaises(ValueError):m.observe_expanded_final_native(5)
            with self.assertRaises(ValueError):m._inventory("123456abcdef")
            with self.assertRaises(ValueError):m._fresh_tls(None,None,None,None,None,None)
            owned.assert_not_called();read.assert_not_called();tls.assert_not_called();inputs.assert_not_called()
if __name__=="__main__":unittest.main()
