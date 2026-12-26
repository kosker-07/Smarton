"""Mock/source-only independent strict40 issuer snapshot batching."""
import inspect,json,unittest
from types import SimpleNamespace as NS
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_strict40_native_observation as profile
from tests.deploy.current115_product_test_native_scratch import LABEL

class Cases(unittest.TestCase):
    def test_batched_policy_images_exact_list_inspect_and_label(self):
        token="a"*12;prefix="smarton-product-native-"+token;names=(prefix+"-issuer:review",prefix+"-app:review")
        listed=[{"Repository":n.rsplit(":",1)[0],"Tag":"review"} for n in names]
        rows=[{"RepoTags":[n],"Id":"sha256:"+str(i+1)*64,"Config":{"Labels":{LABEL:token}}} for i,n in enumerate(names)]
        def result(entries,inspect_rows):
            with patch.object(profile,"gate"),patch.object(profile.subprocess,"run",side_effect=[
                NS(returncode=0,stderr=b"",stdout=b"\n".join(json.dumps(r).encode() for r in entries)),
                NS(returncode=0,stderr=b"",stdout=json.dumps(inspect_rows).encode())]) as cmd:
                out=profile._batch_child_policy_images(token)
                self.assertEqual(cmd.call_count,2);self.assertEqual(cmd.call_args.args[0],["docker","image","inspect",*names])
                return out
        self.assertEqual(result(listed,rows),dict(zip(names,rows)))
        for entries,inspect_rows in ((listed+[listed[0]],rows),(listed,rows[::-1]),(listed,[rows[0],rows[1]|{"Config":{"Labels":{LABEL:"wrong"}}}])):
            with self.assertRaises(Exception):result(entries,inspect_rows)
    def test_fixed_independent_issuer_only_and_actual_current_return(self):
        s=inspect.getsource(profile.observe_independent_issuer)
        self.assertEqual(s.count("_child_current(work_fd,retired)"),2)
        self.assertIn("first==after==retired",s);self.assertIn("_read_locator(work_fd,after)==loc",s)
        self.assertIn("return IndependentIssuerCurrentObservation(after,issuer)",s)
        self.assertIn("_observe_independent_issuer_public(",s)
        child=inspect.getsource(profile._observe_independent_issuer_public)
        self.assertEqual(child.count("_read_child_issuer_policy("),2)
        self.assertEqual(child.count("_verify_child_db_issuer_config("),2)
        for check in ("exact_approved_jwks(","_same_mount_records(","db_observation(","_tls_leaf("):
            self.assertIn(check,child)
        self.assertNotIn("_read_child_issuer_policy(",inspect.getsource(profile._observe_issuer_public))
        self.assertNotIn("_verify_child_db_issuer_config(",inspect.getsource(profile._observe_issuer_public))
        with self.assertRaises(Exception):profile.gate()
if __name__=="__main__":unittest.main(verbosity=2)
