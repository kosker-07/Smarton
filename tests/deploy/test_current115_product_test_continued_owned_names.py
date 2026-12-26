"""Actual private Docker name inventory for the two fixed continued app guards.
No business roles, certificates, request, scope, provider or production.
Only owned stopped scratch containers; guard rejects them exactly as before.
"""
import os,secrets,subprocess,unittest
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_host as host
from tests.deploy import current115_product_test_continued_phase_host as phase
from tests.deploy.current115_product_test_native_scratch import inspect_resource,remove_labeled
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
LABEL="smarton.scratch.continued-owned-name-regression"
def cmd(*args,timeout=20):
    p=subprocess.run(args,capture_output=True,timeout=timeout)
    if p.returncode!=0:raise RuntimeError("isolated owned-name regression HOLD")
    return p.stdout
class Cases(unittest.TestCase):
    def test_two_actual_exact_owned_names_and_existing_state_guard(self):
        self.assertEqual(host.REVIEWED_CONTINUED_HOST_PINS,())
        self.assertEqual(phase.REVIEWED_PHASE_HOST_PINS,())
        self.assertEqual(os.getenv("GITHUB_ACTIONS"),"true")
        token=secrets.token_hex(6);prefix="smarton-product-business-"+token
        names=[prefix+"-customer",prefix+"-reviewer"]
        reserved=[]
        try:
            for name in names:
                self.assertIsNone(inspect_resource("container",name))
                reserved.append(name)
                cmd("docker","create","--name",name,"--label",LABEL+"="+token,"--network","none",PG)
            customer,reviewer=[inspect_resource("container",x) for x in names]
            for name,record in zip(names,(customer,reviewer)):
                self.assertEqual(record["Name"],"/"+name)
                self.assertIsNone(inspect_resource("container",record["Id"]))
                self.assertFalse(record["State"]["Running"])
            fake=SimpleNamespace(_host=SimpleNamespace(record=lambda:{"scratch_token":token}))
            key="x"*48;raw=b"x"*32
            binding=SimpleNamespace(digest="b"*64,record=lambda:{"request_key":key})
            fake._l=SimpleNamespace(binding=binding,session_digest=raw,customer_id=customer["Id"],customer_image=customer["Image"],reviewer_id=reviewer["Id"],reviewer_image=reviewer["Image"],reviewer_policy=SimpleNamespace(binding_sha=binding.digest))
            with patch.object(host,"inspect_resource",wraps=inspect_resource) as exact:
                with self.assertRaises(ValueError):host.ProductTestContinuedHost.customer_session_witness(fake,key,raw)
                exact.assert_called_once_with("container",names[0])
            with patch.object(host,"inspect_resource",wraps=inspect_resource) as exact:
                with self.assertRaises(ValueError):host.ProductTestContinuedHost.verified_reviewer_identity(fake,binding)
                exact.assert_called_once_with("container",names[1])
        finally:
            for name in reversed(reserved):remove_labeled(cmd,"container",name,LABEL,token)
            self.assertTrue(all(inspect_resource("container",x) is None for x in reserved))
        print("ACTUAL_CONTINUED_CUSTOMER_REVIEWER_NAMES_EXACT_STOPPED_GUARDS_AND_CLEANUP",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
