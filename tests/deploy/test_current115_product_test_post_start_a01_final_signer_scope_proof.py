"""Dormant sealed resident proof shape and gate tests; no actual memfd/host."""
import unittest
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_signer_scope_proof as m
class Cases(unittest.TestCase):
    def test_exact_hash_only_proof_scope_commitment(self):
        x=lambda i:format(i,"064x")
        intent=m.custody.FinalIntent(x(1),x(2),200,x(3),x(4))
        origin=m.profile.FinalOrigin(11,12,13,14,(3,4,5,6,7,8),m.custody.primitives.DirectoryIdentity(Path("/tmp/synthetic"),19,21))
        common=dict(binding_sha=x(5),scratch_sha=x(6),phase1_commitment=x(7),original_deadline_us=200000000,a01_job="synthetic-job",generation=0,owner_actor="owner",reviewer_actor="review",operator_actor="operator",independent_authorizer_actor=m.custody.OPERATOR,phase1_permit_sha=x(8),retirement_sha=x(9),fresh_identity_sha=x(10),fresh_customer_session_sha=x(11),source_policy_sha=x(12))
        native={k:x(40+i) for i,k in enumerate(sorted(m.NATIVE))}
        native.update(issuer_image_id="sha256:"+x(80),reviewer_image_id="sha256:"+x(81),identity_volume="smarton-product-native-123456abcdef-identity")
        v=dict(purpose=m.PURPOSE,resident_pid=11,resident_ticks=13,root_pid=12,root_ticks=14,work_dev=19,work_ino=21,intent_sha=intent.sha,recipe_sha=intent.recipe_sha,scope_sha="",common=common,old_public=[[name,x(20+i),x(24+i)] for i,name in enumerate(("policy","authorizer","signer"))],preliminary_public_sha=x(30),preliminary_spki_sha=x(31),reviewer_until=150,customer_until=150,source_policy_until=140,source_policy_signed_sha=x(32),source_policy_public_sha=intent.fresh_source_policy_public_sha,host_scope_sha=x(33),host_public_sha=intent.fresh_auth_host_public_sha,customer_id=x(34),customer_image="sha256:"+x(35),native_token="123456abcdef",native=native)
        v["scope_sha"]=m._scope_sha(v);raw=m.canonical(v)
        self.assertEqual(m._proof_metadata(raw,origin,intent,100),v)
        for bad in (v|{"resident_pid":99},v|{"source_policy_until":151},v|{"scope_sha":x(55)},v|{"raw_session":"forbidden"},v|{"source_policy_public_sha":intent.fresh_auth_host_public_sha}):
            with self.assertRaises(ValueError):m._proof_metadata(m.canonical(bad),origin,intent,100)
    def test_hard_hold_before_memfd_or_backend_read(self):
        with patch.object(m.os,"memfd_create") as create,patch.object(m.os,"pread") as rd:
            with self.assertRaises(ValueError):m.create_resident_scope_proof_fd(5,3,4)
            with self.assertRaises(ValueError):m.read_signer_scope_proof(9,None,None)
            with self.assertRaises(ValueError):m.reobserve_signer_backend(None,None,9)
            create.assert_not_called();rd.assert_not_called()
if __name__=="__main__":unittest.main()
