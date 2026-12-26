"""Source-only pure auth host projection tests; no actual host actions."""
import unittest
from dataclasses import replace
from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as m
class Cases(unittest.TestCase):
    def test_exact_auth_only_hba(self):
        h=m._render_hba("10.20.30.4").decode("ascii").splitlines()
        self.assertEqual(h[0],"local smarton smarton_admin peer map=product_test_business_local")
        self.assertEqual(h[1],"local all all reject")
        self.assertEqual(h[2],"hostssl smarton "+",".join(sorted(m.AUTH_ROLES))+" 10.20.30.4/32 scram-sha-256 clientcert=verify-full")
        self.assertEqual(h[3:],["host all all 0.0.0.0/0 reject","host all all ::0/0 reject"])
        self.assertNotIn("requester","\n".join(h))
        with self.assertRaises(ValueError):m._render_hba("10.20.30.4/24")
    def test_actual_paths_hard_hold(self):
        with self.assertRaises(ValueError):m.install_fresh_auth_only_host(work_fd=None,approval_fd=None,signature_fd=None,public_fd=None)
        with self.assertRaises(ValueError):m.restore_fresh_auth_only_host(work_fd=None)
    def test_restoration_exact_full_comparison(self):
        parts={"pg_hba.conf":b"hba","client-ca.pem":b"ca","client-crl.pem":b"crl"}
        p=m.AuthOnlyProjection("a","b","c","d","e","10.20.30.4","sha256:"+"a"*64,tuple(sorted((k,m.digest(v)) for k,v in parts.items())),m.digest(m.INITIAL_IDENT),"r","c",b"x",b"y",b"z",100)
        args=dict(actual_config=parts,actual_ident=m.INITIAL_IDENT,actual_role_baseline_sha="r",actual_catalogue_sha="c",actual_password_count=19,actual_network_client_count=0,actual_fresh_peer_absent=True)
        self.assertTrue(m.verify_restored_projection(p,**args))
        for field,value in (("actual_config",{**parts,"client-ca.pem":b"changed"}),("actual_password_count",20),("actual_network_client_count",1),("actual_fresh_peer_absent",False),("actual_catalogue_sha","other")):
            with self.assertRaises(ValueError):m.verify_restored_projection(p,**{**args,field:value})
        with self.assertRaises(ValueError):m.verify_restored_projection(replace(p,execution_authorized=True),**args)
    def test_signed_projection_requires_exact_types(self):
        with self.assertRaises(ValueError):m.verify_signed_projection(raw=b"",signature=b"",public=b"",expected_sha="",expected_public_sha="",binding=None,scratch={},phase1=None,facts=None,identity=None,native_policy_sha="",material_raw=b"",server_ca=b"",client_ca=b"",client_crl=b"",now=0)
if __name__=="__main__":unittest.main()
