"""Local root-only phase certificate material and fixed peer bytes.
Actual standalone PG/socket/config test lives in continued phase-host suite.
No business role/login/grant, no provider.
"""
import tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_host as v
from tests.deploy import current115_product_test_continued_runtime_profile as p
import test_current115_product_test_continued_phase_host as fixtures
class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.Cases.setUpClass()
    def test_actual_root_private_phase_leaf_inventory_no_ca_signing_keys(self):
        f=fixtures.Cases;self.assertEqual(v.REVIEWED_CONTINUED_HOST_PINS,())
        with self.assertRaises(Exception):v.gate()
        with tempfile.TemporaryDirectory() as td,patch.object(v,"gate"):
            root=Path(td);server=root/"server-ca.pem";customer=root/"customer-ca.pem";crl=root/"customer-crl.pem"
            for file,raw in ((server,f.server),(customer,f.customer),(crl,f.cc)):v.private_write(file,raw)
            material=v.prepare_phase_pki(root/"continued-phase-pki",binding=f.binding,scratch=f.scratch,server_ca=server,customer_ca=customer,customer_crl=crl,start_ip="10.234.23.5",a01_ip="10.234.23.6")
            self.assertEqual(set(material.roles),set(p.START_ROLES)|set(p.A01_ROLES))
            self.assertIn("browser_session_runtime",material.roles)
            for phase,roles in (("start",p.START_ROLES),("a01",p.A01_ROLES)):
                path=material.directory/phase
                self.assertEqual({x.name for x in path.iterdir()},{"ca.pem","crl.pem"}|{role+suffix for role in roles for suffix in (".pem",".key")})
                for role in roles:
                    x=material.roles[role];v.protected_bytes(x.certificate);v.protected_bytes(x.private_key);self.assertEqual(x.relay_ip,material.client_policy[phase+"_client_ip"])
            self.assertNotEqual(material.client_policy["start_client_ca_sha"],material.client_policy["a01_client_ca_sha"])
            self.assertEqual(p.pure_projection(phase=p.A01,binding=f.binding,scratch=f.scratch,client_policy=material.client_policy,now=int(time.time()),**material.material).permitted_roles,set(p.ROLES)|set(p.START_ROLES)|set(p.A01_ROLES))
    def test_exact_fixed_local_peer_transition_preserves_every_network_rule(self):
        f=fixtures.Cases
        hba,roles=p._render_hba("10.234.23.3","10.234.23.5","10.234.23.6",p.A01)
        project=p.PhaseProjection(p.A01,hba,f.customer,f.cc,v.sha(hba),v.sha(f.customer),v.sha(f.cc),roles)
        for role in ("smarton_admin","snapshot_owner","snapshot_seed"):
            new,ident=v._peer_bytes(project,role);self.assertEqual(new.splitlines()[1:],hba.splitlines()[1:])
            if role=="smarton_admin":self.assertEqual(ident,v.ROOT_MAP)
            else:self.assertEqual(ident,("product_test_business_local root "+role+"\n").encode())
        with self.assertRaises(Exception):v._peer_bytes(project,"role_attempt_runtime")
if __name__=="__main__":unittest.main(verbosity=2)
