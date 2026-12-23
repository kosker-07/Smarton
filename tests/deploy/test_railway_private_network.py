import unittest
from deploy.smarton.railway_private_network import validate_host,render_hba

class PrivateNetworkTest(unittest.TestCase):
    def test_exact_private(self):
        self.assertEqual(validate_host('test-db.railway.internal'),'test-db.railway.internal')
        hba=render_hba(['10.7.8.0/24','fd12:3456:789a:1::/64'])
        self.assertIn('hostssl smarton all 10.7.8.0/24 scram-sha-256',hba)
        self.assertIn('hostssl smarton all fd12:3456:789a:1::/64 scram-sha-256',hba)
        self.assertIn('hostnossl all all ::/0 reject',hba)
        self.assertTrue(hba.endswith('host all all ::/0 reject\n'))
    def test_reject_broad_public_noncanonical_overlap(self):
        for cidrs in ([],['::/0'],['fc00::/7'],['10.0.0.0/8'],['8.8.8.0/24'],['127.0.0.1/32'],['10.7.8.1/24'],['10.7.8.0/24','10.7.8.4/32'],['fd12:3456:789a:1::/64','fd12:3456:789a:1::1/128']):
            with self.assertRaises(ValueError):render_hba(cidrs)
        for h in ('example.com','test-db.railway.internal.example.com','https://test-db.railway.internal','test-db.railway.internal:5432','bad_name.railway.internal','test-db.railway.internal.','localhost'):
            with self.assertRaises(ValueError):validate_host(h)
if __name__=='__main__':unittest.main()
