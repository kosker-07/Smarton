import unittest
from restore_evidence import fixture_ports,summary

class RestoreEvidenceTests(unittest.TestCase):
    def test_only_distinct_loopback_fixture(self):
        self.assertEqual(fixture_ports("5432","5433","127.0.0.1","smarton_ci","smarton_disposable_test_only"),(5432,5433))
        for args in (("5432","5432","127.0.0.1","smarton_ci","smarton_disposable_test_only"),
                     ("5432","65536","127.0.0.1","smarton_ci","smarton_disposable_test_only"),
                     ("5432","5433","real.example","smarton_ci","smarton_disposable_test_only"),
                     ("5432","5433","127.0.0.1","admin","real")):
            with self.assertRaises(ValueError):fixture_ports(*args)
    def test_hash_summary_deterministic_and_sensitive(self):
        a=("a",1,"a"*64);b=("b",2,"b"*64)
        self.assertEqual(summary([a,b]),summary([b,a]))
        self.assertNotEqual(summary([a,b]),summary([a,("b",2,"c"*64)]))
        self.assertEqual(summary([a,b])["rows"],3)
        self.assertNotIn("a"*64,str(summary([a,b])))
    def test_invalid_summary(self):
        for rows in ([],[("a",1,"bad")],[("a",-1,"a"*64)],[("a",1,"a"*64),("a",1,"b"*64)]):
            with self.assertRaises(ValueError):summary(rows)
