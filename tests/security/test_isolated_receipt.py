import json
import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from isolated_receipt import validate,EXPECTED,PROBES

HEAD="a"*40

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.receipt={"candidate":HEAD,"probes":{p:True for p in PROBES},
                      "groups":{k:{"run":v,"pass":v,"fail":0,"skip":0} for k,v in EXPECTED.items()},
                      "inventory":{"os":[["libc6","1.0"]],"python":[["pip","25.0"]],"python_version":"3.12.1"}}
    def check(self):
        return validate(json.dumps(self.receipt).encode(),HEAD)
    def test_good(self):
        self.assertEqual(self.check()["candidate"],HEAD)
    def test_bad_head(self):
        self.receipt["candidate"]="b"*40
        with self.assertRaises(ValueError): self.check()
    def test_false_probe(self):
        self.receipt["probes"]["network_denied"]=False
        with self.assertRaises(ValueError): self.check()
    def test_missing_suite(self):
        del self.receipt["groups"]["connector"]
        with self.assertRaises(ValueError): self.check()
    def test_skipped(self):
        self.receipt["groups"]["connector"]["skip"]=1
        with self.assertRaises(ValueError): self.check()
    def test_bool_counter(self):
        self.receipt["groups"]["connector"]["fail"]=False
        with self.assertRaises(ValueError): self.check()
    def test_duplicate_package(self):
        self.receipt["inventory"]["os"].append(["libc6","2.0"])
        with self.assertRaises(ValueError): self.check()
    def test_secretish_package_metadata(self):
        self.receipt["inventory"]["python"].append(["pip2","invalid spaces"])
        with self.assertRaises(ValueError): self.check()
