import unittest,copy
from internal.runtime.gm_readiness_repository import project_gm_readiness
class Tests(unittest.TestCase):
    def setUp(self):
        self.body={"kind":"GM_EVIDENCE_READINESS","inputs":{k:"MISSING" for k in
          ("versioned_brand_facts","approved_goals_caps","A01_competitor_profile","A02_market_matrix","A13_attribution_evidence","A14_performance_report")},
          "allEvidenceReady":False,"generationAuthorized":False}
    def test_exact_status(self):
        self.assertEqual(project_gm_readiness(self.body),self.body)
        for k in self.body["inputs"]:self.body["inputs"][k]="READY"
        self.assertIsNone(project_gm_readiness(self.body))
        self.body["allEvidenceReady"]=True
        self.assertEqual(project_gm_readiness(self.body),self.body)
    def test_reject_forged_authorization_raw_or_missing(self):
        for change in (lambda d:d.update(generationAuthorized=True),lambda d:d.update(tenant="secret"),
          lambda d:d["inputs"].update(A01_competitor_profile={"text":"private"}),lambda d:d["inputs"].pop("A13_attribution_evidence"),
          lambda d:d["inputs"].update(A14_performance_report="PASS")):
            d=copy.deepcopy(self.body);change(d);self.assertIsNone(project_gm_readiness(d))
if __name__=="__main__":unittest.main()
