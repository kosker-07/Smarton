import hashlib,json,pathlib,unittest
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
ROOT=pathlib.Path(__file__).resolve().parents[2]/"internal"/"skills"
class StaticReviewTest(unittest.TestCase):
    def test_actual_v1_review_is_preserved_but_not_runtime_loadable(self):
        scope=json.loads((ROOT/"static_review/review_scope.json").read_bytes())
        manifest=(ROOT/"static_review/manifest.json").read_bytes()
        self.assertFalse(scope["production_release"])
        self.assertFalse(scope["activated"])
        self.assertFalse(scope["job_metadata_cleared"])
        entries=json.loads(manifest)["skills"]
        self.assertEqual(len(entries),16)
        content={}
        for entry in entries:
            role=entry["roles"][0]
            content[entry["digest"]]=(ROOT/"candidates"/(entry["skill"]+".json")).read_bytes()
            content[entry["review"]["receipt_sha256"]]=(ROOT/"static_review"/(role+".receipt.json")).read_bytes()
        for entry in entries:
            role=entry["roles"][0]
            receipt=content[entry["review"]["receipt_sha256"]]
            self.assertEqual(hashlib.sha256(receipt).hexdigest(),entry["review"]["receipt_sha256"])
            self.assertEqual(hashlib.sha256(content[entry["digest"]]).hexdigest(),entry["digest"])
            self.assertEqual(json.loads(receipt)["reviewer"],"roky-independent-w07")
        with self.assertRaisesRegex(ContractDenied,"historical_manifest_not_runtime"):
            ReviewedSkillLoader(manifest,expected_sha256=scope["manifest_sha256"],content=content,audit=lambda _:True)
        self.assertTrue(all(not x["dependencies"] for x in entries))
    def test_index_and_manifest_pins(self):
        scope=json.loads((ROOT/"static_review/review_scope.json").read_bytes())
        index=(ROOT/"static_review/historical_index.json").read_bytes()
        self.assertEqual(hashlib.sha256(index).hexdigest(),scope["candidate_index_sha256"])
        self.assertFalse(json.loads(index)["activated"])
        self.assertEqual(hashlib.sha256((ROOT/"static_review/manifest.json").read_bytes()).hexdigest(),scope["manifest_sha256"])
if __name__=="__main__":unittest.main()
