import hashlib,json,pathlib,unittest
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
ROOT=pathlib.Path(__file__).resolve().parents[2]/"internal"/"skills"
class StaticReviewTest(unittest.TestCase):
    def test_actual_scoped_review_can_load_only_exact_inert_contracts(self):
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
        logs=[]
        loader=ReviewedSkillLoader(manifest,expected_sha256=scope["manifest_sha256"],content=content,audit=lambda r:logs.append(r) or True)
        for entry in entries:
            role=entry["roles"][0]
            result=loader.load(role,entry["skill"],entry["version"],entry["digest"])
            self.assertEqual(result.reviewer,"roky-independent-w07")
            forbidden="A01" if role!="A01" else "A02"
            with self.assertRaises(ContractDenied):
                loader.load(forbidden,entry["skill"],entry["version"],entry["digest"])
        self.assertEqual(sum(x["decision"]=="ALLOW" for x in logs),16)
        self.assertEqual(sum(x["decision"]=="DENY" for x in logs),16)
        self.assertTrue(all(not x["dependencies"] for x in entries))
    def test_index_and_manifest_pins(self):
        scope=json.loads((ROOT/"static_review/review_scope.json").read_bytes())
        index=(ROOT/"candidates/index.json").read_bytes()
        self.assertEqual(hashlib.sha256(index).hexdigest(),scope["candidate_index_sha256"])
        self.assertFalse(json.loads(index)["activated"])
        self.assertEqual(hashlib.sha256((ROOT/"static_review/manifest.json").read_bytes()).hexdigest(),scope["manifest_sha256"])
if __name__=="__main__":unittest.main()
