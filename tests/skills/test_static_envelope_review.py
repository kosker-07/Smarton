import hashlib,json,pathlib,unittest
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
ROOT=pathlib.Path(__file__).resolve().parents[2]/"internal"/"skills"
class StaticEnvelopeReviewTest(unittest.TestCase):
    def test_exact_static_v2_receipts_only(self):
        directory=ROOT/"static_envelope_review"
        scope=json.loads((directory/"review_scope.json").read_bytes())
        raw=(directory/"manifest.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),scope["manifest_sha256"])
        self.assertFalse(scope["activated"])
        self.assertFalse(scope["production_release"])
        self.assertFalse(scope["job_artifacts_verified"])
        self.assertFalse(scope["provider_calls_authorized"])
        index=(ROOT/"candidates/index.json").read_bytes()
        self.assertEqual(hashlib.sha256(index).hexdigest(),scope["candidate_index_sha256"])
        self.assertFalse(json.loads(index)["activated"])
        entries=json.loads(raw)["skills"];self.assertEqual(len(entries),16)
        content={}
        for entry in entries:
            role=entry["roles"][0]
            content[entry["digest"]]=(ROOT/"candidates"/(entry["skill"]+".json")).read_bytes()
            content[entry["role_envelope_sha256"]]=(ROOT/"candidates"/(entry["skill"]+".envelope.json")).read_bytes()
            content[entry["review"]["receipt_sha256"]]=(directory/(role+".receipt.json")).read_bytes()
        logs=[]
        loader=ReviewedSkillLoader(raw,expected_sha256=scope["manifest_sha256"],content=content,audit=lambda r:logs.append(r) or True)
        for entry in entries:
            role=entry["roles"][0]
            result=loader.load(role,entry["skill"],entry["version"],entry["digest"])
            self.assertEqual(result.reviewer,"roky-independent-w07")
            wrong="A02" if role=="A01" else "A01"
            with self.assertRaises(ContractDenied):loader.load(wrong,entry["skill"],entry["version"],entry["digest"])
        self.assertEqual(sum(x["decision"]=="ALLOW" for x in logs),16)
        self.assertEqual(sum(x["decision"]=="DENY" for x in logs),16)
        self.assertTrue(all(not e["dependencies"] for e in entries))
if __name__=="__main__":unittest.main()
