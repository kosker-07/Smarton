from hashlib import sha256
from dataclasses import replace
import unittest
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob,ArtifactReference

def h(x):return sha256(x.encode()).hexdigest()
class Capture(ArtifactAuthority):
    def __init__(self):
        super().__init__(*(lambda:None,)*4,expected_database="fixture")
        self.calls=[]
    def _call(self,role,actor,sql,args,*,read=False):
        self.calls.append((role,args,read))
        return None if read else "registered"

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.s=Capture();self.job=ArtifactJob("owner","job-key",1)
        self.producer=ArtifactActor("tenant","worker","GM",True)
        self.reviewer=ArtifactActor("tenant","reviewer","A15",True)
        self.tester=ArtifactActor("tenant","tester","EVIDENCE",True)
        self.target=ArtifactReference("draft","tenant","immutable_artifact_version",h("draft"),"IMMUTABLE_ARTIFACT","GM",True,None,None,"worker",None)
        self.proof=ArtifactReference("tests","tenant","exact_test_evidence",h("tests"),"VERIFIED_TEST_EVIDENCE",None,True,h("draft"),None,None,None)
    def test_unverified_identity_and_payload_rejected(self):
        self.assertEqual(self.s.record_draft(replace(self.producer,verified=False),self.job,"draft","GM_strategy",h("a")),"denied")
        self.assertEqual(self.s.record_draft(self.producer,self.job,"https://private","GM_strategy",h("a")),"denied")
        self.assertEqual(self.s.record_draft(self.producer,self.job,"draft","GM_strategy","raw private content"),"denied")
        self.assertEqual(self.s.read(self.producer,replace(self.job,generation=True),"draft"),None)
        self.assertEqual(self.s.calls,[])
    def test_producer_test_and_reviewer_role_factories_separate(self):
        self.assertEqual(self.s.record_draft(self.producer,self.job,"draft","GM_strategy",h("draft")),"registered")
        self.assertEqual(self.s.record_verified_test(self.tester,self.job,"tests",h("tests"),self.target,verified_test=True),"registered")
        self.assertEqual(self.s.record_independent_review(self.reviewer,self.job,"verdict",h("review"),self.target,self.proof,"PASS",independently_verified=True),"registered")
        self.assertEqual([c[0] for c in self.s.calls],["artifact_writer","artifact_evidence_writer","artifact_reviewer"])
        args=self.s.calls[-1][1]
        self.assertEqual(args[-6:],("draft",h("draft"),"worker","tests",h("tests"),"PASS"))
    def test_model_or_self_verdict_rejected_without_storage(self):
        self.assertEqual(self.s.record_independent_review(self.reviewer,self.job,"v",h("v"),self.target,self.proof,"PASS",independently_verified=False),"denied")
        self.assertEqual(self.s.record_independent_review(replace(self.producer,role="A15"),self.job,"v",h("v"),self.target,self.proof,"PASS",independently_verified=True),"denied")
        self.assertEqual(self.s.record_independent_review(self.reviewer,self.job,"v",h("v"),self.target,replace(self.proof,target_sha256=h("other")),"PASS",independently_verified=True),"denied")
        self.assertEqual(self.s.record_verified_test(self.tester,self.job,"v",h("v"),replace(self.target,tenant="other"),verified_test=True),"denied")
        self.assertEqual(self.s.calls,[])
    def test_connection_failure_unconfirmed_no_receipt(self):
        def failure():raise ValueError("private")
        s=ArtifactAuthority(failure,failure,failure,failure,expected_database="fixture")
        self.assertEqual(s.record_draft(self.producer,self.job,"draft","GM_strategy",h("draft")),"unavailable")
        self.assertIsNone(s.read(self.reviewer,self.job,"draft",review_target=True))
