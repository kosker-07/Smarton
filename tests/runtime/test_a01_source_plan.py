import unittest
from dataclasses import replace
from unittest.mock import Mock,patch
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a01_public_evidence import WEB,ADS,PublicSnapshot
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.runtime.a01_claim import A01Claim
from internal.runtime.worker import WorkerScope

class SourcePlanTests(unittest.TestCase):
    def setUp(self):
        self.key=ExecutionKey('Lale','Okur','job','worker',1)
        self.docs=(PublicSnapshot(WEB,'https://www.iana.org/domains/reserved',1760000000,'public_educational_content','public_web'),
                   PublicSnapshot(ADS,'https://adstransparency.google.com/',1760000000,'public_ad_observed','google_ads_transparency'))
        self.refs=tuple(ArtifactInput('a01-'+str(i)*32,'Lale',v.kind,v.digest,'PUBLIC_EVIDENCE',None,True) for i,v in enumerate(self.docs,1))
        self.job=RoleJob('Lale',self.refs,(),'worker')
    def make(self,job=None):return A01SourcePlan(key=self.key,job=job or self.job,scope_id='scope',scope_generation=1,planned_connections=Mock(),running_connections=Mock(),expected_database='fixture')
    def test_two_distinct_kinds_required(self):
        for refs in ((self.refs[0],), (self.refs[0],self.refs[0]),(self.refs[0],replace(self.refs[1],digest=self.refs[0].digest)),
                     (self.refs[0],replace(self.refs[1],provenance='AGENT_ARTIFACT')),(self.refs[0],replace(self.refs[1],verified=False))):
            with self.assertRaises(ValueError):self.make(replace(self.job,inputs=refs))
    def test_ready_and_planned_not_fabricated(self):
        r=self.make()
        with patch.object(r,'_execute',return_value=[]):self.assertFalse(r.ready());self.assertIsNone(r.planned(self.key,self.refs[0].id))
        doc=self.docs[0]
        with patch.object(r,'_execute',return_value=[(doc.kind,doc.digest,doc.normalized())]) as call:
            out=r.planned(self.key,self.refs[0].id)
            self.assertEqual(out.sha256,doc.digest);self.assertEqual(out.content,doc.normalized())
            self.assertIn(r.job_sha,call.call_args.args[1])
        with patch.object(r,'_execute',return_value=[(doc.kind,doc.digest,self.docs[1].normalized())]):self.assertIsNone(r.planned(self.key,self.refs[0].id))
    def test_current_requires_both_exact_refs(self):
        r=self.make()
        with patch.object(r._running,'read',return_value=None):self.assertFalse(r.both_current(self.key))
        with patch.object(r._running,'read',return_value=(self.refs[1],Mock())):self.assertIsNone(r.current(self.key,self.refs[0].id))
        with patch.object(r._running,'read',side_effect=[(self.refs[0],Mock()),(self.refs[1],Mock())]):self.assertTrue(r.both_current(self.key))
    def test_claim_uses_only_a01_and_no_retry(self):
        claim=A01Claim(Mock(),scope=WorkerScope('Lale','Okur','worker'),job_key='job',scope_grant_id='scope',credential_ref='ref-fixture',configuration_sha256='a'*64,expected_database='fixture')
        repo=Mock();repo._run.return_value=[(None,)]
        with patch.object(claim,'_repo',return_value=repo):
            self.assertIsNone(claim.claim());self.assertIn('claim_preapproved_a01',repo._run.call_args.args[0]);repo._run.assert_called_once()
if __name__=='__main__':unittest.main()
