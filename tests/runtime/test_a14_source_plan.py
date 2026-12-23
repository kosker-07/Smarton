import json,unittest
from dataclasses import replace
from hashlib import sha256
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.runtime.a14_source_plan import A14SourcePlan,AGGREGATE
from internal.runtime.a14_historical_evidence import normalized,CAMPAIGNS,EXPERIMENTS
from test_a14_historical_evidence import sample

def sha(raw):return sha256(raw).hexdigest()
class PlanTests(unittest.TestCase):
    def setUp(self):
        self.key=ExecutionKey('Lale','Okur','fixture-job','a14-worker',1)
        c,e=sample();cb=normalized(CAMPAIGNS,[c]);eb=normalized(EXPERIMENTS,[e])
        gb=json.dumps(dict(schemaVersion=1,kind=AGGREGATE,metric='sessions',total=7,propertyLocalDate='2026-12-21',
            observedAtEpoch=1797897600,sourceReceiptSHA256='1'*64,sourceArtifactSHA256='2'*64,independentVerdictSHA256='3'*64,verifiedTestSHA256='4'*64)).encode()
        refs=[ArtifactInput('a13-aggregate-'+sha(gb),'Lale',AGGREGATE,sha(gb),'AGENT_ARTIFACT','A13',True,producer_id='a13-worker'),
            ArtifactInput('a14-'+'1'*32,'Lale',CAMPAIGNS,sha(cb),'VERIFIED_JOB_INPUT',None,True),
            ArtifactInput('a14-'+'2'*32,'Lale',EXPERIMENTS,sha(eb),'VERIFIED_JOB_INPUT',None,True)]
        self.job=RoleJob('Lale',tuple(refs),(),'a14-worker');self.rows=[(r.kind,r.id,r.digest,r.producer_id,b) for r,b in zip(refs,(gb,cb,eb))]
    def plan(self,job=None):
        return A14SourcePlan(key=self.key,job=job or self.job,scope_id='scope',scope_generation=1,
           planned_connections=lambda:None,running_connections=lambda:None,expected_database='fixture')
    def test_three_exact_current_separate_materialization(self):
        p=self.plan();checked=p._checked(self.rows)
        self.assertIsNotNone(checked);self.assertEqual(set(checked),{x.id for x in self.job.inputs})
        for ref in self.job.inputs:self.assertEqual(checked[ref.id].sha256,ref.digest)
        self.assertIsNone(p._checked(self.rows[:2]));self.assertIsNone(p._checked([self.rows[0]]*3))
        self.assertIsNone(p._checked([(*self.rows[0][:3],'other',self.rows[0][4]),*self.rows[1:]]))
        self.assertIsNone(p._checked([(*self.rows[0][:4],self.rows[0][4]+b' '),*self.rows[1:]]))
    def test_no_alias_or_producer_forgery(self):
        a,c,e=self.job.inputs
        for wrong in (replace(a,id='unregistered-aggregate'),replace(a,producer_id='a14-worker'),replace(a,producer_role=None),
                      replace(a,provenance='VERIFIED_JOB_INPUT'),replace(a,digest=c.digest),replace(a,tenant='Other')):
            with self.subTest(wrong=wrong),self.assertRaises(ValueError):self.plan(replace(self.job,inputs=(wrong,c,e)))
        with self.assertRaises(ValueError):self.plan(replace(self.job,inputs=(a,c,c)))
        with self.assertRaises(ValueError):self.plan(replace(self.job,inputs=(a,replace(c,producer_id='other'),e)))
    def test_unavailable_never_returns_permission(self):
        p=self.plan()
        self.assertFalse(p.ready());self.assertFalse(p.all_current(self.key))
        self.assertIsNone(p.planned(self.key,self.job.inputs[0].id));self.assertIsNone(p.current(self.key,self.job.inputs[0].id))
    def test_planned_and_running_routes_distinct(self):
        p=self.plan();phases=[]
        def records(phase):
            phases.append(phase);return self.rows if phase=='planned' else []
        p._execute=records
        self.assertTrue(p.ready());self.assertIsNotNone(p.planned(self.key,self.job.inputs[0].id))
        self.assertFalse(p.all_current(self.key));self.assertIsNone(p.current(self.key,self.job.inputs[0].id))
        self.assertEqual(phases,['planned','planned','running','running'])
if __name__=='__main__':unittest.main()
