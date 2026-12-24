import json,unittest
from dataclasses import replace
from hashlib import sha256
from unittest.mock import Mock
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence
from internal.runtime.a02_typed_evidence import AdultAggregate,MarketPriorities,AGGREGATE,MARKET
from internal.runtime.a02_source_plan import A02SourcePlan,DERIVED

def h(raw):return sha256(raw).hexdigest()
class SourcePlanTests(unittest.TestCase):
    def setUp(self):
        self.a=AdultAggregate(345600,100,'learning_support',30,False)
        self.p=MarketPriorities(1760000000,'TR','EU','adult_awareness','organic_search','high')
        self.d=json.dumps({'kind':DERIVED,'executionAuthorized':False,'classification':'public_observations_only','audience':'adult_general_only',
            'sourceObservations':[{'kind':'dated_public_source_snapshot'},{'kind':'lawful_ad_library_observations'}],'parentArtifactSha256':'f'*64}).encode()
        self.refs=(ArtifactInput('a02-'+'1'*32,'Lale',MARKET,self.p.digest,'OWNER_POLICY',None,True),
                   ArtifactInput('a02-'+'2'*32,'Lale',AGGREGATE,self.a.digest,'AUTHORIZED_AGGREGATE',None,True),
                   ArtifactInput('a01-public-'+h(self.d),'Lale',DERIVED,h(self.d),'AGENT_ARTIFACT','A01',True,producer_id='a01-fixture'))
        self.key=ExecutionKey('Lale','Okur','job','a02-worker',1)
        self.job=RoleJob('Lale',self.refs,(),'a02-worker')
        self.rows=[(r.id,r.kind,r.digest,raw,r.producer_id) for r,raw in zip(self.refs,(self.p.normalized(),self.a.normalized(),self.d))]
    def create(self,refs=None):
        return A02SourcePlan(key=self.key,job=self.job if refs is None else replace(self.job,inputs=refs),scope_id='scope',scope_generation=1,
            planned_connections=Mock(side_effect=AssertionError('unexpected DB')),typed_connections=Mock(),derived_connections=Mock(),expected_database='fixture')
    def test_exact_three_distinct_reviewed_inputs(self):
        self.create()
        for refs in (self.refs[:2],(*self.refs[:2],replace(self.refs[2],producer_id=self.key.worker_actor)),
           (*self.refs[:2],replace(self.refs[2],producer_role='A02')),(replace(self.refs[0],provenance='AUTHORIZED_AGGREGATE'),*self.refs[1:]),
           (replace(self.refs[0],id=self.refs[1].id),*self.refs[1:]),(replace(self.refs[0],digest=self.refs[1].digest),*self.refs[1:]),
           (*self.refs[:2],replace(self.refs[2],id='a01-draft-'+h(self.d)))):
            with self.subTest(refs=refs),self.assertRaises(ValueError):self.create(refs)
    def test_planned_set_is_all_or_nothing_no_cache(self):
        p=self.create();p._execute=Mock(side_effect=[self.rows,self.rows[:2],self.rows])
        result=p.planned_set(self.key);self.assertEqual(set(result),{r.id for r in self.refs})
        self.assertEqual(result[self.refs[0].id].content,self.p.normalized())
        self.assertIsNone(p.planned_set(self.key))
        self.assertEqual(p.planned(self.key,self.refs[2].id).content,self.d)
        p._execute.assert_called()
    def test_fails_closed_wrong_scope_producer_or_tampered_bytes(self):
        p=self.create();p._execute=Mock(return_value=self.rows)
        self.assertIsNone(p.planned_set(replace(self.key,tenant='other')))
        p._execute.assert_not_called()
        for rows in (self.rows[:2],[self.rows[0],self.rows[0],self.rows[2]],
                     [(*self.rows[0][:3],b'tamper',None),*self.rows[1:]],
                     [*self.rows[:2],(*self.rows[2][:-1],self.key.worker_actor)]):
            p._execute=Mock(return_value=rows);self.assertIsNone(p.planned_set(self.key))
    def test_running_read_uses_distinct_adapters_and_exact_reference(self):
        p=self.create();p._typed=Mock();p._derived=Mock()
        ev=[ApprovedEvidence(self.key.tenant,r.id,r.digest,raw,True,'openai','scope') for r,raw in zip(self.refs,(self.p.normalized(),self.a.normalized(),self.d))]
        p._typed.read.side_effect=[(self.refs[0],ev[0]),(self.refs[1],ev[1])]
        p._derived.read.return_value=(self.refs[2],ev[2])
        self.assertTrue(p.all_current(self.key));self.assertEqual(p._typed.read.call_count,2);p._derived.read.assert_called_once()
        p._typed.read.side_effect=None;p._typed.read.return_value=(replace(self.refs[0],verified=False),ev[0])
        self.assertIsNone(p.current(self.key,self.refs[0].id))
if __name__=='__main__':unittest.main()
