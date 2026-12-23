"""Actual canonical normalized A13 bytes and real private worker file fixtures."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json,os,unittest
from internal.runtime.worker_authority import PrivateDraftStore,_reviewed
from internal.skills.role_execution import ExecutionKey,REVIEWED_MANIFEST,_json
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.model_output import OutputPolicy,Usage,normalize_reply
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.runtime.a13_projection_repository import project_customer_a13
from internal.runtime.a13_draft_projection import (PrivateProjectionBinding,DraftUnavailable,
    project_normalized_a13,read_exact_private_draft,SKILL,SKILL_SHA,ENVELOPE_SHA)

class ProjectionTests(unittest.TestCase):
    def setUp(self):
        manifest,content=_reviewed()
        loader=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True)
        contract=loader.load('A13',SKILL,'w10-v1',SKILL_SHA)
        self.assertEqual(contract.envelope.digest,ENVELOPE_SHA)
        refs=tuple(ArtifactInput('fixture-'+str(i),'TenantA',kind,str(i)*64,prov,None,True)
          for i,(kind,prov) in enumerate((('authorized_aggregate_marketing_results','AUTHORIZED_AGGREGATE'),
          ('metric_definitions','VERIFIED_JOB_INPUT'),('matching_currency_period','VERIFIED_JOB_INPUT')),1))
        job=RoleJob('TenantA',refs,(),'worker')
        policy=OutputPolicy(contract,frozenset(r.id for r in refs),frozenset(r.digest for r in refs),frozenset(),frozenset({'gpt-primary'}),job)
        reply={'result_schema_version':1,'status':'DRAFT','evidence_ids':[r.id for r in refs],
               'proposed_actions':[{'action':'draft_attribution_evidence','artifact_hash':refs[0].digest},{'action':'read_authorized_aggregate','artifact_hash':None}],
               'artifact_hashes':[refs[0].digest],'confidence':0.75,'blockers':[],'next_task_proposals':[]}
        self.usage=Usage(123,44,55)
        self.normalized=normalize_reply(_json(reply),policy,route='gpt-primary',usage=self.usage)
        self.raw=_json(self.normalized)
        self.binding=PrivateProjectionBinding(ExecutionKey('TenantA','Customer','job','worker',1),sha256(self.raw).hexdigest(),self.usage)
    def test_actual_normalizer_projection(self):
        p=project_normalized_a13(self.raw,self.binding)
        self.assertEqual(p,{'kind':'A13_ANALYSIS_DRAFT','source':'OPENAI_GPT','actionCodes':['draft_attribution_evidence','read_authorized_aggregate'],'modelConfidence':0.75,'evidenceCount':3})
        self.assertNotIn('fixture-1',json.dumps(p));self.assertNotIn(self.binding.output_sha256,json.dumps(p))
    def test_mismatches_even_when_input_hash_recomputed(self):
        variants=[{'role':'GM'},{'skill_sha256':'f'*64},{'route':'gpt-fallback'},{'status':'BLOCKED'},
          {'evidence_ids':['a','a','b']},{'confidence':True},{'confidence':1.1},{'proposed_actions':[{'action':'publish','artifact_hash':None}]},
          {'usage':{'input_tokens':123,'output_tokens':44,'cost_microusd':56}},{'next_task_proposals':['x']},
          {'secret':'never-display'},{'artifact_hashes':['x']},{'proposed_actions':[{'action':'read_authorized_aggregate','artifact_hash':'f'*64}]}]
        for change in variants:
            raw=_json({**self.normalized,**change});b=replace(self.binding,output_sha256=sha256(raw).hexdigest())
            with self.subTest(change=next(iter(change))):
                with self.assertRaises(DraftUnavailable):project_normalized_a13(raw,b)
    def test_raw_hash_and_duplicate_noncanonical_denials(self):
        with self.assertRaises(DraftUnavailable):project_normalized_a13(self.raw+b' ',self.binding)
        for raw in (self.raw+b' ',self.raw[:-1]+b',"role":"A13"}',b'null'):
            with self.assertRaises(DraftUnavailable):project_normalized_a13(raw,replace(self.binding,output_sha256=sha256(raw).hexdigest()))
    def test_customer_projection_no_identifiers_or_final_strategy(self):
        value={**project_normalized_a13(self.raw,self.binding),'reviewState':'REVIEW_PENDING','finalStrategy':False}
        self.assertEqual(project_customer_a13(value),value)
        for change in ({'finalStrategy':True},{'source':'unknown'},{'reviewState':'PASS'},
                       {'actionCodes':['publish']},{'evidenceCount':True},{'modelConfidence':False},
                       {'rawReply':'not allowed'},{'jobId':'not allowed'}):
            with self.subTest(key=next(iter(change))):self.assertIsNone(project_customer_a13({**value,**change}))
    def test_actual_private_store_exact_file_and_foreign_key(self):
        with TemporaryDirectory() as d:
            store=PrivateDraftStore(d)
            try:
                self.assertTrue(store.put(self.binding.key,self.binding.output_sha256,self.raw))
                self.assertEqual(read_exact_private_draft(d,self.binding),self.raw)
                with self.assertRaises(DraftUnavailable):read_exact_private_draft(d,replace(self.binding,key=replace(self.binding.key,tenant='TenantB')))
                name=store._name(self.binding.key,self.binding.output_sha256);p=Path(d)/name
                p.chmod(0o644)
                with self.assertRaises(DraftUnavailable):read_exact_private_draft(d,self.binding)
                p.chmod(0o600);p.write_bytes(self.raw+b'x')
                with self.assertRaises(DraftUnavailable):read_exact_private_draft(d,self.binding)
                p.unlink();(Path(d)/'other').write_bytes(self.raw);p.symlink_to(Path(d)/'other')
                with self.assertRaises(DraftUnavailable):read_exact_private_draft(d,self.binding)
            finally:store.close()
if __name__=='__main__':unittest.main()
