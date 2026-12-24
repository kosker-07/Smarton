"""Source-only validations. Actual role/DB/container tested separately."""
import json,time,unittest
from internal.runtime.gm_projector_launch import (
    Plan, Hold, read_plan, manifest_doc, final_doc, h, main, SPEC, ROLE
)
from internal.runtime.gm_approved_draft_projector import GMApprovedDraftProjector
from internal.skills.role_execution import ExecutionKey
class TestProjectorPlan(unittest.TestCase):
    def plan(self,**changes):
        d={'process':'GM_CUSTOMER_DRAFT_PROJECTOR','tenant':'Fixture','subject':'Owner','producer':'gm-worker','reviewer':'gm-reviewer','database':'smarton_fixture','job':'fixture-job','generation':1,'draftSHA256':'a'*64,'sourceManifestSHA256':'b'*64,'expiresAt':int(time.time())+90}
        d.update(changes);return json.dumps(d).encode()
    def test_valid_plan_exact(self):
        p=read_plan(self.plan(),'b'*64);self.assertIsInstance(p,Plan);self.assertEqual(p.key.worker_actor,'gm-worker')
    def test_reject_scope_or_type_changes(self):
        for x in [{'process':'other'},{'reviewer':'gm-worker'},{'producer':'Owner'},{'reviewer':'Owner'},{'generation':True},{'generation':3},{'expiresAt':0},{'expiresAt':int(time.time())+600},{'sourceManifestSHA256':'c'*64},{'draftSHA256':'invalid'},{'database':'../../bad'},{'unexpected':1}]:
            with self.subTest(x=x),self.assertRaises((Hold,TypeError,ValueError)):read_plan(self.plan(**x),'b'*64)
    def test_duplicate_key_rejected(self):
        with self.assertRaises(Hold):read_plan(self.plan()[:-1]+b',"process":"GM_CUSTOMER_DRAFT_PROJECTOR"}','b'*64)
    def test_review_manifest_not_final(self):
        data={'format':1,'canonicalParent':'024_a13_ga4_source_lineage','roles':{ROLE:SPEC},'state':'REVIEW_ONLY_PENDING_FINAL','pendingGates':['fixture']}
        b=json.dumps(data).encode();self.assertEqual(manifest_doc(b,h(b)),data)
        with self.assertRaises(Hold):final_doc(data)
        with self.assertRaises(Hold):manifest_doc(b,'a'*64)
    def test_main_holds_without_exact_release(self):
        self.assertEqual(main(),78)
    def test_invalid_ticket_no_resolver_or_db(self):
        calls=[]
        p=GMApprovedDraftProjector(lambda:calls.append('db'),expected_database='smarton_fixture',private_resolver=lambda *_:calls.append('private'))
        k=ExecutionKey('Fixture','Owner','fixture-job','gm-worker',1)
        for ticket in (None,False,0,int(time.time())+600):
            self.assertFalse(p.project(k,'a'*64,'gm-reviewer',ticket_expires=ticket))
        self.assertEqual(calls,[])
    def test_wrong_bytes_no_db(self):
        calls=[]
        p=GMApprovedDraftProjector(lambda:calls.append('db'),expected_database='smarton_fixture',private_resolver=lambda *_:b'{}')
        self.assertFalse(p.project(ExecutionKey('Fixture','Owner','fixture-job','gm-worker',1),'a'*64,'gm-reviewer',ticket_expires=int(time.time())+90));self.assertEqual(calls,[])
if __name__=='__main__':unittest.main()
