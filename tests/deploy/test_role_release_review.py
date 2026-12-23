import unittest,json,tempfile
from pathlib import Path
from internal.db.role_release_review import *

class Tests(unittest.TestCase):
    def plan(self,root):
        sql=b'-- review only\nBEGIN;\nSELECT 1;\nCOMMIT;\n'
        name='025_example.proposal.sql';(root/name).write_bytes(sql)
        obj={'format':1,'state':'REVIEW_ONLY_PENDING_FINAL','canonicalParent':'024_a13_ga4_source_lineage',
             'canonicalA13HelperPin':'8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531',
             'sources':[{'file':name,'sha256':digest(sql),'commit':'a'*40}],
             'roles':{'example_reader':{'functions':['snapshot_v1.read_example(text)'],'zeroParameterLogging':False,'tablePrivilegeException':False}},
             'pendingGates':['044'],'expectedCatalogSHA256':None,'expectedEffectiveACLSHA256':None,'approvedReleaseCommit':None}
        return obj
    def load(self,root,obj,final=False):
        p=root/'manifest.json';p.write_bytes(canonical(obj))
        return load_review_plan(p,root,expected_manifest_sha=digest(p.read_bytes()),require_final=final)
    def test_review_compiles_no_adoption(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=self.load(root,self.plan(root))
            self.assertEqual(len(p.source_bodies),1)
            self.assertNotIn('BEGIN;',p.source_bodies[0][2])
            self.assertNotIn('COMMIT;',p.source_bodies[0][2])
            self.assertRaisesRegex(ReleaseBlocked,'not_final_approved',verify_final_catalog,None,p)
    def test_final_gates(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);obj=self.plan(root)
            with self.assertRaisesRegex(ReleaseBlocked,'not_final_approved'):self.load(root,obj,True)
            obj.update(state='INDEPENDENTLY_REVIEWED_FINAL',pendingGates=[],expectedCatalogSHA256='b'*64,expectedEffectiveACLSHA256='c'*64,approvedReleaseCommit='d'*40)
            with self.assertRaisesRegex(ReleaseBlocked,'missing_044'):self.load(root,obj,True)
    def test_pin_and_path(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);obj=self.plan(root);(root/obj['sources'][0]['file']).write_text('altered')
            with self.assertRaisesRegex(ReleaseBlocked,'source_pin'):self.load(root,obj)
            obj['sources'][0]['file']='../025_example.proposal.sql'
            with self.assertRaisesRegex(ReleaseBlocked,'source_identity'):self.load(root,obj)
    def test_manifest_pin_and_duplicate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);obj=self.plan(root);p=root/'manifest.json';p.write_bytes(canonical(obj))
            with self.assertRaisesRegex(ReleaseBlocked,'manifest_pin'):load_review_plan(p,root,expected_manifest_sha='f'*64)
            raw=b'{"format":1,"format":1}';p.write_bytes(raw)
            with self.assertRaisesRegex(ReleaseBlocked,'duplicate_manifest_key'):load_review_plan(p,root,expected_manifest_sha=digest(raw))
    def test_mutable_plan_and_role_exception(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);obj=self.plan(root);p=self.load(root,obj);p.document['state']='INDEPENDENTLY_REVIEWED_FINAL'
            with self.assertRaisesRegex(ReleaseBlocked,'mutable_plan_drift'):verify_final_catalog(None,p)
            obj['roles']['example_reader']['tablePrivilegeException']=True
            with self.assertRaisesRegex(ReleaseBlocked,'table_exception'):self.load(root,obj)
    def test_invalid_transaction_wrapper(self):
        with self.assertRaisesRegex(ReleaseBlocked,'source_wrapper'):source_body(b'BEGIN;\nSELECT 1;\nCOMMIT;\nCOMMIT;\n')
        with self.assertRaisesRegex(ReleaseBlocked,'source_commit_position'):source_body(b'BEGIN;\nCOMMIT;\nSELECT 1;\n')

if __name__=='__main__':unittest.main()
