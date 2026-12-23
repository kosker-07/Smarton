import json,os,tempfile,time,unittest
from pathlib import Path
from internal.runtime.gm_final_review_launch import (
    Hold,PHASES,read_plan,projection_descriptor,persist_handoff,manifest_doc,final_doc,canonical,main,h,
    SOURCE,WRITER,STRICT,spec,PROJECT_SIG,read_accept_intent,persist_accept_intent,
)
class ReviewLaunchTests(unittest.TestCase):
    def plan(self,process='GM_FINAL_ACCEPT',**changes):
        v={'process':process,'tenant':'Owner','subject':'customer','producer':'producer','evidenceActor':'tester','reviewer':'reviewer','database':'smarton_db','job':'gm-job','generation':1,'draftSHA256':'a'*64,'sourceManifestSHA256':'b'*64,'expiresAt':int(time.time())+120}
        v.update(changes);return v
    def read(self,v):return read_plan(canonical(v),'b'*64)
    def test_roles_are_phase_specific(self):
        self.assertEqual(PHASES,{'GM_FINAL_EVIDENCE':(SOURCE,'artifact_evidence_writer'),'GM_FINAL_PASS':(SOURCE,'artifact_reviewer','artifact_reader'),'GM_FINAL_ACCEPT':(WRITER,'artifact_reviewer','artifact_reader'),'GM_FINAL_CURRENT':(WRITER,)})
        self.assertTrue(all(not any('provider' in r or 'draft_writer' in r or r=='artifact_writer' for r in roles) for roles in PHASES.values()))
    def test_same_exact_projector_descriptor(self):
        v=self.plan();p=self.read(v);out=projection_descriptor(p)
        self.assertEqual(out,{k:v[k] for k in ('tenant','subject','producer','reviewer','database','job','generation','draftSHA256','sourceManifestSHA256','expiresAt')}|{'process':'GM_CUSTOMER_DRAFT_PROJECTOR'})
        for phase in ('GM_FINAL_EVIDENCE','GM_FINAL_PASS','GM_FINAL_CURRENT'):
            with self.assertRaises(Hold):projection_descriptor(self.read(self.plan(phase)))
    def test_expired_wrong_actors_unknown_and_invalid_plan_denied(self):
        for change in ({'expiresAt':int(time.time())-1},{'expiresAt':int(time.time())+301},{'reviewer':'producer'},{'evidenceActor':'customer'},{'generation':3},{'draftSHA256':'bad'},{'sourceManifestSHA256':'c'*64},{'process':'GM_WORKER'},{'extra':1}):
            with self.subTest(change=change),self.assertRaises((Hold,ValueError)):self.read(self.plan(**change))
    def test_duplicate_json_denied(self):
        with self.assertRaises(Hold):read_plan(b'{"process":"GM_FINAL_ACCEPT","process":"GM_FINAL_CURRENT"}','b'*64)
    def test_exact_manifest_and_no_self_approval(self):
        v={'format':1,'canonicalParent':'024_a13_ga4_source_lineage','roles':{SOURCE:STRICT[SOURCE],WRITER:STRICT[WRITER],'gm_customer_draft_writer':spec((PROJECT_SIG,),True)},'state':'REVIEW_ONLY_PENDING_FINAL','pendingGates':['independent']}
        raw=canonical(v);self.assertEqual(manifest_doc(raw,h(raw)),v)
        with self.assertRaises(Hold):final_doc(v)
        with self.assertRaises(Hold):manifest_doc(raw,'0'*64)
        self.assertEqual(main(),78)
    def test_private_spool_atomic_idempotent_and_conflict(self):
        d=projection_descriptor(self.read(self.plan()))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);os.chmod(p,0o700)
            persist_handoff(p,d);a=(p/'handoff.json').read_bytes()
            persist_handoff(p,d);self.assertEqual((p/'handoff.json').read_bytes(),a)
            self.assertEqual((p/'handoff.json').stat().st_mode&0o777,0o600)
            with self.assertRaises(Hold):persist_handoff(p,{**d,'draftSHA256':'d'*64})
            self.assertEqual((p/'handoff.json').read_bytes(),a)
    def test_pending_partial_recovery_and_symlink_denial(self):
        d=projection_descriptor(self.read(self.plan()))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);os.chmod(p,0o700)
            f=p/'.handoff.pending';f.write_bytes(b'partial');os.chmod(f,0o600)
            persist_handoff(p,d);self.assertEqual((p/'handoff.json').read_bytes(),canonical(d))
            (p/'handoff.json').unlink();(p/'handoff.json').symlink_to('/dev/null')
            with self.assertRaises(Hold):persist_handoff(p,d)
    def test_durable_intent_exact_and_conflict(self):
        d=projection_descriptor(self.read(self.plan()))
        intent={'descriptor':d,'proofSHA256':'c'*64,'verdictSHA256':'d'*64}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);os.chmod(p,0o700)
            with self.assertRaises(Hold):read_accept_intent(p)
            persist_accept_intent(p,intent)
            self.assertEqual(read_accept_intent(p),intent)
            self.assertFalse((p/'handoff.json').exists())
            persist_accept_intent(p,intent)
            with self.assertRaises(Hold):persist_accept_intent(p,{**intent,'proofSHA256':'e'*64})
            persist_handoff(p,d)
            self.assertEqual(read_accept_intent(p),intent)
            (p/'accept.intent').write_bytes(canonical(intent)+b' ')
            with self.assertRaises(Hold):read_accept_intent(p)
    def test_intent_partial_crash_before_commit_recovery(self):
        d=projection_descriptor(self.read(self.plan()))
        intent={'descriptor':d,'proofSHA256':'c'*64,'verdictSHA256':'d'*64}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);os.chmod(p,0o700)
            f=p/'.intent.pending';f.write_bytes(b'partial');os.chmod(f,0o600)
            persist_accept_intent(p,intent)
            self.assertEqual(read_accept_intent(p),intent)
            self.assertFalse((p/'handoff.json').exists())
if __name__=='__main__':unittest.main()
