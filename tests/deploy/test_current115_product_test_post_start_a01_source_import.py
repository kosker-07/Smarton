"""Synthetic source unit test only, no DB, network or actual source approval."""
import unittest
from dataclasses import replace
from unittest.mock import Mock
from tests.deploy import current115_product_test_post_start_a01_source_import as m
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_envelope import ArtifactInput,RoleJob

class Cases(unittest.TestCase):
    def setup_case(self):
        docs=(m.PublicSnapshot(m.WEB,"https://www.iana.org/domains/reserved",90,"public_educational_content","public_web"),
              m.PublicSnapshot(m.ADS,"https://adstransparency.google.com/",91,"public_ad_observed","google_ads_transparency"))
        k=ExecutionKey("tenant","subject","job","worker",1)
        refs=tuple(ArtifactInput("a01-"+str(i)*32,k.tenant,d.kind,d.digest,"PUBLIC_EVIDENCE",None,True) for i,d in enumerate(docs,1))
        job=RoleJob(k.tenant,refs,(),k.worker_actor)
        db=Mock()
        s=m.A01SourcePlan(key=k,job=job,scope_id="scope",scope_generation=1,planned_connections=db,running_connections=db,expected_database="smarton",provider="openai")
        return docs,s,db
    def test_exact_two_role_arguments(self):
        docs,s,db=self.setup_case();rows=m._arguments(s,docs,110,100)
        self.assertEqual(len(rows),2)
        for (a,i),r,d in zip(rows,s.job.inputs,docs):
            self.assertEqual(a,("tenant","subject",r.id,"job","worker",1,"scope",1,s.job_sha,d.kind,d.digest,110,True))
            self.assertEqual(i,("tenant","subject",r.id,d.kind,d.source_url,d.captured_at_utc_epoch,d.observation,d.channel))
        self.assertFalse(db.mock_calls)
    def test_wrong_source_or_window_no_connection(self):
        docs,s,db=self.setup_case()
        for d,u,n in ((docs,100,100),((docs[0],docs[0]),110,100),((replace(docs[0],observation="public_offer_visible"),docs[1]),110,100),((replace(docs[0],captured_at_utc_epoch=111),docs[1]),110,100)):
            with self.assertRaises(Exception):m._arguments(s,d,u,n)
        self.assertFalse(db.mock_calls)
    def test_closed_before_panel_or_rpc(self):
        trap=Mock()
        with self.assertRaises(Exception):m.import_approved(panel=trap,binding=trap,phase1=trap,decision=trap,plan=trap,source=trap,documents=trap,signed_raw=trap)
        with self.assertRaises(Exception):m._fixed_call(trap,"approve",())
        self.assertFalse(trap.mock_calls)

    def test_mutated_job_or_digest_rejected(self):
        docs,s,db=self.setup_case()
        old=s.job_sha;s.job_sha="f"*64
        with self.assertRaises(Exception):m._arguments(s,docs,110,100)
        s.job_sha=old;s.job=replace(s.job,inputs=(s.job.inputs[0],s.job.inputs[0]))
        with self.assertRaises(Exception):m._arguments(s,docs,110,100)
        self.assertFalse(db.mock_calls)
    def test_exact_signed_source_policy_commitment(self):
        from types import SimpleNamespace
        docs,s,db=self.setup_case();rows=m._arguments(s,docs,110,100)
        raw=m.encode({"source_policy_sha":m._policy_sha("b","p",rows)})
        decision=SimpleNamespace(decision_sha=m.h(raw))
        m._match_signed_policy(raw,decision,"b","p",rows)
        for bad in ((rows[0],),(rows[1],rows[0])):
            with self.assertRaises(Exception):m._match_signed_policy(raw,decision,"b","p",bad)
        with self.assertRaises(Exception):m._match_signed_policy(raw,decision,"other","p",rows)
        self.assertFalse(db.mock_calls)
