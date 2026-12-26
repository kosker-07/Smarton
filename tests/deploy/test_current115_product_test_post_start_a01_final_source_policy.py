"""Synthetic signature/source pair checks with no network/DB/role."""
import unittest
from dataclasses import replace
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_post_start_a01_final_source_policy as m
from tests.deploy import test_current115_product_test_post_start_a01_fresh_customer_app as fixture

class Case(unittest.TestCase):
    def setUp(self):
        self.f=fixture.FreshCustomer();self.f.setUp()
        self.key=Ed25519PrivateKey.generate();self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.intent=m.FinalIntent("1"*64,"2"*64,self.f.now+70,"3"*64,m.digest(self.pub))
        b=self.f.binding.record();a=b["actors"];now=self.f.now
        docs=[dict(kind=m.WEB,source_url="https://www.iana.org/domains/reserved",captured_at_utc_epoch=now-1,observation="public_educational_content",channel="public_web"),dict(kind=m.ADS,source_url="https://adstransparency.google.com/",captured_at_utc_epoch=now-1,observation="public_ad_observed",channel="google_ads_transparency")]
        inputs=[dict(id="a01-"+str(i)*32,kind=d["kind"],digest=m.PublicSnapshot(**d).digest) for i,d in enumerate(docs,1)]
        self.v=dict(purpose=m.PURPOSE,binding_sha=self.f.binding.digest,phase1_commitment=self.f.phase.commitment,authorizer_actor=m.ACTOR,tenant=b["tenant"],subject=a["customer_subject"],job_id=self.f.phase.a01_job,worker_actor=a["worker_actor"],scope_id="synthetic-source-scope",scope_generation=1,provider="openai",issued_at=now-2,expires_at=now+40,inputs=inputs,handoffs=[],documents=docs,policy_sha="",fixture_only=True,execution_authorized=False,provider_authorized=False,production_authorized=False)
        refs=tuple(m.ArtifactInput(x["id"],b["tenant"],x["kind"],x["digest"],"PUBLIC_EVIDENCE",None,True) for x in inputs);key=m.ExecutionKey(b["tenant"],a["customer_subject"],self.f.phase.a01_job,a["worker_actor"],1);job=m.RoleJob(key.tenant,refs,(),key.worker_actor)
        plan=m.A01SourcePlan(key=key,job=job,scope_id=self.v["scope_id"],scope_generation=1,planned_connections=m._never_connect,running_connections=m._never_connect,expected_database="smarton")
        operations=m.source._arguments(plan,tuple(m.PublicSnapshot(**d) for d in docs),self.v["expires_at"],now)
        self.v["policy_sha"]=m.source._policy_sha(self.f.binding.digest,self.f.phase.commitment,operations)
    def verify(self,v=None,**kw):
        raw=m.canonical(self.v if v is None else v);sig=self.key.sign(m.DOMAIN+raw)
        return m.verify_signed_source_policy(raw,sig,self.pub,**(dict(binding=self.f.binding,phase1=self.f.phase,intent=self.intent,history=None,old_tls=None,until_cap=self.f.now+50,now=self.f.now)|kw))
    def test_exact_independent_signature_and_pair(self):
        with patch.object(m.host,"_host_signer_disjoint") as disjoint:
            x=self.verify();disjoint.assert_called_once_with(None,None,self.pub)
        self.assertEqual(x.policy_sha,self.v["policy_sha"]);self.assertEqual(len(x.receipt_digests),2);self.assertFalse(x.execution_authorized)
    def test_reject_pair_drift_pin_actor_expiry(self):
        with patch.object(m.host,"_host_signer_disjoint"):
            for change in (dict(policy_sha="a"*64),dict(provider="deepseek"),dict(authorizer_actor=self.v["worker_actor"]),dict(expires_at=self.f.now+51),dict(inputs=list(reversed(self.v["inputs"]))),dict(fixture_only=False)):
                with self.subTest(change=change),self.assertRaises(Exception):self.verify(self.v|change)
            with self.assertRaises(Exception):self.verify(intent=replace(self.intent,fresh_source_policy_public_sha="a"*64))
        with patch.object(m.host,"_host_signer_disjoint",side_effect=ValueError("old key")):
            with self.assertRaises(ValueError):self.verify()
    def test_actual_gate_before_file_access(self):
        with patch.object(m.os,"open") as op:
            with self.assertRaises(Exception):m.read_final_source_policy(work_fd=3,binding=None,phase1=None,intent=None,history=None,old_tls=None,until_cap=0)
            op.assert_not_called()
if __name__=="__main__":unittest.main()
