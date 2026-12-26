"""Source-only synthetic metadata tests; no accepted authority or PG execution."""
import copy,json,time,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_post_start_a01 as m
from test_current115_product_test_canonical_customer_source import fixture
class Cases(unittest.TestCase):
    def setUp(self):
        v,_,self.binding,_,_=fixture();self.now=int(time.time());self.deadline=(self.now+450)*1000000;self.k=v["request_key"];self.a=v["actors"]
        self.rows=dict(run=[self.a["operator_actor"],1,240,(self.now-50)*1000000,self.deadline],jobs=[],
                       request_until=self.deadline+1000000,grant=[True,self.deadline],policy=[1,240,self.a["owner_actor"],self.deadline+1000000],
                       limit=[1,1,1,self.a["owner_actor"],self.deadline],principals=[["POLICY",self.a["owner_actor"],True],["START",self.a["operator_actor"],True]],
                       actors=m.actor_rows(self.binding),counts=[1,1,5,5,0,0,0,0,0,0,0,0,0])
        for stage in m.STAGES:
            pred={"A02":"A01","A14":"A13"}.get(stage)
            self.rows["jobs"].append([stage,m.job_key(self.k,stage),"PLANNED",0,0,None,None,None,True,self.deadline,m.job_key(self.k,pred) if pred else None])
        self.phase=self.verify(self.rows);self.key=Ed25519PrivateKey.generate();self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.data=dict(purpose=m.PURPOSE,binding_sha=self.binding.digest,scratch_sha=v["scratch_identity_commitment_sha"],
                       phase1_commitment=self.phase.commitment,original_deadline_us=self.deadline,a01_job=self.phase.a01_job,generation=0,
                       owner_actor=self.a["owner_actor"],reviewer_actor=self.a["metadata_reviewer_actor"],operator_actor=self.a["operator_actor"],
                       independent_authorizer_actor="independent-fresh-authorizer",phase1_permit_sha="1"*64,retirement_sha="2"*64,
                       fresh_identity_sha="3"*64,fresh_customer_session_sha="5"*64,source_policy_sha="4"*64,public_sha=m.h(self.public),expires_at=self.now+90,owner_cap_micro=50000,roles=sorted(m.PHASE2_ROLES),
                       provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False,request_resubmission=False,start_authorized=False)
    def verify(self,rows,**kw):
        return m.verify_phase1(rows,**(dict(binding=self.binding,now=self.now,expected_deadline_us=self.deadline)|kw))
    def scope(self,data=None,**kw):
        raw=m.canonical(data or self.data)
        return m.verify_phase2(**(dict(raw=raw,signature=self.key.sign(m.DOMAIN+raw),public=self.public,
            expected_public_sha=m.h(self.public),expected_decision_sha=m.h(raw),binding=self.binding,phase1=self.phase,
            phase1_permit_sha="1"*64,retirement_sha="2"*64,fresh_identity_sha="3"*64,fresh_customer_session_sha="5"*64,
            fresh_identity_until=self.now+100,fresh_customer_session_until=self.now+100,source_policy_sha="4"*64,
            expected_authorizer="independent-fresh-authorizer",now=self.now,phase1_retired=True,decision_unused=True)|kw))
    def test_exact_five_planned_original_deadline_no_authority(self):
        self.assertFalse(self.phase.execution_authorized)
        self.assertEqual(self.verify(self.rows,expected_commitment=self.phase.commitment),self.phase)
        self.assertEqual(m.query_args(self.binding)[:3],(self.binding.record()["tenant"],self.a["customer_subject"],self.k))
        self.assertEqual(m.PHASE1_SQL.count("%s"),4)
        self.assertFalse(self.scope().execution_authorized)
        with self.assertRaises(ValueError):m.operational_gate()
    def test_original_history_and_current_policy_refused(self):
        cases=[("run",0,"other"),("run",4,self.deadline+1),("policy",0,2),("policy",3,self.now*1000000),
               ("limit",2,0),("grant",0,False),("counts",5,1),("counts",9,1),("counts",0,2)]
        for field,index,value in cases:
            r=copy.deepcopy(self.rows);r[field][index]=value
            with self.assertRaises(Exception):self.verify(r)
        for index,value in ((1,"wrong"),(2,"RUNNING"),(3,1),(4,1),(5,"producer"),(8,False),(9,self.deadline+1),(10,"wrong")):
            r=copy.deepcopy(self.rows);r["jobs"][0][index]=value
            with self.assertRaises(Exception):self.verify(r)
        r=copy.deepcopy(self.rows);r["actors"][0][2]=False
        with self.assertRaises(Exception):self.verify(r)
        with self.assertRaises(Exception):self.verify(self.rows,now=self.deadline//1000000)
        with self.assertRaises(Exception):self.verify(self.rows,expected_commitment="0"*64)
    def test_wrong_scope_or_extra_capabilities_denied(self):
        for field,value in (("purpose","old-start"),("binding_sha","0"*64),("scratch_sha","0"*64),("owner_actor","other"),
            ("reviewer_actor","other"),("operator_actor","other"),("a01_job",self.k),("generation",1),("original_deadline_us",self.deadline+1),
            ("source_policy_sha","0"*64),("phase1_permit_sha","0"*64),("retirement_sha","0"*64),("fresh_identity_sha","0"*64),("fresh_customer_session_sha","0"*64),
            ("owner_cap_micro",50001),("expires_at",self.now),("roles",sorted(m.PHASE2_ROLES|{"customer_strategy_starter"})),
            *[(f,True) for f in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","request_resubmission","start_authorized")]):
            with self.subTest(field=field):
                with self.assertRaises(Exception):self.scope(self.data|{field:value})
        for kw in (dict(phase1_retired=False),dict(decision_unused=False),dict(expected_decision_sha="1"*64),dict(expected_public_sha="0"*64),
                   dict(signature=b"x"*64),dict(expected_authorizer=self.a["owner_actor"])):
            with self.assertRaises(Exception):self.scope(**kw)
    def test_signed_expiry_and_separate_current_identity_commitments(self):
        metadata=self.scope()
        self.assertEqual((metadata.expires_at,metadata.fresh_identity_sha,metadata.fresh_customer_session_sha),
                         (self.now+90,"3"*64,"5"*64))
        self.assertFalse(metadata.execution_authorized)
        for kw in (dict(fresh_identity_until=self.now+89),dict(fresh_customer_session_until=self.now+89),
                   dict(fresh_customer_session_sha="3"*64)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.scope(**kw)
        with self.assertRaises(ValueError):self.scope(self.data|{"fresh_customer_session_sha":"3"*64},fresh_customer_session_sha="3"*64)
        old=dict(self.data);del old["fresh_customer_session_sha"]
        with self.assertRaises(ValueError):self.scope(old)
if __name__=="__main__":unittest.main(verbosity=2)
