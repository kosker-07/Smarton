"""Pure scope guards, no connection or secret file access."""
from dataclasses import asdict,replace
from hashlib import sha256
import time,unittest
from internal.runtime.provider_broker_process_proposal import ProviderPeerBinding,_wire
from internal.runtime.provider_broker_canonical_admission_review import (
    PURPOSE,REVIEW_DB,REVIEW_HOST,REVIEW_PORT,ROLE,CANONICAL_ROLE,
    Blocked,CanonicalAdmissionReview,load_databases,plan,validate_review_dsns,
)

class ReviewScope(unittest.TestCase):
    def setUp(self):
        h='a'*64
        self.b=ProviderPeerBinding(42041,11,1,42042,12,1,'fixture-tenant','fixture-subject','fixture-worker','fixture-job',1,h,1,h,h,h,int(time.time())+60)
        self.plan=dict(purpose=PURPOSE,database=REVIEW_DB,binding_sha256=sha256(_wire(asdict(self.b))).hexdigest(),plan_sha256=h)
        self.a=dict(host=REVIEW_HOST,port=REVIEW_PORT,dbname=REVIEW_DB,user=ROLE,password='fictional-1')
        self.c=dict(host=REVIEW_HOST,port=REVIEW_PORT,dbname=REVIEW_DB,user=CANONICAL_ROLE,password='fictional-2')
    def test_local_fixture_plan(self):
        self.assertEqual(plan(_wire(self.plan),self.b),(REVIEW_DB,'a'*64))
    def test_nonfixture_database_denied_before_mount(self):
        with self.assertRaises(Blocked):plan(_wire({**self.plan,'database':'production'}),self.b)
        with self.assertRaises(Blocked):load_databases('production',42042)
    def test_exact_fixture_endpoints(self):
        self.assertEqual(validate_review_dsns(self.a,self.c),(self.a,self.c))
    def test_nonliteral_host_or_wrong_port_denied(self):
        for bad in (dict(host='smarton-db.railway.internal'),dict(host='localhost'),dict(host='127.0.0.2'),dict(port='5432'),dict(dbname='production')):
            with self.subTest(bad=bad):
                with self.assertRaises(Blocked):validate_review_dsns({**self.a,**bad},self.c)
                with self.assertRaises(Blocked):validate_review_dsns(self.a,{**self.c,**bad})
    def test_wrong_principal_and_reused_password_denied(self):
        with self.assertRaises(Blocked):validate_review_dsns({**self.a,'user':CANONICAL_ROLE},self.c)
        with self.assertRaises(Blocked):validate_review_dsns(self.a,{**self.c,'password':self.a['password']})
    def test_root_binding_digest_cannot_be_substituted(self):
        with self.assertRaises(Exception):plan(_wire(self.plan),replace(self.b,job_id='another-job'))
    def test_class_nonfixture_database_rejected(self):
        with self.assertRaises(Blocked):CanonicalAdmissionReview(lambda:None,lambda:None,'production',self.b,'a'*64,lambda:True)
if __name__=='__main__':unittest.main()
