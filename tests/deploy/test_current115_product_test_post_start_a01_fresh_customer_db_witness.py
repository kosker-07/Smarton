"""Fresh customer root witness source/metadata tests; no actual database."""
import copy,inspect,time,unittest
from dataclasses import replace
from hashlib import sha256
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01 as p
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_app as a
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_db_witness as m
from internal.auth.oidc_challenge import _digest as challenge_digest
from test_current115_product_test_canonical_customer_source import fixture

class Witness(unittest.TestCase):
    def setUp(self):
        _,_,self.binding,_,_=fixture();self.now=int(time.time())
        self.us=self.now*1_000_000;self.deadline=self.us+90_000_000
        b=self.binding.record();k=b["request_key"];actor=b["actors"]
        rows=dict(run=[actor["operator_actor"],1,240,self.us-30_000_000,self.deadline],
            jobs=[],request_until=self.deadline+1_000_000,grant=[True,self.deadline],policy=[1,240,actor["owner_actor"],self.deadline],
            limit=[1,1,1,actor["owner_actor"],self.deadline],principals=[["POLICY",actor["owner_actor"],True],["START",actor["operator_actor"],True]],
            actors=p.actor_rows(self.binding),counts=[1,1,5,5,0,0,0,0,0,0,0,0,0])
        for stage in p.STAGES:
            pred={"A02":"A01","A14":"A13"}.get(stage)
            rows["jobs"].append([stage,p.job_key(k,stage),"PLANNED",0,0,None,None,None,True,self.deadline,p.job_key(k,pred) if pred else None])
        self.phase=p.verify_phase1(rows,binding=self.binding,now=self.now,expected_deadline_us=self.deadline)
        challenge=tuple(ch*64 for ch in "1234")+(challenge_digest("provider","product-test-customer-"+("7"*64)[:32]).hex(),)
        self.callback=a.FreshCustomerCallbackMetadata(self.binding.digest,self.phase.commitment,"6"*64,"7"*64,"8"*64,"9"*64,"a"*64,challenge,self.now+45)
        self.rows=dict(phase1=rows,db_now_us=self.us,root=["smarton_admin","smarton_admin","smarton",True,True],
            session=[self.callback.session_digest_sha,b["tenant"],actor["customer_subject"],self.us-3_000_000,self.us+51_123_456,True,True,True,True],
            active_count=1,challenge=[*challenge,self.us-10_000_000,self.us+30_000_000,self.us-6_000_000,self.us-4_000_000,True,True],
            recovery=["OPEN",True,0,0],closed=[0,0,0,0])
    def verify(self,rows=None,**kw):
        return m.verify_session_observation(self.rows if rows is None else rows,**(dict(binding=self.binding,phase1=self.phase,
            callback=self.callback,expected_callback=self.callback,fresh_not_before_us=self.us-12_000_000,observed_now_us=self.us+100_000)|kw))
    def test_single_fixed_read_only_query_archived_hash_only(self):
        q=m.customer_session_query(binding=self.binding,phase1=self.phase,callback=self.callback,expected_callback=self.callback)
        self.assertEqual(m.SESSION_SQL.count("%s"),12);self.assertNotIn("%s",q)
        for fixed in ("WITH phase1(rows) AS (WITH scope","snapshot_v1.customer_session","snapshot_v1.oidc_challenge",
                      "encode(sha256(c.token_digest),'hex')","q.redeemed_at","q.invalidated_at IS NULL",
                      "statement_timestamp()","transaction_read_only","snapshot_v1.recovery_control"):
            self.assertIn(fixed,q)
        for bad in ("encode(c.token_digest","INSERT INTO","ALTER ROLE","GRANT CONNECT","FOR UPDATE","UPDATE snapshot_v1."):
            self.assertNotIn(bad,q)
        with self.assertRaises(ValueError):m.customer_session_query(binding=self.binding,phase1=self.phase,callback=self.callback,expected_callback=replace(self.callback,nonce_sha="b"*64))
    def test_actual_expiry_separate_from_usable_cap_and_no_local_ttl(self):
        result=self.verify()
        self.assertFalse(result.execution_authorized or result.witness.execution_authorized)
        self.assertEqual(result.actual_db_expires_us,self.rows["session"][4])
        self.assertEqual(result.witness.expires_at,self.now+45)
        r=copy.deepcopy(self.rows);r["session"][4]=self.us+20_999_999
        shorter=self.verify(r)
        self.assertEqual(shorter.actual_db_expires_us,self.us+20_999_999)
        self.assertEqual(shorter.witness.expires_at,self.now+20)
        self.assertNotEqual(shorter.witness.commitment,result.witness.commitment)
    def test_revoke_mfa_identity_nonce_time_recovery_and_phase_drift_hold(self):
        for key,index,bad in (("session",0,"b"*64),("session",1,"wrong"),("session",5,False),("session",6,False),
            ("session",7,False),("session",8,False),("session",4,self.us),("challenge",1,"f"*64),("challenge",8,None),
            ("challenge",9,False),("challenge",10,False),("challenge",5,self.us-13_000_000),("challenge",8,self.us-2_000_000),
            ("root",3,False),("recovery",0,"QUARANTINED"),("closed",0,1)):
            r=copy.deepcopy(self.rows);r[key][index]=bad
            with self.subTest(key=key,index=index,bad=bad),self.assertRaises(ValueError):self.verify(r)
        for key,bad in (("active_count",2),("db_now_us",self.us+6_000_000)):
            r=copy.deepcopy(self.rows);r[key]=bad
            with self.subTest(key=key),self.assertRaises(ValueError):self.verify(r)
        r=copy.deepcopy(self.rows);r["phase1"]["counts"][9]=1
        with self.assertRaises(ValueError):self.verify(r)
        with self.assertRaises(ValueError):self.verify(expected_callback=replace(self.callback,session_digest_sha="b"*64))
        with self.assertRaises(ValueError):self.verify(fresh_not_before_us=self.us-9_000_000)
    def test_callback_domain_digests_and_no_operational_read(self):
        nonce="a"*43
        self.assertNotEqual(challenge_digest("nonce",nonce).hex(),sha256(nonce.encode("ascii")).hexdigest())
        src=inspect.getsource(a.PostStartFreshCustomerApp.handle)
        for label in ("state","nonce","browser","provider"):
            self.assertIn('challenge_digest("'+label+'"',src)
        self.assertIn("pkce.hex()",src)
        src=inspect.getsource(a.PostStartFreshCustomerApp.protected_callback_metadata)
        self.assertIn("sha256(self._issued_digest).hexdigest()",src)
        self.assertNotIn("return self._issued_digest",src)
        with self.assertRaises(ValueError):object.__new__(a.PostStartFreshCustomerApp).protected_callback_metadata()
        with patch.object(m,"read_only") as read,patch.object(m,"verify_runtime_live") as runtime:
            with self.assertRaises(ValueError):m.observe_fresh_customer_session(binding=None,phase1=None,callback=None,expected_callback=None,
                scratch=None,token=None,customer_container=None,fresh_not_before_us=None)
            read.assert_not_called();runtime.assert_not_called()
if __name__=="__main__":unittest.main(verbosity=2)
