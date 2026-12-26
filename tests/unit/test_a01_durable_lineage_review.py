"""Pure diagnostic compatibility; no real DB or row/receipt construction."""
from dataclasses import replace
from hashlib import sha256
import unittest
from internal.runtime.a01_durable_lineage_review import *
H=lambda s:sha256(s.encode()).hexdigest()
class Checks(unittest.TestCase):
    def setUp(self):
        # These are fictional immutable observation DTOs, not canonical rows.
        self.c=A01ReadProjection("tenant","subject","request","job","worker",1,"attempt","PRESEND","RUNNING",
            H("launch"),H("plan"),H("request"),H("payload"),"HELD",1,10000,120)
        self.d=ProductDecisionProjection("tenant","subject","request",H("intent"),H("nonce"),"reviewer",H("policy"),H("identity"),H("action"),115,110)
        self.b=BrokerBindingProjection("tenant","subject","job","A01","customer_strategy_transport_broker","broker",2)
        self.r=BrokerRequestProjection("tenant","subject","job",2,"broker","A01",H("challenge"),H("launch"),H("plan"),H("request"),H("payload"),"attempt",109)
        self.o=ConsumedProjection("tenant","subject","job",2,H("challenge"),"attempt")
        self.u=UnknownProjection("tenant","subject","job",2,H("challenge"))
    def inspect(self,**kw):
        args=dict(review_enabled=True,current=self.c,now=100,dispatch_seen=False,usage_seen=False,disabled_seen=False);args.update(kw)
        result=compare_durable_lineage(**args)
        self.assertFalse(any((result.production_authorized,result.execution_authorized,result.metadata_authorized,result.retry_authorized)))
        return result.state
    def test_default_off(self):
        self.assertEqual(compare_durable_lineage(current=self.c).state,"HOLD_COMPATIBILITY_REVIEW_DISABLED")
    def test_no_receipt_no_epoch(self):
        self.assertEqual(self.inspect(),"HOLD_NO_PRODUCT_RECEIPT")
        self.assertEqual(self.inspect(decision=self.d),"HOLD_NO_BROKER_EPOCH")
    def test_wrong_current_budget_or_visibility(self):
        self.assertEqual(self.inspect(current=replace(self.c,reserved_microusd=10001)),"HOLD_CURRENT_OR_BUDGET_CHANGED")
        self.assertEqual(self.inspect(dispatch_seen=None),"HOLD_VISIBILITY_OR_REVOKE_UNVERIFIED")
    def test_wrong_scope_decision_or_binding(self):
        self.assertEqual(self.inspect(decision=replace(self.d,subject="other")),"HOLD_PRODUCT_RECEIPT_MISMATCH")
        self.assertEqual(self.inspect(decision=self.d,binding=replace(self.b,job_id="other")),"HOLD_BROKER_BINDING_MISMATCH")
    def test_metadata_bound_not_send_authority(self):
        self.assertEqual(self.inspect(decision=self.d,binding=self.b),"HOLD_BOUND_METADATA_NOT_SEND_AUTHORITY")
        self.assertEqual(self.inspect(decision=self.d,binding=self.b,request=self.r),"HOLD_REQUEST_METADATA_NOT_SEND_AUTHORITY")
    def test_exact_consumed_still_not_send(self):
        self.assertEqual(self.inspect(decision=self.d,binding=self.b,request=self.r,consumed=self.o),"HOLD_CONSUMED_METADATA_NOT_SEND_AUTHORITY")
        r=compare_durable_lineage(review_enabled=True,current=self.c,decision=self.d,binding=self.b,request=self.r,consumed=self.o,now=100,dispatch_seen=False,usage_seen=False,disabled_seen=False)
        self.assertTrue(r.observed_shape_matches);self.assertFalse(r.execution_authorized)
        self.assertEqual(self.inspect(decision=self.d,binding=self.b,request=self.r,consumed=replace(self.o,epoch=3)),"HOLD_LINEAGE_MISMATCH")
    def test_unknown_terminal_no_retry(self):
        self.assertEqual(self.inspect(decision=self.d,binding=self.b,request=self.r,consumed=self.o,unknown=self.u),"HOLD_UNKNOWN_TERMINAL")
        self.assertEqual(self.inspect(current=replace(self.c,attempt_state="UNKNOWN_EXTERNAL")),"HOLD_UNKNOWN_TERMINAL")
    def test_history_never_new_authority(self):
        self.assertEqual(self.inspect(dispatch_seen=True),"HOLD_PROVIDER_HISTORY_PRESENT")
        self.assertEqual(self.inspect(usage_seen=True),"HOLD_PROVIDER_HISTORY_PRESENT")
    def test_stale_request_or_scope_denied(self):
        self.assertEqual(self.inspect(decision=self.d,binding=self.b,request=replace(self.r,expires_at=99)),"HOLD_EXPIRED_REQUEST")
        self.assertEqual(self.inspect(decision=self.d,binding=self.b,request=replace(self.r,payload_sha=H("different"))),"HOLD_BROKER_REQUEST_MISMATCH")
if __name__=="__main__":unittest.main(verbosity=2)
