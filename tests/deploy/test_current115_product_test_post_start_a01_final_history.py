"""Source-only final history protocol and separate origin fail-closed tests."""
import unittest
from types import SimpleNamespace
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_history as m
from tests.deploy import current115_product_test_phase2_public_history as public
from tests.deploy import current115_product_test_phase2_child_runtime_locator as runtime
from tests.deploy import current115_product_test_phase2_old_native_live_observer as native
from tests.deploy import current115_product_test_phase2_fresh_issuer_native_adapter as adapter
class Cases(unittest.TestCase):
    def test_fixed_stage_when_ack_and_real_lf(self):
        for i,(when,ack) in enumerate(zip(m.WHEN,m.ACK)):
            self.assertEqual(when[-1:],bytes([10]));self.assertEqual(ack[-1:],bytes([10]))
            self.assertEqual(m.exact_stage(i,when,ack),i)
            with self.assertRaises(ValueError):m.exact_stage(i,when+b"x",ack)
            with self.assertRaises(ValueError):m.exact_stage(i,when,m.ACK[(i+1)%len(m.ACK)])
    def test_final_mode_never_falls_through_old_gate(self):
        with patch.object(public,"gate") as old_public,patch.object(runtime,"gate") as old_runtime,patch.object(native,"gate") as old_native,patch.object(adapter,"gate") as old_adapter:
            for fn,args in ((public._capture_for,(Path("/tmp/none"),)),(runtime._observe_start_before_retirement,(3,None)),(runtime._observe_retired,(3,None)),(native.observe_old_native_live,(3,None)),(adapter._verify_db_issuer_config,(None,None,None,None,None,None))):
                with self.assertRaises(ValueError):fn(*args,_final=True)
            old_public.assert_not_called();old_runtime.assert_not_called();old_native.assert_not_called();old_adapter.assert_not_called()
    def test_end_witness_bracket_rejects_reviewer_customer_native_drift(self):
        from tests.deploy import current115_product_test_post_start_a01_final_customer_observer as customer
        from tests.deploy import current115_product_test_post_start_a01_final_expanded_native as expanded
        from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import FreshCustomerWitness
        origin=SimpleNamespace(fds=(3,4,5));context=SimpleNamespace(retired="retired",transport="transport",native_token="fresh")
        reviewer=object();w=FreshCustomerWitness("a"*64,"b"*64,"c"*64,"d"*64,130)
        first=customer.db.ObservedFreshCustomerSession(w,100000000,900000000,110000000)
        later=replace(first,actual_db_observed_us=120000000)
        with patch.object(m,"require_final_history_origin",return_value=origin),patch.object(m,"retained_live_context",return_value=context),patch.object(m.final,"observe_final_reviewer_session",return_value=reviewer) as rev,patch.object(customer,"observe_final_customer_session",return_value=later) as cust,patch.object(expanded,"observe_expanded_final_native",return_value=("transport","fresh")) as nat,patch.object(m.final,"_observe_transport_and_current",return_value=("retired","transport")):
            self.assertEqual(m._reobserve_end_witnesses(origin,context,reviewer,first),(reviewer,later))
            rev.assert_called_once_with(5,3,4);cust.assert_called_once_with(5,3,4);nat.assert_called_once_with(5)
            rev.return_value=object()
            with self.assertRaises(ValueError):m._reobserve_end_witnesses(origin,context,reviewer,first)
            rev.return_value=reviewer;cust.return_value=replace(later,actual_db_expires_us=901000000)
            with self.assertRaises(ValueError):m._reobserve_end_witnesses(origin,context,reviewer,first)
            cust.return_value=later;nat.return_value=("changed","fresh")
            with self.assertRaises(ValueError):m._reobserve_end_witnesses(origin,context,reviewer,first)
    def test_fixed_final_history_holds_before_origin_or_pipe_read(self):
        with patch.object(m.profile,"observe_final_intent") as intent,patch.object(m.os,"read") as rd,patch.object(m.os,"write") as wr:
            with self.assertRaises(ValueError):m.run_final_history(5,3,4)
            with self.assertRaises(ValueError):m.require_final_history_origin(0)
            with self.assertRaises(ValueError):m._exchange(0,False)
            with self.assertRaises(ValueError):m.observe_actual_resident_scope(5,3,4)
            intent.assert_not_called();rd.assert_not_called();wr.assert_not_called()
if __name__=="__main__":unittest.main()
