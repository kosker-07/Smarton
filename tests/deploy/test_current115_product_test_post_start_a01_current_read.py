"""Source-only synthetic currentness comparisons. No actual PG or custody."""
import copy,inspect,time,unittest
from dataclasses import replace
from unittest.mock import patch
from types import SimpleNamespace
from test_current115_product_test_canonical_customer_source import fixture
from tests.deploy import current115_product_test_post_start_a01 as phase
from tests.deploy import current115_product_test_post_start_a01_current_read as m

class Cases(unittest.TestCase):
    def setUp(self):
        v,_,self.binding,_,_=fixture()
        self.now=int(time.time());self.deadline=(self.now+450)*1000000
        a=v["actors"];k=v["request_key"]
        self.rows=dict(run=[a["operator_actor"],1,240,(self.now-50)*1000000,self.deadline],
            jobs=[],request_until=self.deadline+1000000,grant=[True,self.deadline],
            policy=[1,240,a["owner_actor"],self.deadline+1000000],limit=[1,1,1,a["owner_actor"],self.deadline],
            principals=[["POLICY",a["owner_actor"],True],["START",a["operator_actor"],True]],
            actors=phase.actor_rows(self.binding),counts=[1,1,5,5,0,0,0,0,0,0,0,0,0])
        for stage in phase.STAGES:
            predecessor={"A02":"A01","A14":"A13"}.get(stage)
            self.rows["jobs"].append([stage,phase.job_key(k,stage),"PLANNED",0,0,None,None,None,True,self.deadline,
                phase.job_key(k,predecessor) if predecessor else None])
        self.original=phase.verify_phase1(self.rows,binding=self.binding,now=self.now,expected_deadline_us=self.deadline)
    def test_exact_currentness_only_and_mandatory_historical(self):
        current=phase.verify_phase1(copy.deepcopy(self.rows),binding=self.binding,now=self.now,
            expected_deadline_us=self.deadline,expected_commitment=self.original.commitment)
        observed=m.same_current(original=self.original,first=current,second=current,binding=self.binding,now=self.now)
        self.assertEqual(observed.phase1,self.original);self.assertFalse(observed.execution_authorized)
        for bad in (None,replace(self.original,commitment="0"*64),replace(self.original,binding_sha="0"*64),
                    replace(self.original,a01_job="0"*48),replace(self.original,deadline_us=self.deadline+1),
                    replace(self.original,execution_authorized=True)):
            with self.assertRaises(ValueError):
                m.same_current(original=self.original,first=current,second=bad,binding=self.binding,now=self.now)
        with self.assertRaises(ValueError):
            m.same_current(original=None,first=current,second=current,binding=self.binding,now=self.now)
        with self.assertRaises(ValueError):
            m.same_current(original=self.original,first=current,second=current,binding=self.binding,now=self.deadline//1000000)
    def test_default_hold_before_any_actual_read(self):
        with patch.object(m,"_observe",side_effect=AssertionError("unexpected PG")),patch.object(m,"verify_runtime_live",side_effect=AssertionError("unexpected host")):
            with self.assertRaises(ValueError):
                m.repeat_current_phase1(s=None,binding=None,scratch=None,runtime=None,historical=None)
    def test_mocked_repeated_read_scope_and_old_custody_denied(self):
        # Mock-only inspection of the dormant control flow, no actual PG.
        s=SimpleNamespace(prefix="owned",token="fixture")
        args=dict(s=s,binding=self.binding,scratch={},runtime="owned-runtime",historical=self.original)
        with patch.object(m,"operational_gate"),patch.object(m.os.path,"lexists",return_value=False),patch.object(m,"verify_runtime_live",return_value=True) as live,patch.object(m,"_observe",return_value=self.original) as read:
            result=m.repeat_current_phase1(**args)
            self.assertFalse(result.execution_authorized);self.assertEqual(live.call_count,3)
            self.assertEqual(read.call_count,2)
            for call in read.call_args_list:
                self.assertIs(call.args[-1],self.original)
        with patch.object(m,"operational_gate"),patch.object(m.os.path,"lexists",side_effect=[False,True]),patch.object(m,"verify_runtime_live",return_value=True),patch.object(m,"_observe",return_value=self.original) as read:
            with self.assertRaises(ValueError):m.repeat_current_phase1(**args)
            self.assertEqual(read.call_count,1)
        with patch.object(m,"operational_gate"),patch.object(m.os.path,"lexists",return_value=False),patch.object(m,"verify_runtime_live",side_effect=[True,False]),patch.object(m,"_observe",return_value=self.original) as read:
            with self.assertRaises(ValueError):m.repeat_current_phase1(**args)
            self.assertEqual(read.call_count,1)
        with patch.object(m,"operational_gate"),patch.object(m.os.path,"lexists",return_value=False),patch.object(m,"verify_runtime_live",return_value=True),patch.object(m,"_observe",side_effect=[self.original,replace(self.original,commitment="0"*64)]):
            with self.assertRaises(ValueError):m.repeat_current_phase1(**args)
        with patch.object(m,"operational_gate"),patch.object(m.os.path,"lexists",return_value=False),patch.object(m,"verify_runtime_live",return_value=True),patch.object(m,"_observe",side_effect=[self.original,ValueError("partial observation")]):
            with self.assertRaises(ValueError):m.repeat_current_phase1(**args)
        # New reader delegates to exact existing fixed read-only observer;
        # no added SQL, lock, signing or credential operations.
        self.assertIn("_observe(s,binding,scratch,runtime,expected)",inspect.getsource(m.repeat_current_phase1))
if __name__=="__main__":unittest.main(verbosity=2)
