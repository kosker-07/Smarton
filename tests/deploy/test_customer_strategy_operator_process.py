import json,unittest
from unittest.mock import patch
from internal.runtime import customer_strategy_operator_process as op
class T(unittest.TestCase):
    def setUp(self):
        self.base={'purpose':'customer-strategy-operator-once-v1','mode':'start','subject':'viewer','uid':1176,'gid':1176,'expires_at':1050,'db_ca_sha256':'a'*64,'client_cert_sha256':'b'*64,'request_key':'c'*48,'minutes':240}
    def parse(self,x):return op.plan(json.dumps(x).encode(),lambda:1000)
    def test_start_tenant_cannot_be_supplied(self):
        self.assertEqual(self.parse(self.base),self.base)
        with self.assertRaises(ValueError):self.parse({**self.base,'tenant':'wrong'})
    def test_round_requires_tenant(self):
        p={k:v for k,v in self.base.items() if k not in ('minutes','request_key')};p['mode']='round'
        with self.assertRaises(ValueError):self.parse(p)
        p['tenant']='fixture';self.assertEqual(self.parse(p),p)
    def test_expired_and_wrong_window_denied(self):
        for patcher in ({'expires_at':999},{'expires_at':1301},{'minutes':500},{'minutes':True},{'request_key':'bad'},{'uid':0}):
            with self.subTest(patcher=patcher),self.assertRaises(ValueError):self.parse({**self.base,**patcher})
    def test_start_exact_once_no_retry(self):
        p=self.parse(self.base)
        with patch.object(op,'CustomerStrategyStart') as cls:
            start=cls.return_value;start.ready.return_value=True;start.start.return_value='UNCLEAR'
            self.assertEqual(op.perform(p,object(),clock=lambda:1000),'UNCLEAR');start.start.assert_called_once_with('c'*48,240)
    def test_start_closed_readiness(self):
        p=self.parse(self.base)
        with patch.object(op,'CustomerStrategyStart') as cls:
            cls.return_value.ready.return_value=False
            with self.assertRaises(ValueError):op.perform(p,object(),clock=lambda:1000)
            cls.return_value.start.assert_not_called()
    def test_round_exact_subject_only(self):
        p={k:v for k,v in self.base.items() if k not in ('minutes','request_key')};p.update(mode='round',tenant='fixture');p=self.parse(p)
        with patch.object(op,'CustomerStrategyDispatch') as cls:
            f=object();cls.return_value.ready.return_value=True;cls.return_value.round.return_value=('WAITING','fixture-id')
            self.assertEqual(op.perform(p,f,clock=lambda:1000),'WAITING');cls.assert_called_once_with(f,expected_database='smarton',tenant='fixture',subject='viewer');cls.return_value.round.assert_called_once()
    def test_default_off(self):
        with patch.dict(op.os.environ,{},clear=True),self.assertRaises(ValueError):op.run_once()
if __name__=='__main__':unittest.main()
