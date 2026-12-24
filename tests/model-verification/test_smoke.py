import unittest,json
from unittest.mock import Mock,patch
from dataclasses import replace
from internal.skills import deepseek_synthetic_smoke as s
class T(unittest.TestCase):
    def setUp(self):
        self.p=s.Permit('a'*64,s.PAYLOAD_SHA,'deepseek',s.MODEL,s.RATE_VERSION,1100,310000,'owner-deepseek-fixture')
        self.consume=Mock(return_value=self.p);self.verify=Mock(return_value=self.p);self.resolve=Mock(return_value='fixture-key-never-real');self.finish=Mock(return_value=True)
        self.raw={'id':'fixture','model':s.MODEL,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':'{"draft":"fictional"}'}}],'usage':{'prompt_tokens':100,'completion_tokens':12,'total_tokens':112}}
    def run_probe(self,mode='temporary_deepseek_smoke'):
        return s.probe(provider_mode=mode,consume=self.consume,reverify=self.verify,resolve=self.resolve,finalize=self.finish,clock=lambda:1000)
    def send(self,k,d,pre):
        pre();return json.dumps(self.raw).encode()
    def test_success_mock_only(self):
        with patch.object(s,'_https_once',self.send):r=self.run_probe()
        self.assertEqual(r.state,'SYNTHETIC_DRAFT_ONLY');self.assertEqual(r.upper_bound_microusd,45);self.finish.assert_called_once()
    def test_exact_allowlist_and_cap_before_key(self):
        for p in [replace(self.p,provider='openai'),replace(self.p,model='deepseek-v4-pro'),replace(self.p,reserved_microusd=1),replace(self.p,rate_version='unreviewed')]:
            self.consume.return_value=p
            self.assertEqual(self.run_probe().state,'NOT_SENT')
        self.resolve.assert_not_called()
    def test_revoked_after_key_before_send(self):
        self.verify.return_value=None
        with patch.object(s,'_https_once',self.send):self.assertEqual(self.run_probe().state,'NOT_SENT')
        self.finish.assert_not_called()
    def test_ambiguous_or_bad_response_no_retry(self):
        self.raw['choices'][0]['message']['tool_calls']=[{}]
        with patch.object(s,'_https_once',side_effect=self.send) as wire:self.assertEqual(self.run_probe().state,'UNKNOWN_EXTERNAL')
        wire.assert_called_once();self.finish.assert_not_called()
    def test_default_closed(self):
        self.assertEqual(self.run_probe('customer_api_key').state,'NOT_SENT');self.consume.assert_not_called()
if __name__=='__main__':unittest.main()
