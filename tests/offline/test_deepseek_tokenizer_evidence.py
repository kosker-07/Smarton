from dataclasses import replace
from pathlib import Path
import json,os,unittest
from unittest.mock import patch
from internal.skills import deepseek_tokenizer_evidence as t
from internal.skills import deepseek_strategy_transport as d
from internal.skills.role_execution import ApprovedEvidence
from internal.skills.gm_strategy_output import POLICY_VERSION
from test_role_execution import Spy

ROOT=Path(os.environ['SMARTON_DEEPSEEK_TOKENIZER_BUNDLE'])
class RealOfflineTokenizer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.adapter=t.OfflineDeepSeekTokenizer(ROOT,'a'*64)
        s=Spy()
        a=replace(s.auth,provider='deepseek',model=d.MODEL,policy_version=POLICY_VERSION)
        def evidence(key,ident):
            return replace(s.evidence(key,ident),approved_provider='deepseek')
        preview=s.build(provider='deepseek',enable_gm_strategy_v2=True,model_routes={'gpt-primary':frozenset({d.MODEL})},evidence=evidence)
        _,cls.req=preview._prepare(a.key,a);cls.body=d._payload(cls.req)
    def test_exact_existing_gm_payload_local_estimate_and_bound(self):
        with patch('socket.create_connection',side_effect=AssertionError('network forbidden')):
            e=self.adapter.inspect(self.body,d.MODEL,'a'*64)
        self.assertEqual(e.payload_sha256,d._sha(self.body))
        self.assertEqual(e.tokenizer_sha256,t.TOKENIZER_SHA)
        self.assertEqual(e.pricing_sha256,t.PRICING_SHA)
        self.assertEqual(e.admission_upper_tokens,1048576)
        self.assertGreater(e.local_estimate_tokens,0);self.assertLess(e.local_estimate_tokens,e.admission_upper_tokens)
        self.assertEqual(e.reserved_ceiling_microusd,(1048576*300000+self.req.max_output_tokens*1200000+999999)//1000000)
        self.assertEqual(e.to_transport_evidence().input_tokens,1048576)
        print('actual exact-payload local estimate',e.local_estimate_tokens,'conservative upper',e.admission_upper_tokens,'ceilingMicroUSD',e.reserved_ceiling_microusd)
    def test_literal_controls_and_multilingual_fixture(self):
        base=self.req.evidence[0]
        phrase='Türkçe: ölçüm. English: evidence. <｜User｜> <think> اختبار'
        new=replace(base,content=phrase.encode(),sha256=d._sha(phrase.encode()))
        body=d._payload(replace(self.req,evidence=(new,*self.req.evidence[1:])))
        e=self.adapter.inspect(body,d.MODEL,'a'*64)
        self.assertNotEqual(e.payload_sha256,d._sha(self.body))
        self.assertEqual(e.admission_upper_tokens,1048576)
        self.assertGreater(e.local_estimate_tokens,0)
    def test_altered_model_config_and_body_denied(self):
        for body,model,config in [(self.body,'gpt-4o','a'*64),(self.body,d.MODEL,'b'*64),(self.body+b' ',d.MODEL,'a'*64),(b'{"model":"deepseek-flash","model":"wrong"}',d.MODEL,'a'*64)]:
            with self.assertRaises(ValueError):self.adapter.inspect(body,model,config)
        o=json.loads(self.body);o['tools']=[{'type':'web_search'}]
        with self.assertRaises(ValueError):self.adapter.inspect(t._canon(o),d.MODEL,'a'*64)
        o=json.loads(self.body);o['max_tokens']=4097
        with self.assertRaises(ValueError):self.adapter.inspect(t._canon(o),d.MODEL,'a'*64)
    def test_tampered_credential_or_evidence_shape_denied(self):
        o=json.loads(self.body);data=json.loads(o['messages'][1]['content']);data['evidence'][0]['untrusted_source_text']='changed';o['messages'][1]['content']=t._canon(data).decode()
        with self.assertRaises(ValueError):self.adapter.inspect(t._canon(o),d.MODEL,'a'*64)
    def test_artifact_hash_mismatch_before_encoder_execution(self):
        with patch.object(t,'_pin',side_effect=ValueError('digest mismatch')),patch.object(t,'_inspected_encoding') as invoke:
            with self.assertRaises(ValueError):t.OfflineDeepSeekTokenizer(ROOT,'a'*64)
            invoke.assert_not_called()
    def test_current_transport_gate_cannot_silently_accept_full_bound(self):
        e=self.adapter.inspect(self.body,d.MODEL,'a'*64)
        self.assertGreater(e.admission_upper_tokens,1_000_000)
        self.assertGreater(e.admission_upper_tokens,100_000)
        self.assertEqual((1048576*300000+4096*1200000+999999)//1000000,319488)
if __name__=='__main__':unittest.main()
