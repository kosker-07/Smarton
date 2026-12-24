import json,unittest
from dataclasses import replace
from unittest.mock import Mock,patch
from internal.skills import deepseek_strategy_transport as d
from internal.skills.role_execution import ApprovedEvidence,State,Usage
from internal.skills.gm_strategy_output import POLICY_VERSION
from test_role_execution import Spy
from test_gm_strategy_output import draft

class T(unittest.TestCase):
    def setUp(self):
        self.s=Spy()
        self.s.auth=replace(self.s.auth,model=d.MODEL,provider='deepseek',policy_version=POLICY_VERSION,reserved_microusd=3000)
        self.synth=lambda key,ident:replace(self.s.evidence(key,ident),approved_provider='deepseek')
        self.permit=None
        self.resolve=Mock(return_value='fixture-key-never-real')
        self.count=Mock(side_effect=lambda body,model,config:d.TokenCountEvidence(d._sha(body),config,"b"*64,500))
        self.usage=Mock(side_effect=lambda e:Usage(e.input_tokens,e.output_tokens,e.upper_bound_microusd))
        self.finish=draft(self.s)
        self.calls=[]
        self.consume=Mock(side_effect=self.admit)
        self.verify=Mock(side_effect=lambda *args:self.permit)
    def admit(self,r,payload):
        self.s.events.append('consume-dispatch')
        self.assertTrue(self.s.claimed)
        self.permit=d.DeepSeekDispatchPermit(r.request_sha256,payload,'deepseek',d.MODEL,'deepseek-ref-fixture','a'*64,d.RATE,r.deadline,500,3000,tuple(e.sha256 for e in r.evidence),"b"*64,"c"*64)
        return self.permit
    def send(self,body,key,timeout,pre):
        pre();self.calls.append(body)
        self.assertEqual(json.loads(body)['model'],d.MODEL)
        return json.dumps({'id':'fixture-response','model':d.MODEL,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':json.dumps(self.finish)}}],'usage':{'prompt_tokens':100,'completion_tokens':100,'total_tokens':200}}).encode()
    def execute(self,**other):
        t=d.DeepSeekStrategyTransport(self.consume,self.verify,self.resolve,self.usage,self.count,True,lambda:self.s.now)
        args=dict(provider='deepseek',enable_gm_strategy_v2=True,model_routes={'gpt-primary':frozenset({d.MODEL})},evidence=self.synth,transport=t)
        args.update(other)
        with patch.object(d,'_send',self.send):return self.s.build(**args).execute(self.s.key)
    def test_actual_coordinator_entry_to_draft_no_publish(self):
        r=self.execute();self.assertEqual(r.state,State.REVIEW_PENDING)
        output=json.loads(self.s.completions[0][1].output_bytes)
        self.assertFalse(output['execution_authorized'])
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.execute().state,State.DENIED);self.assertEqual(len(self.calls),1)
    def test_prior_openai_evidence_denied(self):
        self.assertEqual(self.execute(evidence=self.s.evidence).state,State.DENIED)
        self.consume.assert_not_called();self.resolve.assert_not_called()
    def test_post_key_revocation_denies_wire(self):
        self.verify.return_value=None;self.verify.side_effect=None
        self.assertEqual(self.execute().state,State.NOT_SENT);self.assertEqual(self.calls,[])
        self.resolve.assert_called_once()
    def test_invalid_price_and_scope_before_key(self):
        orig=self.admit
        self.consume.side_effect=lambda *args:replace(orig(*args),rate_version='stale')
        self.assertEqual(self.execute().state,State.NOT_SENT);self.resolve.assert_not_called()
    def test_separate_vault_aad_and_provider_mode(self):
        from internal.vault.deepseek_keys import DeepSeekCipher,DeepSeekKeyResolver,load_deepseek_master_key
        from internal.skills.role_attempts import RoleAttemptRepository
        c=DeepSeekCipher(lambda _:b'y'*32,'fixture')
        token='sk-fixture-token-never-real'
        e=c.encrypt('tenant',1,token)
        self.assertTrue(e.ref.startswith('deepseek-ref-'));self.assertNotIn(token.encode(),e.ciphertext)
        self.assertEqual(c.decrypt('tenant',e),token)
        with self.assertRaises(Exception):c.decrypt('other',e)
        with self.assertRaises(Exception):c.decrypt('tenant',replace(e,generation=2))
        with self.assertRaises(ValueError):RoleAttemptRepository(lambda:None,self.s.key,lambda _:self.s.auth.role_job,expected_database='fixture',fixture_mode=True,provider_mode='deepseek')
        repo=RoleAttemptRepository(lambda:None,self.s.key,lambda _:self.s.auth.role_job,expected_database='fixture',production_mode=True)
        with self.assertRaises(ValueError):DeepSeekKeyResolver(repo,c,enabled=True)
        with patch('internal.vault.deepseek_keys.os.open') as fn:
            with self.assertRaises(ValueError):load_deepseek_master_key('../other')
            fn.assert_not_called()
    def test_tokenizer_assertion_is_exact_payload_and_pin(self):
        self.count.side_effect=None;self.count.return_value=500
        self.assertEqual(self.execute().state,State.NOT_SENT);self.resolve.assert_not_called()
    def test_own_body_size_is_not_token_evidence(self):
        # Bytes say nothing about what the provider adds: partial approval, no key.
        bound=lambda body,model,config,**k:d.TokenCountEvidence(**{**dict(payload_sha256=d._sha(body),configuration_sha256=config,tokenizer_sha256='',input_tokens=len(body),basis='BYTE_BOUND'),**k})
        for approved,change in ((500,{}),(100000,{}),(d.CONTEXT_TOKENS,{'tokenizer_sha256':'b'*64}),(d.CONTEXT_TOKENS,{'input_tokens':1}),(d.CONTEXT_TOKENS,{'basis':'GUESS'}),(d.CONTEXT_TOKENS,{'basis':'TOKENIZER'})):
            with self.subTest(approved=approved,change=change):
                self.setUp()
                self.s.auth=replace(self.s.auth,max_input_tokens=d.CONTEXT_TOKENS,reserved_microusd=320000)
                self.consume.side_effect=lambda *args:self.widen(approved,*args)
                self.count.side_effect=lambda body,model,config:bound(body,model,config,**change)
                self.assertEqual(self.execute().state,State.NOT_SENT);self.resolve.assert_not_called();self.assertEqual(self.calls,[])
    def widen(self,approved,*args):
        self.permit=replace(self.admit(*args),approved_input_tokens=approved,owner_cap_microusd=320000);return self.permit
    def test_own_body_size_with_whole_context_reserved(self):
        self.s.auth=replace(self.s.auth,max_input_tokens=d.CONTEXT_TOKENS,reserved_microusd=320000)
        self.consume.side_effect=lambda *args:self.widen(d.CONTEXT_TOKENS,*args)
        self.count.side_effect=lambda body,model,config:d.TokenCountEvidence(d._sha(body),config,'',len(body),'BYTE_BOUND')
        self.assertEqual(self.execute().state,State.REVIEW_PENDING);self.assertEqual(len(self.calls),1)
    def test_no_automatic_provider_config(self):
        self.assertEqual(self.execute(provider='openai',model_routes={'gpt-primary':frozenset({'gpt-fixture'})}).state,State.DENIED)
        self.consume.assert_not_called()
if __name__=='__main__':unittest.main()
