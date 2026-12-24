"""Offline limits for the exact DeepSeek GM route. No provider calls."""
import json,unittest
from dataclasses import replace
from internal.skills import deepseek_strategy_transport as d
from internal.skills.role_execution import State
from test_deepseek_strategy_transport import T as Base
from test_role_execution import Spy

class FullContext(Base):
    def full(self,**change):
        self.s.auth=replace(self.s.auth,**{"max_input_tokens":1_048_576,"max_output_tokens":4096,"reserved_microusd":320000,**change})
        orig=self.admit
        self.consume.side_effect=lambda *a:self._permit(orig,a)
    def _permit(self,orig,args):
        self.permit=replace(orig(*args),approved_input_tokens=1_048_576,owner_cap_microusd=320000)
        return self.permit
    def test_full_context_admitted(self):
        self.full();self.assertEqual(self.execute().state,State.REVIEW_PENDING)
    def test_reserve_below_319488_is_not_sent(self):
        self.full(reserved_microusd=319487);self.assertEqual(self.execute().state,State.NOT_SENT);self.assertEqual(self.calls,[])
    def test_reserve_of_exactly_319488_is_sent(self):
        self.full(reserved_microusd=319488);self.assertEqual(self.execute().state,State.REVIEW_PENDING)
    def test_one_token_over_or_wide_output_denied(self):
        for change in ({"max_input_tokens":1_048_577},{"max_output_tokens":4097},{"max_input_tokens":1000,"max_output_tokens":4097},{"max_input_tokens":1,"max_output_tokens":100_000}):
            with self.subTest(change=change):
                self.full(**change);self.assertEqual(self.execute().state,State.DENIED);self.consume.assert_not_called()
    def test_usage_over_context_is_unknown(self):
        self.full()
        def send(body,key,timeout,pre):
            pre();self.calls.append(body)
            return json.dumps({"id":"fixture-over","model":d.MODEL,"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":json.dumps(self.finish)}}],"usage":{"prompt_tokens":1_048_000,"completion_tokens":4096,"total_tokens":1_052_096}}).encode()
        self.send=send
        self.assertEqual(self.execute().state,State.UNKNOWN_EXTERNAL);self.usage.assert_not_called()
    def test_context_checked_before_key_and_wire(self):
        for tokens,state in ((995_904,State.REVIEW_PENDING),(995_905,State.NOT_SENT),(1_048_576,State.NOT_SENT)):
            with self.subTest(tokens=tokens):
                self.setUp();self.full()
                self.count.side_effect=lambda body,model,config,n=tokens:d.TokenCountEvidence(d._sha(body),config,"b"*64,n)
                self.assertEqual(self.execute().state,state)
                sent=state is State.REVIEW_PENDING
                self.assertEqual((self.resolve.call_count,len(self.calls)),(1,1) if sent else (0,0))
    def test_openai_limit_unchanged(self):
        s=Spy();s.auth=replace(s.auth,max_input_tokens=100_001)
        self.assertEqual(s.build().execute(s.key).state,State.DENIED);self.assertEqual(s.transports,[])
        s=Spy();s.auth=replace(s.auth,max_input_tokens=100_000)
        self.assertEqual(s.build().execute(s.key).state,State.REVIEW_PENDING)
del Base
if __name__=="__main__":unittest.main()
