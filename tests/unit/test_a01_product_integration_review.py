"""Pure closed A01 integration review. No network, DB, authority or receipts."""
import unittest
from unittest.mock import patch
from internal.runtime.a01_product_integration_review import *
from internal.skills.role_execution import TransportReply,ApprovedEvidence
from internal.skills.deepseek_strategy_transport import _payload
from hashlib import sha256
from dataclasses import replace
import json

H=lambda x:sha256(x.encode()).hexdigest()
class Checks(unittest.TestCase):
    def test_closed_deepseek_exact_builder_type(self):
        t=A01ProductIntegrationReview().transport("deepseek",MODEL)
        self.assertIs(type(t),DeepSeekStrategyTransport)
        with patch("internal.skills.deepseek_strategy_transport._send",side_effect=AssertionError("network")) as send:
            self.assertEqual(t(None),TransportReply("NOT_SENT"));send.assert_not_called()
        self.assertIsNone(t.resolve_credential("fixture","fixture"))
    def test_closed_openai_exact_builder_type(self):
        t=closed_ordinary_transport("openai","gpt-review")
        self.assertIs(type(t),OpenAIResponsesTransport)
        self.assertEqual(t(None),TransportReply("NOT_SENT"))
        self.assertIsNone(t._credential("fixture","fixture"))
    def test_no_broker_duck_type_or_alternate_provider(self):
        for p,m in (("deepseek","other"),("openai","other"),("unknown","gpt-review")):
            with self.assertRaises(ValueError):closed_ordinary_transport(p,m)
    def test_review_hold_no_activation(self):
        r=A01ProductIntegrationReview()
        self.assertEqual(r.status()[0],"HOLD")
        self.assertIn("independent_evidence_and_a15_private_custody_required",r.status()[1])
        self.assertIn("canonical_dispatch_and_presend_deny_remain",r.status()[1])
    def test_cost_arithmetic_fixture_no_usage_or_receipt(self):
        req=TransportRequest("gpt-primary",MODEL,H("req"),"fixture",H("contract"),H("env"),"A01",(),(),b"{}",100,100,1000,10000,"deepseek")
        # Payload builder enforces its own allowed schema; patch only the bytes
        # in this pure arithmetic unit, never ordinary transport or production.
        with patch("internal.runtime.a01_product_integration_review._payload",return_value=b"synthetic"):
            ev=DeepSeekResponseEvidence(H("req"),H("synthetic"),H("id"),H("response"),H("reply"),MODEL,10,5,9,H("cfg"),RATE,H("tok"),H("price"))
            kw=dict(approved_config_sha256=H("cfg"),approved_tokenizer_sha256=H("tok"),approved_pricing_sha256=H("price"))
            ok=check_deepseek_cost_only(req,ev,**kw)
            self.assertIs(type(ok),CostReviewOnly);self.assertEqual(ok.upper_bound_microusd,9)
            self.assertFalse(ok.settlement_authorized);self.assertTrue(ok.independent_receipt_required)
            for changed in (replace(ev,payload_sha256=H("wrong")),replace(ev,response_sha256="bad"),replace(ev,upper_bound_microusd=8),replace(ev,input_tokens=101),replace(ev,pricing_sha256=H("wrong"))):
                self.assertIsNone(check_deepseek_cost_only(req,changed,**kw))
            self.assertIsNone(check_deepseek_cost_only(replace(req,max_cost_microusd=10),ev,**kw))
            self.assertIsNone(check_deepseek_cost_only(replace(req,role="GM"),ev,**kw))
    def test_custody_is_abstract(self):
        with self.assertRaises(TypeError):IndependentA01AcceptanceCustody()
if __name__=="__main__":unittest.main(verbosity=2)
