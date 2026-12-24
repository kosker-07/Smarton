import json,time,unittest
from dataclasses import replace
from unittest.mock import Mock,patch
from internal.skills.openai_transport import OpenAIResponsesTransport,DispatchPermit,_https_once
from internal.skills.role_execution import TransportRequest,Usage,_sha


class ProviderTransportTests(unittest.TestCase):
    def setUp(self):
        self.deadline=int(time.time())+60
        self.req=TransportRequest("gpt-primary","gpt-approved-test","a"*64,"idem","b"*64,"c"*64,"GM",
            ("Reviewed role step",),(),b'{"type":"object","additionalProperties":false}',100,100,1000,self.deadline)
        def permit(req,digest):
            return DispatchPermit(req.request_sha256,digest,req.model,"ref-approved-secret","d"*64,req.deadline,100,1000000,1000000,1000)
        self.permit=Mock(side_effect=permit)
        self.reverify=Mock(side_effect=permit)
        self.count=Mock(return_value=80)
        self.credential=Mock(return_value="synthetic-credential-not-real-value")
        self.verify=Mock(return_value=Usage(10,5,20))
        self.raw={"id":"resp_fixture","status":"completed","model":self.req.model,
            "output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":'{"status":"DRAFT"}'}]}],
            "usage":{"input_tokens":10,"output_tokens":5}}
        self.send=Mock(side_effect=lambda *_:json.dumps(self.raw).encode())
    def transport(self,enabled=True):
        return OpenAIResponsesTransport(consume_permit=self.permit,reverify_permit=self.reverify,token_count=self.count,resolve_credential=self.credential,verify_usage=self.verify,
            allowed_models=frozenset((self.req.model,)),enabled=enabled,send_once=self.send)
    def test_disabled_does_not_touch_secret_permit_or_network(self):
        self.assertEqual(self.transport(False)(self.req).outcome,"NOT_SENT")
        for callback in (self.permit,self.credential,self.send,self.verify):callback.assert_not_called()
    def test_single_call_no_tools_store_or_followup(self):
        result=self.transport()(self.req)
        self.assertEqual(result.outcome,"COMPLETE")
        self.assertEqual(result.usage,Usage(10,5,20))
        self.send.assert_called_once()
        body=json.loads(self.send.call_args.args[0])
        self.assertEqual(body["tools"],[]);self.assertFalse(body["store"])
        self.assertFalse(body["stream"]);self.assertNotIn("previous_response_id",body)
        self.assertEqual(self.verify.call_args.args[0].request_sha256,self.req.request_sha256)
    def test_bad_permit_no_secret_or_dispatch(self):
        self.permit.return_value=None;self.permit.side_effect=None
        self.assertEqual(self.transport()(self.req).outcome,"NOT_SENT")
        self.credential.assert_not_called();self.send.assert_not_called()
    def test_timeout_unknown_no_retry(self):
        self.send.side_effect=TimeoutError()
        self.assertEqual(self.transport()(self.req).outcome,"UNKNOWN")
        self.send.assert_called_once()
    def test_verified_usage_above_quote_is_unknown(self):
        self.verify.return_value=Usage(10,5,201)
        reply=self.transport()(self.req)
        self.assertEqual(reply.outcome,"UNKNOWN")
        self.assertIsNone(reply.usage)
        self.assertIsNone(reply.raw_reply)
        self.send.assert_called_once()
    def test_unverified_usage_unknown_not_fake_zero(self):
        self.verify.return_value=None
        self.assertEqual(self.transport()(self.req).outcome,"UNKNOWN")
    def test_wrong_model_refusal_and_bad_output_unknown(self):
        for change in ({"model":"other"},{"output":[]},{"status":"incomplete"},{"usage":{"input_tokens":101,"output_tokens":5}}):
            original=self.raw.copy();self.raw.update(change)
            self.assertEqual(self.transport()(self.req).outcome,"UNKNOWN")
            self.raw=original
    def test_expired_or_changed_after_credentials_no_send(self):
        self.reverify.side_effect=None;self.reverify.return_value=None
        self.assertEqual(self.transport()(self.req).outcome,"NOT_SENT")
        self.credential.assert_called_once();self.send.assert_not_called()
    def test_token_over_limit_or_owner_cap_blank_denied(self):
        self.count.return_value=101
        self.assertEqual(self.transport()(self.req).outcome,"NOT_SENT")
        self.credential.assert_not_called();self.send.assert_not_called()
        self.count.return_value=80
        permit=self.permit.side_effect
        self.permit.side_effect=lambda req,digest:replace(permit(req,digest),owner_cap_microusd=0)
        self.assertEqual(self.transport()(self.req).outcome,"NOT_SENT")
        self.send.assert_not_called()
    def test_cost_ceiling_over_owner_cap_denied(self):
        permit=self.permit.side_effect
        self.permit.side_effect=lambda req,digest:replace(permit(req,digest),owner_cap_microusd=199)
        self.assertEqual(self.transport()(self.req).outcome,"NOT_SENT")
        self.send.assert_not_called()
    def test_monotonic_overall_deadline_trickle(self):
        conn=Mock();conn.sock=Mock()
        response=Mock(status=200,chunked=False,length=None,will_close=True,headers=Mock(defects=[]))
        response.getheaders.return_value=[("Content-Type","application/json"),("Connection","close")]
        def trickle(_):
            time.sleep(.06)
            return b"x"
        response.read.side_effect=trickle
        conn.getresponse.return_value=response
        with patch("internal.skills.openai_transport.http.client.HTTPSConnection",return_value=conn):
            with self.assertRaises(TimeoutError):_https_once(b"fixture","fixture",.03)
        time.sleep(.05)
        conn.sock.shutdown.assert_called_once()
        conn.request.assert_called_once()
    def test_overall_dns_connect_stall_no_late_send(self):
        conn=Mock();conn.sock=Mock()
        conn.connect.side_effect=lambda:time.sleep(.06)
        with patch("internal.skills.openai_transport.http.client.HTTPSConnection",return_value=conn):
            start=time.monotonic()
            with self.assertRaises(TimeoutError):_https_once(b"fixture","fixture",.02)
            self.assertLess(time.monotonic()-start,.05)
            time.sleep(.07)
        conn.request.assert_not_called()
    def wire(self,conn):
        with patch("internal.skills.openai_transport.http.client.HTTPSConnection",return_value=conn):
            return OpenAIResponsesTransport(consume_permit=self.permit,reverify_permit=self.reverify,token_count=self.count,resolve_credential=self.credential,verify_usage=self.verify,
                allowed_models=frozenset((self.req.model,)),enabled=True)(self.req)
    def test_authority_asked_again_after_connect_and_before_request(self):
        good=self.reverify.side_effect
        for change in ("none","revoked","error"):
            order=[];conn=Mock();conn.sock=Mock();self.reverify.reset_mock()
            conn.connect.side_effect=lambda:order.append("connect")
            def request(*_,**__):order.append("request");raise OSError("after send")
            conn.request.side_effect=request
            def reverify(req,digest):
                order.append("verify")
                if "connect" in order and change=="error":raise RuntimeError("database")
                return None if "connect" in order and change=="revoked" else good(req,digest)
            self.reverify.side_effect=reverify
            with self.subTest(change):
                self.assertEqual(self.wire(conn).outcome,"UNKNOWN" if change=="none" else "NOT_SENT")
                self.assertEqual(order[order.index("connect"):],["connect","verify","request"] if change=="none" else ["connect","verify"])
    def test_connect_failure_is_not_sent(self):
        conn=Mock();conn.sock=Mock();conn.connect.side_effect=OSError("tls")
        self.assertEqual(self.wire(conn).outcome,"NOT_SENT");conn.request.assert_not_called()
    def test_unapproved_model_no_call(self):
        self.assertEqual(self.transport()(replace(self.req,model="gpt-unapproved")).outcome,"NOT_SENT")
        self.permit.assert_not_called()
