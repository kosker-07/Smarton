"""No provider calls: exact typed encrypted-vault / private adapter composition."""
from dataclasses import replace
import unittest

from internal.connectors.higgsfield_media import HiggsfieldMediaAdapter, MediaPermit, MediaRequest, request_digest
from internal.skills.role_rules import ROLE_RULES
from internal.vault.higgsfield_credentials import (
    MediaCredentialScope,HiggsfieldCredential,open_credential,seal_credential,
)

class GatewayFixture:
    def __init__(self,scope,req):
        self.scope=scope;self.req=req;self.used=False;self.recorded=None
        self.permit=MediaPermit(operation="submit",request_sha256=request_digest(req),
            credential_scope=scope,grant_id="fixture-media-grant",grant_expires_at=200,
            input_rights_verified=True,policy_current=True,configured=True,
            separate_media_budget_microusd=0,funded_microusd=0,reserved_microusd=0,
            quote_microusd=0,quote_sha256="0"*64,quote_expires_at=199)
    def current(self,req,digest,operation,handle_id):
        if req==self.req and digest==request_digest(req) and handle_id is None:
            return replace(self.permit,operation=operation)
        return None
    def consume_presend(self,req,digest,permit):
        if self.used or self.current(req,digest,permit.operation,None)!=permit:return False
        self.used=True;return True
    def record(self,req,digest,permit,result):
        self.recorded=result;return True

class Composition(unittest.TestCase):
    def setUp(self):
        self.scope=MediaCredentialScope("tenant-fixture","media-owner","development",1)
        self.req=MediaRequest(self.scope.tenant,self.scope.subject,"job-fixture","A05",
            "A quiet fictional product demonstration","idempotency-fixture",
            tuple("a"*64 for _ in ROLE_RULES["A05"][0]),180)
        self.gateway=GatewayFixture(self.scope,self.req)
        self.key=b"z"*32
        self.ring=lambda v:self.key if v=="media-v1" else None
        self.record=seal_credential(self.scope,HiggsfieldCredential("fixture-key","fixture-secret"),
            key_version="media-v1",media_keyring=self.ring)
        self.opens=[];self.requests=[]
    def resolver(self,scope):
        self.opens.append(scope)
        return open_credential(self.record,expected=scope,media_keyring=self.ring,
            current_authority=lambda s:s==self.scope)
    def mocked_send(self,method,path,body,headers,timeout,presend):
        # Explicitly no socket/network/client/provider invocation.
        self.requests.append((method,path))
        self.assertEqual(headers["Authorization"],"Key fixture-key:fixture-secret")
        presend()
        return 200,b'{"usd":"0.123456"}'
    def adapter(self,**kw):
        return HiggsfieldMediaAdapter(gateway=self.gateway,load_credential=self.resolver,
            send_once=self.mocked_send,clock=lambda:100,**kw)
    def test_configured_zero_funds_and_all_flags_off_never_open_or_send(self):
        a=self.adapter()
        status=a.readiness(self.req)
        self.assertTrue(status.configured)
        self.assertFalse(status.funded)
        self.assertFalse(status.ready)
        for operation in ("estimate","submit","status","cancel"):
            self.assertEqual(a.execute(self.req,operation).state,"NOT_SENT")
        self.assertEqual(self.adapter(generation_enabled=True).execute(self.req,"submit").state,"NOT_SENT")
        self.assertEqual(self.opens,[])
        self.assertEqual(self.requests,[])
    def test_exact_typed_scope_mock_quote_and_independent_denial(self):
        a=self.adapter(quote_enabled=True)
        result=a.execute(self.req,"estimate")
        self.assertEqual(result.state,"QUOTED")
        self.assertEqual(result.quote_microusd,123456)
        self.assertEqual(self.opens,[self.scope])
        self.assertEqual(self.requests,[("POST","/estimate/bytedance/seedance-2.0/text-to-video")])
        self.assertTrue(self.gateway.used)
        self.assertIs(self.gateway.recorded,result)
        # Current grant revoked: no subsequent credential open or request.
        self.gateway.permit=replace(self.gateway.permit,policy_current=False)
        self.assertEqual(a.execute(self.req,"estimate").state,"NOT_SENT")
        self.assertEqual(len(self.requests),1)
        self.assertEqual(len(self.opens),1)
    def test_wrong_scope_no_open_or_transport(self):
        self.gateway.permit=replace(self.gateway.permit,credential_scope=replace(self.scope,tenant="wrong"))
        self.assertEqual(self.adapter(quote_enabled=True).execute(self.req,"estimate").state,"NOT_SENT")
        self.assertEqual(self.opens,[])
        self.assertEqual(self.requests,[])

if __name__=="__main__":
    unittest.main()
