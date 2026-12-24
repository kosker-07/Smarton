import json
import unittest
from dataclasses import replace
from hashlib import sha256
from unittest.mock import Mock, patch
from internal.contracts.service import Context
from internal.connectors.ga4_live import Binding, ScopedToken, SCOPE
from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier, _fixed_get, HOST, MAX_RESPONSE
from internal.connectors.marketing_reports import MarketingBinding, GOOGLE
from internal.connectors.read_broker import Grant

NOW=1797942000

class AdminStreamTests(unittest.TestCase):
    def setUp(self):
        self.b=Binding(MarketingBinding("t",GOOGLE,"acct","111","com.fixture.app",None,"222","333",
            "Android","1:111:android:af1200","Europe/Istanbul","EUR",3,8),"s","ga4-approved",1)
        self.g=Grant("t","s",GOOGLE,"acct",frozenset({"property:read:sessions"}),True,True,NOW+120,8)
        self.ctx=Context("t","s",True,False)
        self.token=ScopedToken("x"*24,SCOPE,NOW+1000,"ga4-approved")
        self.body={"name":"properties/222/dataStreams/333","type":"ANDROID_APP_DATA_STREAM",
            "displayName":"Fictional Android","createTime":"2026-01-01T00:00:00Z",
            "androidAppStreamData":{"firebaseAppId":"1:111:android:af1200","packageName":"com.fixture.app"}}
        self.calls=[]
        self.approved=True
        self.now=NOW
    def resolve(self,ref):
        self.calls.append(("resolve",ref))
        return self.token
    def authorize(self,*args):
        self.calls.append(("authority",))
        return self.approved
    def wire(self,path,token):
        self.calls.append(("wire",path))
        self.assertEqual(token,self.token.value)
        return json.dumps(self.body).encode()
    def verifier(self,**kwargs):
        return GA4AdminStreamVerifier(self.resolve,self.authorize,
            **{"enabled":True,"transport":self.wire,"clock":lambda:self.now,**kwargs})
    def assert_denied(self,*args,**kwargs):
        with self.assertRaisesRegex(ValueError,"^GA4 stream setup unavailable$"):
            self.verifier(**kwargs).verify(*(args or (self.ctx,self.b,self.g)))
    def test_exact_android_and_safe_proof(self):
        p=self.verifier().verify(self.ctx,self.b,self.g)
        self.assertEqual(self.calls,[("authority",),("resolve","ga4-approved"),("authority",),
            ("wire","/v1beta/properties/222/dataStreams/333"),("authority",)])
        self.assertEqual(p.binding_sha256,self.b.inventory.fingerprint)
        self.assertEqual(p.credential_sha256,self.b.credential_sha256)
        self.assertEqual((p.grant_generation,p.credential_generation,p.observed_at),(8,1,NOW))
        self.assertEqual(p.response_sha256,sha256(json.dumps(self.body).encode()).digest())
        self.assertFalse(p.fixed_transport)
        self.assertNotIn(self.token.value,repr(p))
        self.assertNotIn("com.fixture.app",repr(p))
    def test_exact_ios(self):
        b=replace(self.b,inventory=replace(self.b.inventory,platform="iOS",firebase_app_id="1:111:ios:ace123",
                 app_id="com.fixture.ios"))
        self.body={"name":"properties/222/dataStreams/333","type":"IOS_APP_DATA_STREAM",
                   "iosAppStreamData":{"firebaseAppId":"1:111:ios:ace123","bundleId":"com.fixture.ios"}}
        self.assertEqual(self.verifier().verify(self.ctx,b,self.g).binding_sha256,b.inventory.fingerprint)
    def test_default_disabled_and_invalid_context_grants_no_credential(self):
        self.assert_denied(enabled=False)
        for c,g,b in (
            (replace(self.ctx,mfa=False),self.g,self.b),
            (replace(self.ctx,subject="other"),self.g,self.b),
            (self.ctx,replace(self.g,tenant="other"),self.b),
            (self.ctx,replace(self.g,generation=7),self.b),
            (self.ctx,replace(self.g,scopes=frozenset({"admin"})),self.b),
            (self.ctx,replace(self.g,membership_active=False),self.b),
            (self.ctx,replace(self.g,active=False),self.b),
            (self.ctx,replace(self.g,expires_at=NOW),self.b),
            (self.ctx,self.g,replace(self.b,credential_generation=None)),
            (self.ctx,self.g,replace(self.b,credential_generation=True)),
            (self.ctx,self.g,replace(self.b,credential_ref="../unsafe")),
            (self.ctx,self.g,replace(self.b,inventory=replace(self.b.inventory,property_id="222?unexpected=1"))),
            (self.ctx,self.g,replace(self.b,inventory=replace(self.b.inventory,platform="Web"))),
        ):
            self.assert_denied(c,b,g)
        self.assertEqual(self.calls,[])
    def test_db_denial_before_resolver(self):
        self.approved=False
        self.assert_denied()
        self.assertEqual(self.calls,[("authority",)])
    def test_revoke_after_resolver_no_wire(self):
        def revoked(ref):
            self.approved=False
            return self.resolve(ref)
        c=GA4AdminStreamVerifier(revoked,self.authorize,enabled=True,transport=self.wire,clock=lambda:NOW)
        with self.assertRaisesRegex(ValueError,"GA4 stream setup unavailable"):
            c.verify(self.ctx,self.b,self.g)
        self.assertFalse(any(x[0]=="wire" for x in self.calls))
    def test_revoke_during_get_no_proof(self):
        def revoked(path,token):
            self.approved=False
            return self.wire(path,token)
        self.assert_denied(transport=revoked)
    def test_wrong_token_scope_reference_expiry_or_header_never_sent(self):
        orig=self.token
        for kw in ({"scope":"https://www.googleapis.com/auth/analytics.edit"},
                   {"credential_ref":"other"},{"expires_at":NOW+15},{"value":"xx\r\nInjected: true"}):
            self.token=replace(orig,**kw);self.assert_denied()
        self.assertFalse(any(x[0]=="wire" for x in self.calls))
    def test_wrong_property_stream_type_and_app_rejected(self):
        for key,bad in (("name","properties/999/dataStreams/333"),
                        ("name","properties/222/dataStreams/999"),("type","IOS_APP_DATA_STREAM"),
                        ("name",None),("androidAppStreamData",{"packageName":"other","firebaseAppId":"1:111:android:af1200"}),
                        ("androidAppStreamData",{"packageName":"com.fixture.app","firebaseAppId":"1:111:android:bad"}),
                        ("androidAppStreamData",{"packageName":"com.fixture.app"})):
            old=self.body[key];self.body[key]=bad
            self.assert_denied()
            self.body[key]=old
        self.body["webStreamData"]={}
        self.assert_denied()
    def test_malformed_missing_oversize_duplicate_and_denied_not_zero(self):
        for raw in (b"{}",b'{"error":{"code":403}}',b'{"name":"a","name":"b"}',b"[]",b"\xff",b"x"*(MAX_RESPONSE+1)):
            self.assert_denied(transport=lambda *_:raw)
    def test_expired_or_clock_moves_backward_during_authority_or_get(self):
        for change in (NOW+120,NOW-1):
            self.now=NOW
            def shifted(path,token):
                self.now=change
                return self.wire(path,token)
            self.assert_denied(transport=shifted)
        self.now=NOW
        def slow_auth(*args):
            self.now+=60
            return True
        c=GA4AdminStreamVerifier(self.resolve,slow_auth,enabled=True,transport=self.wire,clock=lambda:self.now)
        before=len(self.calls)
        with self.assertRaises(ValueError):c.verify(self.ctx,self.b,self.g)
        self.assertFalse(any(x[0]=="wire" for x in self.calls[before:]))
    def test_transport_fixed_host_method_and_empty_body_no_redirect(self):
        connection=Mock()
        connection.sock.fileno.return_value=7
        reply=connection.getresponse.return_value
        reply.status=302
        with patch("internal.connectors.ga4_admin_stream.http.client.HTTPSConnection",return_value=connection) as https, \
             patch("internal.connectors.ga4_admin_stream.os.dup",return_value=8), \
             patch("internal.connectors.ga4_admin_stream.socket.socket"), \
             patch("internal.connectors.ga4_admin_stream.Timer"):
            with self.assertRaises(ValueError):
                _fixed_get("/v1beta/properties/222/dataStreams/333","x"*24)
            self.assertEqual(https.call_args.args[:2],(HOST,443))
            self.assertEqual(connection.request.call_args.args,("GET","/v1beta/properties/222/dataStreams/333"))
            self.assertNotIn("body",connection.request.call_args.kwargs)
            self.assertEqual(connection.request.call_count,1)
            self.assertEqual(connection.close.call_count,1)
    def test_after_tls_revocation_denies_before_transmission(self):
        conn=Mock()
        conn.sock.fileno.return_value=7
        def connected(*args,**kwargs):
            self.approved=False
        conn.connect.side_effect=connected
        with patch("internal.connectors.ga4_admin_stream.http.client.HTTPSConnection",return_value=conn), \
             patch("internal.connectors.ga4_admin_stream.os.dup",return_value=8), \
             patch("internal.connectors.ga4_admin_stream.socket.socket"), \
             patch("internal.connectors.ga4_admin_stream.Timer"):
            c=GA4AdminStreamVerifier(self.resolve,self.authorize,enabled=True,clock=lambda:NOW)
            with self.assertRaisesRegex(ValueError,"GA4 stream setup unavailable"):
                c.verify(self.ctx,self.b,self.g)
            conn.connect.assert_called_once()
            conn.request.assert_not_called()
            conn.close.assert_called_once()

    def test_transport_rejects_arbitrary_path_and_header_before_connect(self):
        with patch("internal.connectors.ga4_admin_stream.http.client.HTTPSConnection") as https:
            for path,token in (("https://evil.invalid","x"*24),("/v1beta/properties/222/dataStreams/333?next=x","x"*24),
                               ("/v1beta/properties/222/dataStreams/333","bad\r\nheader")):
                with self.assertRaises(ValueError):_fixed_get(path,token)
            https.assert_not_called()

if __name__=="__main__":
    unittest.main()
