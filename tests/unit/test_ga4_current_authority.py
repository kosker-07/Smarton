"""Actual local TLS exercise of current GA4 authorization; no Google/network egress."""
import http.client
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from internal.connectors.ga4_live import (
    Binding, GA4ReportClient, GoogleServiceAccountTokens, ScopedToken, SCOPE, HOST,
)
from internal.connectors.marketing_reports import MarketingBinding, GOOGLE
from internal.connectors.read_broker import Grant

NOW=1798190000
REF="ga4-mvp-viewer"
TOKEN="fixture-only-token-1234567890123456789"
BINDING=Binding(MarketingBinding("fixture-tenant",GOOGLE,"fixture-account","100",
    "com.fixture.app",None,"200","300","Android","1:100:android:abc123","UTC","USD",1,1),
    "fixture-subject",REF,1)
GRANT=Grant("fixture-tenant","fixture-subject",GOOGLE,"fixture-account",
    frozenset({"property:read:sessions"}),True,True,NOW+300,1)
REPORT=json.dumps({"kind":"analyticsData#runReport","dimensionHeaders":[{"name":"streamId"}],
    "metricHeaders":[{"name":"sessions","type":"TYPE_INTEGER"}],"rowCount":1,
    "rows":[{"dimensionValues":[{"value":"300"}],"metricValues":[{"value":"7"}]}],
    "metadata":{"timeZone":"UTC","currencyCode":"USD"}}).encode()

class CurrentAuthority(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.cert=Path(cls.tmp.name)/"cert.pem"
        cls.key=Path(cls.tmp.name)/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
                        "-keyout",str(cls.key),"-out",str(cls.cert)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def setUp(self):
        self.current=True
        self.credential_reads=0
        self.now=NOW
    def authorize(self):return self.current
    def resolve(self,ref):
        self.assertEqual(ref,REF)
        self.credential_reads+=1
        return ScopedToken(TOKEN,SCOPE,NOW+300,REF)

    def tls(self,host,reply,call,*,revoke=False,expire=False,after_response=False,deny=False):
        # The production _fixed_post and TLS certificate validation execute;
        # only its hardcoded destination is substituted inside this test.
        server=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        server.settimeout(5); server.bind(("127.0.0.1",0)); server.listen(1)
        port=server.getsockname()[1]
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert),str(self.key))
        received=[]; errors=[]
        def serve():
            try:
                raw,_=server.accept();raw.settimeout(5)
                with context.wrap_socket(raw,server_side=True) as wire:
                    data=wire.recv(65536)
                    received.append(data)
                    if not data:return
                    while b"\r\n\r\n" not in data:
                        part=wire.recv(65536)
                        if not part:raise RuntimeError("truncated headers")
                        data+=part
                    headers,body=data.split(b"\r\n\r\n",1)
                    length=next((int(x.split(b":",1)[1]) for x in headers.split(b"\r\n")
                                 if x.lower().startswith(b"content-length:")),0)
                    while len(body)<length:
                        part=wire.recv(65536)
                        if not part:raise RuntimeError("truncated body")
                        body+=part
                    received[0]=headers+b"\r\n\r\n"+body
                    if after_response:self.current=False
                    wire.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+
                                 str(len(reply)).encode()+b"\r\nConnection: close\r\n\r\n"+reply)
            except Exception as exc:errors.append(type(exc).__name__)
            finally:server.close()
        thread=threading.Thread(target=serve,daemon=True);thread.start()
        original=http.client.HTTPSConnection
        test=self
        def local_connection(destination,requested_port,**kwargs):
            test.assertEqual((destination,requested_port),(host,443))
            # Python's http.client uses its module class name in super().
            with patch("http.client.HTTPSConnection",original):
                conn=original("localhost",port,timeout=kwargs["timeout"],
                              context=ssl.create_default_context(cafile=str(test.cert)))
            real_connect=conn.connect
            def connect():
                with patch("http.client.HTTPSConnection",original):
                    real_connect()
                if revoke:test.current=False
                if expire:test.now=NOW+299
            conn.connect=connect
            return conn
        try:
            with patch("http.client.HTTPSConnection",local_connection):
                if deny:
                    with self.assertRaises(ValueError):call()
                    result=None
                else:result=call()
        finally:
            thread.join(6)
        self.assertFalse(thread.is_alive(),"unfinished TLS fixture")
        self.assertEqual(errors,[])
        self.assertEqual(len(received),1)
        return result,received[0]

    def report(self):
        return GA4ReportClient(self.resolve,enabled=True,clock=lambda:self.now)
    def call_report(self):
        return self.report().read(BINDING,GRANT,source_authorizer=self.authorize)

    def test_missing_authority_before_credential(self):
        with self.assertRaises(ValueError):self.report().read(BINDING,GRANT)
        self.assertEqual(self.credential_reads,0)
    def test_revoked_before_credential(self):
        self.current=False
        with self.assertRaises(ValueError):self.call_report()
        self.assertEqual(self.credential_reads,0)
    def test_revoked_during_resolution_no_report(self):
        def resolve(ref):
            value=self.resolve(ref);self.current=False;return value
        client=GA4ReportClient(resolve,enabled=True,clock=lambda:self.now)
        with patch("http.client.HTTPSConnection") as net:
            with self.assertRaises(ValueError):client.read(BINDING,GRANT,source_authorizer=self.authorize)
            net.assert_not_called()
    def test_post_tls_revocation_zero_report_bytes(self):
        _,data=self.tls(HOST,REPORT,self.call_report,revoke=True,deny=True)
        self.assertEqual(data,b"")
    def test_post_tls_expiration_zero_report_bytes(self):
        _,data=self.tls(HOST,REPORT,self.call_report,expire=True,deny=True)
        self.assertEqual(data,b"")
    def test_current_report_exact_stream(self):
        result,data=self.tls(HOST,REPORT,self.call_report)
        self.assertEqual(result.sessions,7)
        self.assertIn(b"POST /v1beta/properties/200:runReport",data)
        self.assertIn(b'"streamId"',data)
    def test_revoked_before_result_not_disclosed(self):
        _,data=self.tls(HOST,REPORT,self.call_report,after_response=True,deny=True)
        self.assertTrue(data.startswith(b"POST "))
    def test_oauth_denied_before_secret_resolution(self):
        def secret(_):self.fail("secret accessed after revocation")
        self.current=False
        with self.assertRaises(ValueError):
            GoogleServiceAccountTokens(secret,clock=lambda:self.now)(REF,before_send=self.authorize)
    def test_post_tls_revocation_zero_oauth_bytes(self):
        def secret(ref):
            self.assertEqual(ref,REF)
            return {"type":"service_account","token_uri":"https://oauth2.googleapis.com/token",
                    "client_email":"fixture@test.iam.gserviceaccount.com",
                    "private_key":self.key.read_text()}
        tokens=GoogleServiceAccountTokens(secret,clock=lambda:self.now)
        response=json.dumps({"token_type":"Bearer","expires_in":300,"access_token":TOKEN}).encode()
        _,data=self.tls("oauth2.googleapis.com",response,
                        lambda:tokens(REF,before_send=self.authorize),revoke=True,deny=True)
        self.assertEqual(data,b"")

if __name__=="__main__":unittest.main(verbosity=2)

