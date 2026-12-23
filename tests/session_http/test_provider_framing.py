"""Actual Python HTTP response parsing with only synthetic local fixtures."""
import http.client
import io
import socket
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch
from internal.contracts.provider_response import json_body_length,verified_body

class FixtureSocket:
    def __init__(self,data):self.data=data
    def makefile(self,*args,**kwargs):return io.BytesIO(self.data)

def parsed(headers,body=b'{}',version=b'HTTP/1.1'):
    wire=version+b' 200 OK\r\n'+b''.join(k+b': '+v+b'\r\n' for k,v in headers)+b'\r\n'+body
    response=http.client.HTTPResponse(FixtureSocket(wire));response.begin();return response

JSON=[(b'Content-Type',b'application/json; charset=utf-8')]
LENGTH=JSON+[(b'Content-Length',b'2')]

class FramingTests(unittest.TestCase):
    def test_exact_real_content_length_and_chunked_and_connection_close(self):
        cases=[(LENGTH,b'{}',2),(JSON+[(b'Transfer-Encoding',b'chunked')],b'2\r\n{}\r\n0\r\n\r\n',None),
               (JSON+[(b'Connection',b'close')],b'{}',None),(JSON,b'{}',None)]
        for headers,body,expected in cases:
            with self.subTest(headers=headers):
                r=parsed(headers,body)
                self.assertEqual(json_body_length(r,10),expected)
                self.assertEqual(verified_body(r.read(11),expected,10),b'{}')
    def test_duplicate_length_and_ambiguous_encoding_rejected_before_read(self):
        cases=[JSON+[(b'Content-Length',b'2'),(b'Content-Length',b'3')],
               JSON+[(b'Content-Length',b'2'),(b'content-length',b'2')],
               JSON+[(b'Content-Length',b'2, 2')],
               JSON+[(b'Content-Length',b'2'),(b'Transfer-Encoding',b'chunked')],
               JSON+[(b'Transfer-Encoding',b'gzip, chunked')],
               JSON+[(b'Transfer-Encoding',b'chunked'),(b'Transfer-Encoding',b'chunked')],
               LENGTH+[(b'Content-Encoding',b'gzip')],
               LENGTH+[(b'Content-Encoding',b'identity'),(b'Content-Encoding',b'identity')],
               LENGTH+[(b'content-type',b'application/json')],
               [(b'Content-Length',b'2')],
               JSON+[(b'Content-Length',b'+2')],
               JSON+[(b'Content-Length',b'10000000000000000000')]]
        for headers in cases:
            with self.subTest(headers=headers):
                r=parsed(headers)
                with self.assertRaisesRegex(ValueError,'provider framing'):json_body_length(r,10)
    def test_actual_stdlib_header_defects_and_controls_fail_closed(self):
        malformed=http.client.HTTPResponse(FixtureSocket(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nINVALID\r\nTransfer-Encoding: chunked\r\n\r\n{}"))
        malformed.begin()
        self.assertTrue(malformed.headers.defects)
        for r in (malformed,parsed(LENGTH+[(b'X-Fixture',b'a\x01b')]),parsed(LENGTH+[(b'X-Fixture',b'a\x7fb')])):
            with self.assertRaisesRegex(ValueError,'provider framing'):json_body_length(r,10)
            r.close()
    def test_truncation_and_oversize_rejected_even_if_http_reader_returns_partial(self):
        r=parsed(JSON+[(b'Content-Length',b'4')],b'{}')
        n=json_body_length(r,10)
        self.assertEqual(n,4)
        with self.assertRaisesRegex(ValueError,'provider framing'):verified_body(r.read(11),n,10)
        with self.assertRaises(ValueError):verified_body(b'12345678901',None,10)
        with self.assertRaises(ValueError):verified_body(b'',None,10)
    def test_actual_openai_transport_uses_framing_gate_before_body(self):
        from internal.skills.openai_transport import _https_work
        for headers,good in [(LENGTH,True),(LENGTH+[(b'Content-Length',b'3')],False)]:
            conn=Mock();conn.sock=Mock();resp=parsed(headers);resp.read=Mock(wraps=resp.read);conn.getresponse.return_value=resp
            with patch("internal.skills.openai_transport.http.client.HTTPSConnection",return_value=conn):
                if good:self.assertEqual(_https_work(b'fixture','synthetic',time.monotonic()+2),b'{}')
                else:
                    with self.assertRaisesRegex(ValueError,'provider framing'):_https_work(b'fixture','synthetic',time.monotonic()+2)
            conn.close.assert_called_once()
            self.assertTrue(resp.closed)
            if not good:resp.read.assert_not_called()
            self.assertEqual(conn.request.call_args.kwargs['headers']['Accept-Encoding'],'identity')
    def test_actual_ga4_transport_uses_gate_and_closes_synthetic_socket(self):
        from internal.connectors.ga4_live import _fixed_post
        for headers,good in [(LENGTH,True),(LENGTH+[(b'Transfer-Encoding',b'chunked')],False)]:
            a,b=socket.socketpair()
            try:
                conn=Mock();conn.sock=a;resp=parsed(headers);resp.read=Mock(wraps=resp.read);conn.getresponse.return_value=resp
                with patch("internal.connectors.ga4_live.http.client.HTTPSConnection",return_value=conn):
                    if good:self.assertEqual(_fixed_post('fixture.invalid','/fixture',b'{}',{},10),b'{}')
                    else:
                        with self.assertRaises(ValueError):_fixed_post('fixture.invalid','/fixture',b'{}',{},10)
                conn.close.assert_called_once()
                self.assertTrue(resp.closed)
                if not good:resp.read.assert_not_called()
            finally:a.close();b.close()
    def test_actual_oidc_transport_rejects_ambiguous_or_truncated_json(self):
        from internal.runtime.public_oidc import PinnedTokenExchange,ProviderPolicy
        from internal.auth.oidc_identity import SubjectBinding
        from cryptography.hazmat.primitives.asymmetric import rsa
        issuer='https://provider.invalid'
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()
        policy=ProviderPolicy(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks','test','test',
                              {'key':key},{'external':SubjectBinding('tenant','subject')},frozenset({'mfa'}))
        body=b'{"id_token":"synthetic-id"}'
        request=SimpleNamespace(provider_ref='test',code='synthetic',redirect_uri='https://local.invalid/oidc/callback',pkce_verifier='test')
        for headers,wire,good,read_expected in [(JSON+[(b'Content-Length',str(len(body)).encode())],body,True,True),
            (JSON+[(b'Content-Length',str(len(body)+1).encode())],body,False,True),
            (JSON+[(b'Transfer-Encoding',b'chunked')],format(len(body),"x").encode()+b"\r\n"+body+b"\r\n0\r\n\r\n",True,True),
            (JSON+[(b'Content-Length',str(len(body)).encode()),(b'Content-Length',b'1')],body,False,False),
            (JSON+[(b'Content-Length',str(len(body)).encode()),(b'Transfer-Encoding',b'chunked')],body,False,False)]:
            exchange=PinnedTokenExchange(policy,client_secret='synthetic')
            self.assertIsNone(exchange._private_route)
            exchange._opener=Mock()
            response=parsed(headers,wire)
            response.geturl=lambda:exchange._endpoint
            response.read1=Mock(wraps=response.read1)
            exchange._opener.open.return_value=response
            if good:self.assertEqual(exchange(request).id_token,'synthetic-id')
            else:
                with self.assertRaisesRegex(ValueError,'token exchange unavailable'):exchange(request)
            self.assertTrue(response.closed)
            self.assertEqual(response.read1.called,read_expected)
            self.assertEqual(exchange._opener.open.call_args.args[0].get_header('Accept-encoding'),'identity')
