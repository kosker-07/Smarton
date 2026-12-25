"""Review-only literal loopback OpenAI-shaped TLS wire, never a production path.

No provider hostname, ambient trust or credential selection. Correlation is
opaque diagnostic metadata only, NEVER remote idempotency or retry permission.
Canonical dispatch, durable receipt and cost authority remain separate.
"""
from dataclasses import dataclass
from hashlib import sha256
import http.client
import re
import socket
import ssl
import threading
import time
from internal.contracts.provider_response import json_body_length, verified_body

_MAX_RESPONSE=262144
_HEX=re.compile(r'^[a-f0-9]{64}$')


def redacted_correlation(request_sha256):
    if type(request_sha256) is not str or _HEX.fullmatch(request_sha256) is None:
        raise ValueError('invalid review correlation')
    return 'smarton-review-'+sha256(b'openai-loopback-review-v1\x00'+bytes.fromhex(request_sha256)).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class OpenAILoopbackReviewWire:
    port: int
    certificate_pem: bytes
    certificate_sha256: str
    correlation: str

    def __call__(self, body, credential, timeout, presend):
        if (type(self.port) is not int or not 1<=self.port<=65535
                or type(self.certificate_pem) is not bytes or not 1<=len(self.certificate_pem)<=16384
                or type(self.certificate_sha256) is not str or _HEX.fullmatch(self.certificate_sha256) is None
                or type(self.correlation) is not str or re.fullmatch(r'smarton-review-[a-f0-9]{64}',self.correlation) is None
                or type(body) is not bytes or not body or len(body)>262144
                or type(credential) is not str or re.fullmatch(r'[A-Za-z0-9_-]{20,512}',credential) is None
                or type(timeout) not in (int,float) or not 0<timeout<=30 or not callable(presend)):
            raise ValueError('invalid review wire')
        # Only the supplied synthetic CA is trusted; exact leaf pin on IP SAN.
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=self.certificate_pem.decode('ascii'))
        if ctx.verify_mode!=ssl.CERT_REQUIRED or not ctx.check_hostname:
            raise ValueError('invalid review TLS context')
        deadline=time.monotonic()+timeout
        def remaining():
            seconds=deadline-time.monotonic()
            if seconds<=0:raise TimeoutError('review deadline')
            return seconds
        conn=http.client.HTTPSConnection('127.0.0.1',self.port,context=ctx,timeout=remaining())
        timer=response=None
        try:
            conn.connect();conn.auto_open=0;sock=conn.sock
            if type(sock) is not ssl.SSLSocket or sock.getpeername()[0]!='127.0.0.1':
                raise ValueError('non-loopback review peer')
            cert=sock.getpeercert(binary_form=True)
            if type(cert) is not bytes or sha256(cert).hexdigest()!=self.certificate_sha256:
                raise ValueError('review leaf pin mismatch')
            def abort():
                try:sock.shutdown(socket.SHUT_RDWR)
                except OSError:pass
            left=remaining();sock.settimeout(left)
            timer=threading.Timer(left,abort);timer.daemon=True;timer.start()
            # Exact authority must be reverified after TLS but BEFORE bytes.
            presend();remaining()
            conn.request('POST','/v1/responses',body=body,headers={
                'Content-Type':'application/json','Authorization':'Bearer '+credential,
                'Accept':'application/json','Accept-Encoding':'identity',
                'X-Client-Request-Id':self.correlation,
            })
            remaining();response=conn.getresponse()
            if response.status!=200:
                # No independently verified charge receipt means no retry,
                # including HTTP 429 or 5xx after the request was sent.
                raise ValueError('review response unavailable')
            length=json_body_length(response,_MAX_RESPONSE)
            raw=response.read(_MAX_RESPONSE+1);remaining()
            return verified_body(raw,length,_MAX_RESPONSE)
        finally:
            if timer is not None:timer.cancel()
            try:
                if response is not None:response.close()
            finally:conn.close()
