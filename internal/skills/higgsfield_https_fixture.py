"""Concrete fixed HTTPS exchange, restricted to a separately trusted synthetic TLS fixture.

No production network path: `live=True` is refused, no DNS resolution, no proxy,
no user-supplied destination or credential, no account access, no real spend.
The transport mechanics can be reviewed with a real socket; a live adapter needs
separate approval, official credential proof and bounded DNS/account composition.
"""
from dataclasses import dataclass
import errno
import http.client
import io
import re
import select
import socket
import ssl
import threading
from urllib.parse import urlsplit
from .higgsfield_transport import (HOST,MODEL_IMAGE,MODEL_VIDEO,MAX_RESPONSE,MediaScope,_scope_ok,_uuid,_json)
from .higgsfield_bounded_transport import ExchangeDeadline

FIXTURE_HOST="api.higgsfield.fixture.invalid"
FIXTURE_SCOPE=MediaScope("cr18-fixture-tenant","cr18-fixture-subject","cr18-fixture-job","cr18-fixture-intent","cr18-fixture-account","A05")
FIXTURE_IMAGE_SCOPE=MediaScope("cr18-fixture-tenant","cr18-fixture-subject","cr18-fixture-job","cr18-fixture-image-intent","cr18-fixture-account","A04")
FIXTURE_ACCOUNT_SHA="a"*64
FIXTURE_OWNER_CAP_SHA="b"*64
FIXTURE_AUTHORIZATION="Key fixture-synthetic-key:fixture-synthetic-secret"
FIXTURE_BODY=_json({"prompt":"CR18 synthetic fixture only","duration":5,"aspect_ratio":"9:16","sound":"off","multi_shots":False})
FIXTURE_IMAGE_BODY=_json({"prompt":"CR18 synthetic fixture image only"})
MAX_HEADER_WIRE=65536
MAX_TOTAL_WIRE=MAX_HEADER_WIRE+MAX_RESPONSE*3

@dataclass(frozen=True,slots=True,repr=False)
class ResolvedFixtureCredential:
    scope: MediaScope
    account_sha256: str
    owner_cap_sha256: str
    expires_at_ms: int
    authorization: str
    cap_current: bool

class _SocketDeadline:
    def __init__(self,d):
        self.d=d;self.until=d.monotonic_until;self.wall_until=d.wall_until
        self._lock=threading.Lock();self._socket=None;self._closed=threading.Event()
    def start(self,s):
        self._socket=s
        threading.Thread(target=self._watch,daemon=True).start()
    def _watch(self):
        # Independent watchdog closes actual OS socket even if the trusted
        # resolver or presend authority callback is stalled.
        while not self._closed.is_set():
            try:delay=min(self.left(),0.025)
            except TimeoutError:self.close();return
            self._closed.wait(delay)
    def wrap(self,context,hostname):
        with self._lock:
            self.left()
            self._socket=context.wrap_socket(self._socket,server_hostname=hostname,do_handshake_on_connect=False,suppress_ragged_eofs=False)
            return self._socket
    def close(self):
        with self._lock:
            if self._closed.is_set():return
            self._closed.set()
            if self._socket is not None:
                try:self._socket.close()
                except OSError:pass
    def left(self):
        if self._closed.is_set():raise TimeoutError("https_closed")
        left=min(self.d.remaining(),self.until-self.d.monotonic(),self.wall_until-self.d.clock())
        if left<=0:raise TimeoutError("https_deadline")
        return left
    def credential_bound(self,expiry_ms):
        self.wall_until=min(self.wall_until,expiry_ms/1000);self.left()
    def tighten(self,remaining):
        if type(remaining) not in (int,float) or not remaining>0:raise TimeoutError("https_presend")
        self.until=min(self.until,self.d.monotonic()+remaining);self.left()
    def wait(self,s,reading=False):
        while True:
            left=self.left()
            r,w,_=select.select([s] if reading else [],[] if reading else [s],[],min(left,0.025))
            self.left()
            if r or w:return
    def ssl_io(self,s,action):
        while True:
            self.left()
            try:return action()
            except ssl.SSLWantReadError:self.wait(s,True)
            except ssl.SSLWantWriteError:self.wait(s,False)

class _BoundedRaw(io.RawIOBase):
    def __init__(self,s,d):
        super().__init__();self.s=s;self.d=d;self.header_phase=True;self.wire_count=0
    def readable(self):return True
    def readinto(self,b):
        self.d.left()
        ceiling=MAX_HEADER_WIRE if self.header_phase else MAX_TOTAL_WIRE
        if self.wire_count>=ceiling:raise ValueError("https_wire_limit")
        n=self.d.ssl_io(self.s,lambda:self.s.recv_into(b,min(len(b),ceiling-self.wire_count)))
        self.wire_count+=n
        self.d.left()
        return n
    def close(self):
        if not self.closed:
            try:self.d.close()
            finally:super().close()

class _ResponseInput:
    def __init__(self,raw):self.raw=raw
    def makefile(self,mode):
        if mode!="rb":raise ValueError("https_read_mode")
        return io.BufferedReader(self.raw,buffer_size=8192)

class _OwnedResponse(http.client.HTTPResponse):
    def __init__(self,raw,method):
        self._owned_raw=raw
        super().__init__(_ResponseInput(raw),method=method)
    def close(self):
        try:super().close()
        finally:self._owned_raw.close()

class FixedHiggsfieldHTTPS:
    """Inactive by default. Only exact synthetic fixture binding may be enabled.

    `fixture_ca_pem` is explicit trusted fixture CA material, not system trust.
    No production host connection can be selected, even if live=True.
    `resolve_fixture` is a trusted scoped test authority, not a user input.
    """
    def __init__(self,*,enabled=False,live=False,fixture_port=None,fixture_ca_pem=None,resolve_fixture=None):
        if type(enabled) is not bool or type(live) is not bool:raise ValueError("https_configuration")
        if live:raise ValueError("https_live_not_authorized")
        self._enabled=enabled;self._port=None;self._context=None;self._resolve=None
        if not enabled:return
        if type(fixture_port) is not int or not 1024<=fixture_port<=65535 or type(fixture_ca_pem) is not str or not callable(resolve_fixture):raise ValueError("https_fixture_configuration")
        # Dedicated trust store: hostname validation and CA checks mandatory,
        # no OS/environment/proxy CA override and no insecure switch.
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.check_hostname=True;context.verify_mode=ssl.CERT_REQUIRED
        context.load_verify_locations(cadata=fixture_ca_pem)
        self._port=fixture_port;self._context=context;self._resolve=resolve_fixture

    def _target(self,scope,method,url,headers,body):
        # Only two exact known synthetic brief/scope pairs. Production
        # endpoint list remains enforced by surrounding BoundedMediaTransport.
        if not _scope_ok(scope) or scope not in (FIXTURE_SCOPE,FIXTURE_IMAGE_SCOPE) or method not in ("GET","POST") or type(url) is not str or type(headers) is not dict or not url.startswith(HOST+"/"):raise ValueError("https_scope")
        u=urlsplit(url)
        if u.scheme!="https" or u.netloc!="api.higgsfield.ai" or u.query or u.fragment:raise ValueError("https_target")
        fixture_model,fixture_body=(MODEL_IMAGE,FIXTURE_IMAGE_BODY) if scope==FIXTURE_IMAGE_SCOPE else (MODEL_VIDEO,FIXTURE_BODY)
        if u.path=="/"+fixture_model:
            if method!="POST" or body!=fixture_body or set(headers)!={"Content-Type","Idempotency-Key","Hf-Expires-After"} or headers["Content-Type"]!="application/json" or not _uuid(headers["Idempotency-Key"]) or not re.fullmatch(r"[0-9]{4,6}",headers["Hf-Expires-After"]) or not 3600<=int(headers["Hf-Expires-After"])<=604800:raise ValueError("https_fixture_body")
        else:
            parts=u.path.split("/")
            if len(parts)!=4 or parts[:2]!=["","requests"] or not _uuid(parts[2]) or (parts[3],method) not in (("status","GET"),("cancel","POST")) or headers or body is not None:raise ValueError("https_request")
        return u.path

    def __call__(self,scope,method,url,headers,body,deadline,limit,before_send):
        if not self._enabled:raise ValueError("https_disabled")
        if type(deadline) is not ExchangeDeadline or limit!=MAX_RESPONSE or not callable(before_send):raise ValueError("https_boundary")
        path=self._target(scope,method,url,headers,body)
        d=_SocketDeadline(deadline);d.left();s=None;raw=None;response=None
        try:
            # Numeric literal + fixed IPv4 loopback, never DNS/proxy or external address.
            s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.setblocking(False);d.start(s)
            code=s.connect_ex(("127.0.0.1",self._port))
            if code not in (0,errno.EINPROGRESS,errno.EWOULDBLOCK,errno.EALREADY,errno.EINTR):raise OSError("https_connect")
            if code:
                d.wait(s)
                if s.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)!=0:raise OSError("https_connect")
            d.left()
            s=d.wrap(self._context,FIXTURE_HOST)
            s.setblocking(False);d.ssl_io(s,s.do_handshake);d.left()
            # Resolve only now, with exact authoritative scope while trust and
            # connection are current. No credential can enter logs or exception text.
            c=self._resolve(scope,deadline);d.left()
            if type(c) is not ResolvedFixtureCredential or c.scope!=scope or c.account_sha256!=FIXTURE_ACCOUNT_SHA or c.owner_cap_sha256!=FIXTURE_OWNER_CAP_SHA or c.cap_current is not True or type(c.expires_at_ms) is not int or c.expires_at_ms<=deadline.clock()*1000 or c.authorization!=FIXTURE_AUTHORIZATION:raise ValueError("https_fixture_authority")
            d.credential_bound(c.expires_at_ms)
            # No caller headers except already validated exact allowlist.
            data=(body if body is not None else b"")
            fields=[("Host",FIXTURE_HOST),("Connection","close"),("Accept","application/json"),("Authorization",c.authorization),("Content-Length",str(len(data))),*headers.items()]
            wire=(f"{method} {path} HTTP/1.1\r\n"+"".join(f"{k}: {v}\r\n" for k,v in fields)+"\r\n").encode("ascii")+data
            # Durable SQL pre-send remains sole one-time grant/stop/lease gate,
            # called immediately before first HTTP request byte (TLS handshake
            # does not contain application body or credentials).
            if c.expires_at_ms<=deadline.clock()*1000:raise TimeoutError("https_credential_expired")
            d.tighten(before_send())
            if c.expires_at_ms<=deadline.clock()*1000:raise TimeoutError("https_credential_expired")
            # No retry after any partial write; bounded IO checks both clocks on
            # every write/read and event cancellation every <=25ms.
            sent=0
            while sent<len(wire):
                if c.expires_at_ms<=deadline.clock()*1000:raise TimeoutError("https_credential_expired")
                n=d.ssl_io(s,lambda:s.send(memoryview(wire)[sent:]))
                if n<=0:raise OSError("https_write")
                sent+=n;d.left()
            raw=_BoundedRaw(s,d);response=_OwnedResponse(raw,method)
            response.begin();d.left();raw.header_phase=False
            return response
        except BaseException:
            if response is not None:response.close()
            elif raw is not None:raw.close()
            elif s is not None:d.close()
            raise
