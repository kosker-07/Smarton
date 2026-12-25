"""Separate customer runtime process for a reviewed Railway HTTPS edge.

The existing owner service is never started by this module. Only deploy after
the actual IdP, dedicated roles, non-conflicting route, and external HTTPS are
approved and independently verified.
"""
import os,signal,socket,tempfile,threading,time
from dataclasses import dataclass
from types import SimpleNamespace
from pathlib import Path
from http.server import ThreadingHTTPServer
from socketserver import ThreadingMixIn
from .railway_mtls_customer import create_application, ORIGINS
from .railway_owner_ingress_081 import PrivateApp, PublicRequest, _tls_client
from .customer_private_tls import tls_contexts,SNI
from .customer import _ASSETS
from .customer_key_gateway import KeyGateway,GATE as KEY_GATE,load_key_gateway,PREFIX as KEY_PREFIX

class Bounded:
    daemon_threads=True
    block_on_close=False
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()

class CustomerPrivate(Bounded,ThreadingMixIn,PrivateApp):
    def __init__(self,bind,ctx,pin,runtime,assets):
        self.slots=threading.BoundedSemaphore(8)
        super().__init__(bind,ctx,pin,runtime,assets,owner_only=False,budget_read=getattr(runtime,'may_budget',False))
        # PrivateApp wraps the listening socket. Accept raw here instead so
        # even an idle unauthenticated loopback connection has a handshake
        # deadline and cannot indefinitely block retirement of a generation.
        self._private_tls=ctx
        fd=self.socket.detach()
        try:self.socket=socket.socket(fileno=fd)
        except BaseException:os.close(fd);raise
    def get_request(self):
        raw,address=self.socket.accept()
        try:
            raw.settimeout(5)
            return self._private_tls.wrap_socket(raw,server_side=True),address
        except BaseException:raw.close();raise

# Short-lived loopback credentials are generation-bound. Build a new private
# listener and both contexts before publishing them together. Old requests
# retain their exact generation until done; never mutate a live TLS context.
ROTATE_SECONDS=24*60*60
RETRY_SECONDS=60
MAX_AGE_SECONDS=6*24*60*60

@dataclass
class PrivateGeneration:
    server: object
    client_tls: object
    started_wall: float
    started_mono: float
    users: int=0
    retired: bool=False

class PrivateGenerations:
    def __init__(self,runtime,assets,*,wall=time.time,mono=time.monotonic):
        self.runtime=runtime;self.assets=assets;self.wall=wall;self.mono=mono
        self.lock=threading.Lock();self.current=None;self.retry_at=0
        self.closed=False
        with self.lock:self._rotate()
    def _new(self):
        wall,mono=self.wall(),self.mono()
        # SSLContext holds loaded keys/CA; destroy generation files after load.
        with tempfile.TemporaryDirectory(prefix="smarton-customer-loopback-") as directory:
            sc,cc,pin=tls_contexts(Path(directory))
        server=CustomerPrivate(("127.0.0.1",0),sc,pin,self.runtime,self.assets)
        try:threading.Thread(target=server.serve_forever,daemon=True).start()
        except BaseException:server.server_close();raise
        return PrivateGeneration(server,cc,wall,mono)
    @staticmethod
    def _stop(g):
        def stop():
            try:g.server.shutdown()
            finally:g.server.server_close()
        threading.Thread(target=stop,daemon=True).start()
    def _age(self,g):
        return max(self.wall()-g.started_wall,self.mono()-g.started_mono)
    def _rotate(self):
        new=self._new();old=self.current;self.current=new;self.retry_at=0
        if old is not None:
            old.retired=True
            if old.users==0:self._stop(old)
    def acquire(self):
        with self.lock:
            if self.closed:raise ValueError("private generation closed")
            now=self.mono()
            if self._age(self.current)>=ROTATE_SECONDS and now>=self.retry_at:
                try:self._rotate()
                except Exception:
                    # Retain only a still-valid generation; no downgrade.
                    self.retry_at=now+RETRY_SECONDS
            # Never admit new requests near the seven-day certificate expiry.
            if self._age(self.current)>=MAX_AGE_SECONDS:
                raise ValueError("private certificate renewal unavailable")
            self.current.users+=1
            return self.current
    def release(self,g):
        with self.lock:
            if g.users<=0:raise ValueError("private generation lease")
            g.users-=1
            if g.retired and g.users==0:self._stop(g)
    def close(self):
        with self.lock:
            if self.closed:return
            self.closed=True;g=self.current;g.retired=True
            if g.users==0:self._stop(g)

class CustomerEdgeRequest(PublicRequest):
    def _forward(self):
        hosts=self.headers.get_all("Host") or []
        # Railway internal liveness only; service is listening exclusively
        # after full application construction, not a claim of MVP readiness.
        if hosts==["healthcheck.railway.app"] and self.command=="GET" and self.path=="/health":
            if self.server.generations is not None:
                try:g=self.server.generations.acquire()
                except ValueError:return self._reject(503)
                self.server.generations.release(g)
            self.send_response_only(200);self.send_header("Content-Length","0")
            self.send_header("Cache-Control","no-store");self.send_header("Connection","close")
            self.end_headers();self.close_connection=True;return
        if hosts!=[self.server.public_host]:return self._reject(421)
        # Key paths are partitioned before the customer-reader route.
        if self.path.startswith(KEY_PREFIX):
            if self.server.key_gateway is None:return self._reject(404)
            return self.server.key_gateway.serve(self)
        manager=self.server.generations
        if manager is None:return self._forward_untrusted()
        try:g=manager.acquire()
        except ValueError:return self._reject(503)
        edge=self.server
        # Handler-local routing snapshot. No shared mutation on concurrent
        # requests, and the matching listener cannot retire mid-request.
        self.server=SimpleNamespace(owner_only=False,assets=edge.assets,budget_read=edge.budget_read,
            app_address=edge.app_address,app_port=g.server.server_port,
            app_sni=SNI,app_tls=g.client_tls)
        try:return self._forward_untrusted()
        finally:self.server=edge;manager.release(g)
    do_GET=_forward;do_HEAD=_forward;do_POST=_forward

class CustomerEdge(Bounded,ThreadingHTTPServer):
    def __init__(self,bind,origin,port,ctx,assets,*,generations=None,budget_read=False,key_gateway=None):
        if origin not in ORIGINS or (generations is None and not _tls_client(ctx)) or (generations is not None and (port is not None or ctx is not None)):
            raise ValueError("customer edge configuration")
        self.public_host=origin.removeprefix("https://");self.slots=threading.BoundedSemaphore(16)
        self.app_address="127.0.0.1";self.app_port=port;self.app_sni=SNI;self.app_tls=ctx
        self.assets=frozenset(assets);self.owner_only=False;self.budget_read=budget_read is True
        if key_gateway is not None and (type(key_gateway) is not KeyGateway or self.public_host!="smarton.4you-tech.com"):
            raise ValueError("distinct branded key gateway required")
        self.key_gateway=key_gateway;self.generations=generations
        super().__init__(bind,CustomerEdgeRequest)

def main():
    if os.environ.pop("SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE",None)!="1" or os.environ.get("PORT","8080")!="8080":
        raise ValueError("customer edge activation")
    origin=os.environ.get("SMARTON_ORIGIN")
    if origin not in ORIGINS:raise ValueError("customer origin")
    key_gate=os.environ.pop(KEY_GATE,None)
    if key_gate not in (None,"0","1"):raise ValueError("key gateway activation")
    key_gateway=load_key_gateway() if key_gate=="1" else None
    runtime=create_application()
    generations=PrivateGenerations(runtime,_ASSETS)
    try:public=CustomerEdge(("0.0.0.0",8080),origin,None,None,_ASSETS,generations=generations,budget_read=runtime.may_budget,key_gateway=key_gateway)
    except BaseException:generations.close();raise
    def stop(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try:public.serve_forever()
    except KeyboardInterrupt:pass
    finally:public.server_close();generations.close()
if __name__=="__main__":
    try:main()
    except Exception:
        import sys
        print("SMARTon customer edge runtime rejected",file=sys.stderr);sys.exit(1)
