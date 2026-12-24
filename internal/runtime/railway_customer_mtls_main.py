"""Separate customer runtime process for a reviewed Railway HTTPS edge.

The existing owner service is never started by this module. Only deploy after
the actual IdP, dedicated roles, non-conflicting route, and external HTTPS are
approved and independently verified.
"""
import os,signal,tempfile,threading
from pathlib import Path
from http.server import ThreadingHTTPServer
from socketserver import ThreadingMixIn
from .railway_mtls_customer import create_application, ORIGINS
from .railway_owner_ingress_081 import PrivateApp, PublicRequest, _tls_client
from .customer_private_tls import tls_contexts,SNI
from .customer import _ASSETS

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
        super().__init__(bind,ctx,pin,runtime,assets,owner_only=False)

class CustomerEdgeRequest(PublicRequest):
    def _forward(self):
        hosts=self.headers.get_all("Host") or []
        # Railway internal liveness only; service is listening exclusively
        # after full application construction, not a claim of MVP readiness.
        if hosts==["healthcheck.railway.app"] and self.command=="GET" and self.path=="/health":
            self.send_response_only(200);self.send_header("Content-Length","0")
            self.send_header("Cache-Control","no-store");self.send_header("Connection","close")
            self.end_headers();self.close_connection=True;return
        if hosts!=[self.server.public_host]:return self._reject(421)
        return self._forward_untrusted()
    do_GET=_forward;do_HEAD=_forward;do_POST=_forward

class CustomerEdge(Bounded,ThreadingHTTPServer):
    def __init__(self,bind,origin,port,ctx,assets):
        if origin not in ORIGINS or not _tls_client(ctx):
            raise ValueError("customer edge configuration")
        self.public_host=origin.removeprefix("https://");self.slots=threading.BoundedSemaphore(16)
        self.app_address="127.0.0.1";self.app_port=port;self.app_sni=SNI;self.app_tls=ctx
        self.assets=frozenset(assets);self.owner_only=False
        super().__init__(bind,CustomerEdgeRequest)

def main():
    if os.environ.pop("SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE",None)!="1" or os.environ.get("PORT","8080")!="8080":
        raise ValueError("customer edge activation")
    origin=os.environ.get("SMARTON_ORIGIN")
    if origin not in ORIGINS:raise ValueError("customer origin")
    runtime=create_application()
    with tempfile.TemporaryDirectory(prefix="smarton-customer-loopback-") as directory:
        sc,cc,pin=tls_contexts(Path(directory))
        private=CustomerPrivate(("127.0.0.1",0),sc,pin,runtime,_ASSETS)
        try:public=CustomerEdge(("0.0.0.0",8080),origin,private.server_port,cc,_ASSETS)
        except BaseException:private.server_close();raise
        def stop(*_):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop)
        threading.Thread(target=private.serve_forever,daemon=True).start()
        try:public.serve_forever()
        except KeyboardInterrupt:pass
        finally:public.server_close();private.shutdown();private.server_close()
if __name__=="__main__":
    try:main()
    except Exception:
        import sys
        print("SMARTon customer edge runtime rejected",file=sys.stderr);sys.exit(1)
