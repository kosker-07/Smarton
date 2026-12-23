"""Explicit owner-private two fixed loopback ports. End-to-end TLS, ECH opaque.

The owner shell verifies both exact isolated containers before launch. The
listener endpoint selects a fixed private backend; no Host, SNI, HTTP data,
DNS, arbitrary route, configurable upstream or external network access.
"""
from contextlib import ExitStack
import os
import selectors
import socket
import socketserver
import sys
import threading

FIXED=((("127.0.0.1",443),("172.29.241.2",8443)),
       (("127.0.0.1",8444),("172.29.241.4",443)))
SLOTS=threading.BoundedSemaphore(32)

class Transfer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            # Backend is selected at trusted listener construction, never by
            # any request bytes. Numeric IPv4 socket has no DNS resolver.
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as peer:
                peer.settimeout(5);peer.connect(self.server.backend)
                self.request.settimeout(10);peer.settimeout(10)
                with selectors.DefaultSelector() as io:
                    io.register(self.request,selectors.EVENT_READ,peer)
                    io.register(peer,selectors.EVENT_READ,self.request)
                    while io.get_map():
                        waiting=io.select(120)
                        if not waiting:return
                        for key,_ in waiting:
                            chunk=key.fileobj.recv(65536)
                            if chunk:key.data.sendall(chunk)
                            else:
                                io.unregister(key.fileobj)
                                try:key.data.shutdown(socket.SHUT_WR)
                                except OSError:pass
        except OSError:pass

class Relay(socketserver.ThreadingTCPServer):
    address_family=socket.AF_INET
    allow_reuse_address=True
    daemon_threads=True
    request_queue_size=32
    def __init__(self,listener,backend,*,bind_and_activate=False):
        self.backend=backend
        super().__init__(listener,Transfer,bind_and_activate=bind_and_activate)
    def process_request(self,request,address):
        if not SLOTS.acquire(blocking=False):
            self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:SLOTS.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:SLOTS.release()
    def handle_error(self,request,address):pass

def main():
    if len(sys.argv)!=1 or not sys.platform.startswith("linux"):
        raise SystemExit("explicit Linux/WSL fixed private ports only; no options")
    # Bind both exact ports before activating either. If one is occupied,
    # close the other fd, fail closed, never terminate someone else's server.
    with ExitStack() as stack:
        services=[]
        for listener,backend in FIXED:
            server=stack.enter_context(Relay(listener,backend))
            server.server_bind();services.append(server)
        if os.geteuid()==0:
            os.setgroups([]);os.setgid(65534);os.setuid(65534)
            if os.geteuid()!=65534 or os.getegid()!=65534:raise RuntimeError("privilege drop")
        for server in services:server.server_activate()
        print("fixed private TLS relays 127.0.0.1:443 and :8444 active (no public listener)",flush=True)
        with selectors.DefaultSelector() as selector:
            for server in services:selector.register(server,selectors.EVENT_READ)
            while True:
                for key,_ in selector.select():
                    key.fileobj._handle_request_noblock()

if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:pass
    except Exception:raise SystemExit("fixed private TLS relays HOLD") from None
