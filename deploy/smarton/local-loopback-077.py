"""Explicit private owner loopback SNI relay; no TLS keys or credential data.

Two fixed destinations on already verified internal Docker edge; no arbitrary
Host, DNS routing, configurable backend, HTTP parsing, or public listener.
Owner shell verifies both exact containers, private networks and review gates.
TLS is end-to-end; the endpoints independently enforce HTTP host and OIDC.
"""
import os
import selectors
import socket
import socketserver
import sys
import threading
import time

LISTEN=("127.0.0.1",443)
ROUTES={"smarton.localhost":("172.29.241.2",8443),
        "smarton-owner-idp.localhost":("172.29.241.4",443)}
SLOTS=threading.BoundedSemaphore(32)
MAX_HELLO=32768
MAX_RECORD=16384
MAX_RECORDS=8
HELLO_SECONDS=5

class Rejected(ValueError):pass

def need(ok,reason="parse_bounds"):
    if not ok:raise Rejected(reason)

class Cursor:
    def __init__(self,data):self.data=data;self.pos=0
    def take(self,n):
        need(type(n) is int and n>=0 and self.pos+n<=len(self.data))
        result=self.data[self.pos:self.pos+n];self.pos+=n;return result
    def number(self,n):return int.from_bytes(self.take(n),"big")
    def remaining(self):return len(self.data)-self.pos
    def field(self,n):return self.take(self.number(n))

def hostname(hello):
    """Strictly parse one complete TLS ClientHello handshake, not arbitrary HTTP."""
    c=Cursor(hello)
    need(c.number(1)==1 and c.number(3)==c.remaining(),"handshake_length_or_type")
    need(c.take(2) in (b"\x03\x01",b"\x03\x02",b"\x03\x03"),"legacy_version")
    c.take(32)
    need(len(c.field(1))<=32,"session_id")
    cipher=c.field(2);need(len(cipher)>=2 and len(cipher)%2==0,"cipher_suites")
    compression=c.field(1);need(len(compression)>=1 and 0 in compression,"compression")
    ext=Cursor(c.field(2));need(c.remaining()==0,"extension_length")
    found=None;seen=set()
    while ext.remaining():
        kind=ext.number(2);data=ext.field(2)
        need(kind not in seen,"duplicate_extension");seen.add(kind)
        # Encrypted ClientHello is intentionally unsupported: do not infer an
        # inner hostname that this local relay cannot independently inspect.
        need(kind!=0xfe0d,"encrypted_clienthello")
        if kind==0:
            names=Cursor(data);entries=Cursor(names.field(2));need(names.remaining()==0,"sni_list_length")
            need(entries.number(1)==0,"sni_type")
            raw=entries.field(2);need(entries.remaining()==0 and 0<len(raw)<=253,"sni_entry_count_or_length")
            try:found=raw.decode("ascii")
            except UnicodeDecodeError:raise Rejected("sni_non_ascii") from None
            need(found in ROUTES,"sni_unknown")
    need(found is not None,"sni_absent")
    return found

def exact(sock,n,deadline):
    data=bytearray()
    while len(data)<n:
        left=deadline-time.monotonic();need(left>0,"hello_deadline")
        sock.settimeout(left)
        chunk=sock.recv(n-len(data));need(bool(chunk),"hello_eof");data.extend(chunk)
    return bytes(data)

def first_hello(sock):
    """Bounded read; retain exact original bytes for the chosen upstream."""
    deadline=time.monotonic()+HELLO_SECONDS
    wire=bytearray();data=bytearray();expected=None
    for _ in range(MAX_RECORDS):
        head=exact(sock,5,deadline)
        need(head[0]==22 and head[1]==3 and head[2] in (1,2,3),"record_header")
        size=int.from_bytes(head[3:5],"big")
        need(0<size<=MAX_RECORD and len(data)+size<=MAX_HELLO,"record_bounds")
        part=exact(sock,size,deadline)
        wire.extend(head);wire.extend(part);data.extend(part)
        if len(data)>=4:
            need(data[0]==1,"handshake_type")
            expected=4+int.from_bytes(data[1:4],"big")
            need(4<expected<=MAX_HELLO and len(data)<=expected,"hello_length")
            if len(data)==expected:return hostname(bytes(data)),bytes(wire)
    raise Rejected("record_count")

def connect_fixed(name):
    # No caller-supplied destination or hostname lookup. Both fixed literals.
    address=ROUTES[name]
    peer=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        peer.settimeout(5);peer.connect(address);return peer
    except BaseException:
        peer.close();raise

class Transfer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            name,prefix=first_hello(self.request)
            with connect_fixed(name) as peer:
                self.request.settimeout(10);peer.settimeout(10)
                peer.sendall(prefix)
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
        except (OSError,Rejected):pass

class Relay(socketserver.ThreadingTCPServer):
    address_family=socket.AF_INET
    allow_reuse_address=True
    daemon_threads=True
    request_queue_size=32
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
        raise SystemExit("explicit Linux/WSL private SNI relay only; no options")
    with Relay(LISTEN,Transfer,bind_and_activate=False) as service:
        service.server_bind()
        if os.geteuid()==0:
            os.setgroups([]);os.setgid(65534);os.setuid(65534)
            if os.geteuid()!=65534 or os.getegid()!=65534:raise RuntimeError("privilege drop")
        service.server_activate()
        print("fixed private SNI relay 127.0.0.1:443 active (two local sites only)",flush=True)
        service.serve_forever(poll_interval=.25)

if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:pass
    except Exception:raise SystemExit("fixed private SNI relay HOLD") from None

