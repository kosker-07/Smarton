"""Fixed local TLS byte relay; no TLS keys, no credential handling, no logs.

Only explicit foreground operation on Linux/WSL host after owner approval.
Both Docker networks remain internal. No configurable route or listener.
"""
import os, selectors, socket, socketserver, sys, threading

LISTEN=('127.0.0.1',443)
UPSTREAM=('172.29.241.2',8443)
SLOTS=threading.BoundedSemaphore(32)

class Transfer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection(UPSTREAM,timeout=5) as peer:
                self.request.settimeout(10);peer.settimeout(10)
                with selectors.DefaultSelector() as io:
                    io.register(self.request,selectors.EVENT_READ,peer)
                    io.register(peer,selectors.EVENT_READ,self.request)
                    while io.get_map():
                        waiting=io.select(120)
                        if not waiting:return
                        for key,_ in waiting:
                            chunk=key.fileobj.recv(65536)
                            if chunk:
                                key.data.sendall(chunk)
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
    def process_request(self,request,client_address):
        # Reserve the bounded slot before ThreadingMixIn spawns any thread.
        if not SLOTS.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:super().process_request(request,client_address)
        except BaseException:
            SLOTS.release()
            raise
    def process_request_thread(self,request,client_address):
        try:super().process_request_thread(request,client_address)
        finally:SLOTS.release()
    def handle_error(self,request,client_address):pass

def main():
    if len(sys.argv)!=1 or not sys.platform.startswith('linux'):
        raise SystemExit('explicit Linux/WSL foreground relay only; no options')
    with Relay(LISTEN,Transfer,bind_and_activate=False) as service:
        service.server_bind()
        # Privileged bind only; no privileged socket forwarding or file access.
        # No external identity, key, firewall or service management required.
        if os.geteuid()==0:
            os.setgroups([]);os.setgid(65534);os.setuid(65534)
            if os.geteuid()!=65534 or os.getegid()!=65534:raise RuntimeError('privilege drop')
        service.server_activate()
        print('fixed local TLS relay 127.0.0.1:443 active (no public listener)',flush=True)
        service.serve_forever(poll_interval=.25)

if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:pass
    except Exception:raise SystemExit('fixed local TLS relay HOLD')
