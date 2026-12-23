"""Controlled actual TLS relay tests. No real issuer, owner or external routes."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import importlib.util
from pathlib import Path
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

P=Path(__file__).resolve().parents[2]/"deploy/smarton/local-loopback-077.py"
s=importlib.util.spec_from_file_location("sni_relay",P);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

class Backends:
    def __init__(self,root):
        self.servers={};self.certificates={};self.pins=[];self.calls=[];self.routes=[];self.rejections=[];self.hello_accepts=0;self.original_first_hello=m.first_hello
        for name in m.ROUTES:
            cert,key=root/(name+".pem"),root/(name+".key")
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),
                "-out",str(cert),"-days","1","-subj","/CN="+name,"-addext","subjectAltName=DNS:"+name,
                "-addext","basicConstraints=critical,CA:TRUE"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            pub=subprocess.check_output(["openssl","x509","-in",str(cert),"-pubkey","-noout"])
            der=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=pub)
            self.pins.append(base64.b64encode(hashlib.sha256(der).digest()).decode())
            self.certificates[name]=cert
            this=self
            def handler(expected):
                class Handler(BaseHTTPRequestHandler):
                    def do_GET(self):
                        this.calls.append(expected)
                        host=self.headers.get("Host","")
                        if host not in (expected,expected+":"+str(this.relay.server_address[1])):
                            self.send_error(421);return
                        content=("<html><body>exact-fixture-"+expected+"</body></html>").encode()
                        self.send_response(200);self.send_header("Content-Length",str(len(content)));self.send_header("Content-Type","text/html");self.end_headers();self.wfile.write(content)
                    def log_message(self,*args):pass
                return Handler
            server=ThreadingHTTPServer(("127.0.0.1",0),handler(name))
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            self.servers[name]=server
            threading.Thread(target=server.serve_forever,daemon=True).start()
        self.relay=m.Relay(("127.0.0.1",0),m.Transfer)
        self.override=patch.object(m,"connect_fixed",self.connect)
        self.override.start()
        self.hello_override=patch.object(m,"first_hello",self.observe_hello)
        self.hello_override.start()
        threading.Thread(target=self.relay.serve_forever,daemon=True).start()
    def observe_hello(self,sock):
        try:
            result=self.original_first_hello(sock);self.hello_accepts+=1;return result
        except m.Rejected as exc:
            allowed={"parse_bounds","handshake_length_or_type","legacy_version","session_id","cipher_suites","compression","extension_length","duplicate_extension","encrypted_clienthello","sni_list_length","sni_type","sni_entry_count_or_length","sni_non_ascii","sni_unknown","sni_absent","hello_deadline","hello_eof","record_header","record_bounds","handshake_type","hello_length","record_count"}
            self.rejections.append(str(exc) if str(exc) in allowed else "other_parser_denial")
            raise
        except OSError:
            self.rejections.append("socket_read_error");raise
    def connect(self,name):
        self.routes.append(name)
        return socket.create_connection(self.servers[name].server_address,timeout=3)
    def close(self):
        self.relay.shutdown();self.relay.server_close()
        for server in self.servers.values():server.shutdown();server.server_close()
        self.hello_override.stop()
        self.override.stop()
    def request(self,name,host=None,trust=None):
        context=ssl.create_default_context(cafile=str(self.certificates[trust or name]))
        with socket.create_connection(self.relay.server_address,timeout=3) as raw:
            with context.wrap_socket(raw,server_hostname=name) as tls:
                tls.sendall(("GET / HTTP/1.0\r\nHost: "+(name if host is None else host)+"\r\n\r\n").encode())
                parts=[]
                while True:
                    buf=tls.recv(8192)
                    if not buf:break
                    parts.append(buf)
                return b"".join(parts)
    
class ActualTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=tempfile.TemporaryDirectory();cls.b=Backends(Path(cls.root.name))
    @classmethod
    def tearDownClass(cls):
        cls.b.close();cls.root.cleanup()
    def test_both_exact_routes_and_certificates(self):
        for name in m.ROUTES:
            response=self.b.request(name)
            self.assertIn(b"200 OK",response);self.assertIn(("exact-fixture-"+name).encode(),response)
            self.assertEqual(self.b.routes[-1],name)
    def test_host_does_not_select_another_route(self):
        response=self.b.request("smarton.localhost","smarton-owner-idp.localhost")
        self.assertIn(b"421",response);self.assertEqual(self.b.routes[-1],"smarton.localhost")
    def test_unknown_sni_no_upstream(self):
        before=len(self.b.routes)
        with self.assertRaises((OSError,ssl.SSLError)):
            self.b.request("elsewhere.invalid",trust="smarton.localhost")
        self.assertEqual(len(self.b.routes),before)
    def test_wrong_trust_no_success(self):
        with self.assertRaises(ssl.SSLError):self.b.request("smarton-owner-idp.localhost",trust="smarton.localhost")
    def test_plain_http_rejected_before_upstream(self):
        before=len(self.b.routes)
        with socket.create_connection(self.b.relay.server_address,timeout=3) as raw:
            raw.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try:self.assertEqual(raw.recv(32),b"")
            except ConnectionResetError:pass
        self.assertEqual(len(self.b.routes),before)
    @unittest.skipUnless(os.environ.get("SMARTON_REQUIRE_BROWSER_077")=="1",
                         "Chromium separate hosted acceptance not requested")
    def test_chromium_both_hosts(self):
        import json
        binary=os.environ.get("CHROME_PATH","/usr/bin/chromium")
        helper=Path(__file__).with_name("private_sni_browser_077.mjs")
        start=len(self.b.routes);calls=len(self.b.calls);rejections=len(self.b.rejections);accepts=self.b.hello_accepts
        with tempfile.TemporaryDirectory(dir=self.root.name) as profile:
            result=subprocess.run(["node",str(helper),binary,profile,str(self.b.relay.server_address[1]),
                                   ",".join(self.b.pins)],timeout=90,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if result.returncode!=0:
            # Helper emits only bounded sanitized diagnostic JSON. Never raw
            # Chromium stderr or key values/arguments.
            try:
                diagnostic=json.loads(result.stderr.decode("utf-8").strip())
                print(json.dumps({"browserProofFailure":diagnostic},sort_keys=True))
            except (UnicodeError,ValueError):
                print(json.dumps({"browserProofFailure":{"returnCode":result.returncode,"diagnosticUnavailable":True}}))
            from collections import Counter
            print(json.dumps({"sterileRelayParserDiagnostic":{"rejectionCategories":dict(Counter(self.b.rejections[rejections:])),"helloAccepts":self.b.hello_accepts-accepts,"upstreamAttempts":len(self.b.routes)-start,"backendHTTPRequests":len(self.b.calls)-calls}},sort_keys=True))
            self.fail("actual Chromium CDP proof failed")
        proof=json.loads(result.stdout)
        self.assertEqual(proof,{"cases":[{"host":name,"dom":True,"httpsStatus":200,
                                         "certificateSubjectMatches":True} for name in m.ROUTES],
                                "outsideRequests":0,"actualChromium":True})
        self.assertEqual(set(self.b.routes[start:]),set(m.ROUTES))
        self.assertEqual(set(self.b.calls[calls:]),set(m.ROUTES))
        print(json.dumps(proof,sort_keys=True))
    def test_real_fragmented_clienthello_and_exact_wire(self):
        inp,out=ssl.MemoryBIO(),ssl.MemoryBIO()
        ctx=ssl.create_default_context(cafile=str(self.b.certificates["smarton.localhost"]))
        client=ctx.wrap_bio(inp,out,server_hostname="smarton.localhost")
        with self.assertRaises(ssl.SSLWantReadError):client.do_handshake()
        record=out.read();self.assertEqual(record[0],22)
        payload=record[5:];self.assertEqual(len(payload),int.from_bytes(record[3:5],"big"))
        chunks=[payload[:2],payload[2:20],payload[20:]]
        wire=b"".join(record[:3]+len(x).to_bytes(2,"big")+x for x in chunks)
        left,right=socket.socketpair()
        with left,right:
            left.sendall(wire);name,observed=m.first_hello(right)
            self.assertEqual(name,"smarton.localhost");self.assertEqual(observed,wire)

    def test_ech_extension_explicit_denial(self):
        # Authored extension on genuine local TLS ClientHello: no live traffic.
        inp,out=ssl.MemoryBIO(),ssl.MemoryBIO()
        ctx=ssl.create_default_context(cafile=str(self.b.certificates["smarton.localhost"]))
        conn=ctx.wrap_bio(inp,out,server_hostname="smarton.localhost")
        with self.assertRaises(ssl.SSLWantReadError):conn.do_handshake()
        original=out.read()[5:]
        c=m.Cursor(original);c.take(4+2+32);c.field(1);c.field(2);c.field(1)
        pos=c.pos;extensions=c.field(2);self.assertEqual(c.remaining(),0)
        ext=extensions+bytes.fromhex("fe0d0000")
        changed=original[:pos]+len(ext).to_bytes(2,"big")+ext
        changed=changed[:1]+(len(changed)-4).to_bytes(3,"big")+changed[4:]
        with self.assertRaisesRegex(m.Rejected,"encrypted_clienthello"):m.hostname(changed)

if __name__=="__main__":unittest.main()


