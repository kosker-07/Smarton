"""Actual sterile two-port TLS and browser fixture, no real owner credentials."""
import base64,hashlib,importlib.util,json,os,socket,ssl,subprocess,tempfile,threading,unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

P=Path(__file__).resolve().parents[2]/"deploy/smarton/local-loopback-078.py"
s=importlib.util.spec_from_file_location("ports",P);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
NAMES=("smarton.localhost","smarton-owner-idp.localhost")

class ActualPorts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();root=Path(cls.temp.name)
        cls.pins=[];cls.certs={};cls.servers={};cls.relays={};cls.calls=[]
        def handler(expected):
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    cls.calls.append(expected)
                    if self.headers.get("Host") not in (expected,expected+":"+str(cls.relays[expected].server_address[1])):
                        self.send_error(421);return
                    body=("<html><body>exact-fixture-"+expected+"</body></html>").encode()
                    self.send_response(200);self.send_header("Content-Type","text/html");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
                def log_message(self,*args):pass
            return Handler
        for name in NAMES:
            cert,key=root/(name+".pem"),root/(name+".key")
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN="+name,"-addext","subjectAltName=DNS:"+name,"-addext","basicConstraints=critical,CA:TRUE"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            pub=subprocess.check_output(["openssl","x509","-in",str(cert),"-pubkey","-noout"])
            der=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=pub)
            cls.pins.append(base64.b64encode(hashlib.sha256(der).digest()).decode());cls.certs[name]=cert
            server=ThreadingHTTPServer(("127.0.0.1",0),handler(name))
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            cls.servers[name]=server
            relay=m.Relay(("127.0.0.1",0),server.server_address,bind_and_activate=True)
            cls.relays[name]=relay
            threading.Thread(target=server.serve_forever,daemon=True).start()
            threading.Thread(target=relay.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(cls):
        for x in [*cls.relays.values(),*cls.servers.values()]:x.shutdown();x.server_close()
        cls.temp.cleanup()
    def request(self,listener,name,trust,host=None):
        ctx=ssl.create_default_context(cafile=str(self.certs[trust]))
        with socket.create_connection(self.relays[listener].server_address,timeout=3) as raw:
            with ctx.wrap_socket(raw,server_hostname=name) as tls:
                tls.sendall(("GET / HTTP/1.0\r\nHost: "+(host or name)+"\r\n\r\n").encode())
                response=[]
                while True:
                    b=tls.recv(8192)
                    if not b:break
                    response.append(b)
                return b"".join(response)
    def test_fixed_deployment_map(self):
        self.assertEqual(m.FIXED,((("127.0.0.1",443),("172.29.241.2",8443)),(("127.0.0.1",8444),("172.29.241.4",443))))
    def test_both_exact_tls_ports(self):
        for name in NAMES:
            result=self.request(name,name,name)
            self.assertIn(b"200 OK",result);self.assertIn(("exact-fixture-"+name).encode(),result)
    def test_wrong_hostname_or_port_rejected_by_tls(self):
        before=len(self.calls)
        for listener,name in ((NAMES[0],NAMES[1]),(NAMES[1],NAMES[0]),(NAMES[0],"elsewhere.invalid")):
            with self.assertRaises(ssl.SSLError):self.request(listener,name,listener)
        self.assertEqual(len(self.calls),before)
    def test_wrong_http_host_does_not_change_listener_backend(self):
        response=self.request(NAMES[0],NAMES[0],NAMES[0],NAMES[1])
        self.assertIn(b"421",response);self.assertEqual(self.calls[-1],NAMES[0])
    def test_opaque_real_clienthello_with_ech_extension_stays_fixed(self):
        # ECH type authored on a genuine TLS ClientHello; verify exact raw
        # bytes reach only the listener's numeric local fixture backend.
        # This is a byte-transfer check, not successful fake ECH handshake.
        inp,out=ssl.MemoryBIO(),ssl.MemoryBIO()
        ctx=ssl.create_default_context(cafile=str(self.certs[NAMES[0]]))
        client=ctx.wrap_bio(inp,out,server_hostname=NAMES[0])
        with self.assertRaises(ssl.SSLWantReadError):client.do_handshake()
        wire=out.read();payload=wire[5:];self.assertEqual(len(payload),int.from_bytes(wire[3:5],"big"))
        pos=4+2+32
        for n in (1,2,1):
            size=int.from_bytes(payload[pos:pos+n],"big");pos+=n+size
        size=int.from_bytes(payload[pos:pos+2],"big");ext=payload[pos+2:];self.assertEqual(size,len(ext))
        ext+=bytes.fromhex("fe0d0000")
        altered=payload[:pos]+len(ext).to_bytes(2,"big")+ext
        altered=altered[:1]+(len(altered)-4).to_bytes(3,"big")+altered[4:]
        expected=wire[:3]+len(altered).to_bytes(2,"big")+altered
        with socket.socket() as backend:
            backend.bind(("127.0.0.1",0));backend.listen()
            with m.Relay(("127.0.0.1",0),backend.getsockname(),bind_and_activate=True) as relay:
                threading.Thread(target=relay.handle_request,daemon=True).start()
                with socket.create_connection(relay.server_address,timeout=3) as raw:
                    raw.sendall(expected);raw.shutdown(socket.SHUT_WR)
                    backend.settimeout(3);peer,_=backend.accept()
                    with peer:
                        peer.settimeout(3);data=bytearray()
                        while len(data)<len(expected):
                            chunk=peer.recv(len(expected)-len(data));self.assertTrue(chunk);data.extend(chunk)
                        self.assertEqual(bytes(data),expected)
    @unittest.skipUnless(os.environ.get("SMARTON_REQUIRE_BROWSER_078")=="1","hosted Chromium acceptance not requested")
    def test_actual_chromium_both_ports(self):
        before=len(self.calls)
        binary=os.environ.get("CHROME_PATH","/usr/bin/chromium")
        with tempfile.TemporaryDirectory(dir=self.temp.name) as profile:
            result=subprocess.run(["node",str(Path(__file__).with_name("private_ports_browser_078.mjs")),binary,profile,
                *[str(self.relays[n].server_address[1]) for n in NAMES],",".join(self.pins)],timeout=90,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if result.returncode!=0:
            try:print(json.dumps({"browserProofFailure":json.loads(result.stderr)},sort_keys=True))
            except (UnicodeError,ValueError):print('browserProofFailure: diagnostic unavailable')
            self.fail("actual Chromium CDP proof failed")
        proof=json.loads(result.stdout)
        self.assertEqual(proof,{"cases":[{"host":name,"dom":True,"httpsStatus":200,"certificateSubjectMatches":True} for name in NAMES],"outsideRequests":0,"actualChromium":True})
        self.assertEqual(set(self.calls[before:]),set(NAMES));print(json.dumps(proof,sort_keys=True))

if __name__=="__main__":unittest.main()
