"""Actual loopback HTTPS + mutually authenticated private hop, fictional identities only."""
import hashlib,http.client,ssl,subprocess,tempfile,threading,unittest
from pathlib import Path
from internal.runtime.railway_mtls_customer import CustomerReadOnlyBoundary
from internal.runtime import railway_owner_ingress_081 as gw

def openssl(*args):
    subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def certificates(root):
    ca=root/"ca.crt";key=root/"ca.key";p={}
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-keyout",key,"-out",ca,"-subj","/CN=Disposable CA","-addext","basicConstraints=critical,CA:TRUE")
    for role,host,eku in (("public",gw.BRAND_HOST,"serverAuth"),("private","private.localhost","serverAuth"),("gateway","gateway.localhost","clientAuth"),("rogue","rogue.localhost","clientAuth")):
        k=root/(role+".key");csr=root/(role+".csr");crt=root/(role+".crt");ext=root/(role+".ext")
        ext.write_text("subjectAltName=DNS:"+host+"\nextendedKeyUsage="+eku+"\nbasicConstraints=CA:FALSE\n")
        openssl("req","-new","-newkey","rsa:2048","-nodes","-keyout",k,"-out",csr,"-subj","/CN="+host)
        openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",key,"-CAcreateserial","-days","1","-out",crt,"-extfile",ext)
        p[role]=(crt,k)
    return ca,p

def server(pair,ca=None):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(*pair)
    if ca:ctx.load_verify_locations(cafile=ca);ctx.verify_mode=ssl.CERT_REQUIRED
    return ctx

def client(ca,pair=None):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_verify_locations(cafile=ca)
    if pair:ctx.load_cert_chain(*pair)
    return ctx

class ActualGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.ca,cls.pairs=certificates(Path(cls.tmp.name));cls.seen=[]
        def app(env,start):
            cls.seen.append((env["HTTP_HOST"],env["PATH_INFO"],env["wsgi.url_scheme"],env.get("HTTP_X_FORWARDED_PROTO")))
            start("200 OK",[("Content-Length","0")]);return [b""]
        boundary=CustomerReadOnlyBoundary(app,"https://"+gw.BRAND_HOST,{"/customer/main.mjs"})
        pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cls.pairs["gateway"][0].read_text())).hexdigest()
        cls.private=gw.PrivateApp(("127.0.0.1",0),server(cls.pairs["private"],cls.ca),pin,boundary,{"/customer/main.mjs"})
        cls.public=gw.PublicGateway(("127.0.0.1",0),server(cls.pairs["public"]),app_address="127.0.0.1",
          app_port=cls.private.server_address[1],app_sni="private.localhost",app_tls=client(cls.ca,cls.pairs["gateway"]),assets={"/customer/main.mjs"})
        for srv in (cls.private,cls.public):threading.Thread(target=srv.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(cls):
        for srv in (cls.public,cls.private):srv.shutdown();srv.server_close()
        cls.tmp.cleanup()
    def request(self,path,host=gw.BRAND_HOST,method="GET",priv=False,pair=None,extra=None):
        srv=self.private if priv else self.public
        c=gw.NumericHTTPS("127.0.0.1",srv.server_address[1],"private.localhost" if priv else gw.BRAND_HOST,client(self.ca,pair))
        try:
            c.request(method,path,headers={"Host":host,**(extra or {})});r=c.getresponse();r.read();return r.status
        finally:c.close()
    def test_real_tls_customer_and_stripped_forwarded_header(self):
        before=len(self.seen)
        self.assertEqual(self.request("/login",extra={"X-Forwarded-Proto":"http","X-Smarton-Gateway":"fake"}),200)
        self.assertEqual(self.seen[before:],[(gw.BRAND_HOST,"/login","https",None)])
    def test_exact_customer_host_and_owner_admin_queue_denied(self):
        before=len(self.seen)
        self.assertEqual(self.request("/login",host=gw.PANEL_HOST),403)
        self.assertEqual(self.request("/login",host="bad.example"),421)
        for route in ("/owner/login","/v1/jobs","/v1/admin/provider-key/status","/v1/session/status?tenant=other"):
            self.assertEqual(self.request(route),404)
        self.assertEqual(len(self.seen),before)
    def test_rogue_client_cert_and_missing_cert_denied(self):
        before=len(self.seen)
        self.assertEqual(self.request("/login",priv=True,pair=self.pairs["rogue"]),403)
        with self.assertRaises((ssl.SSLError,ConnectionResetError,http.client.RemoteDisconnected)):
            self.request("/login",priv=True)
        self.assertEqual(len(self.seen),before)
if __name__=="__main__":unittest.main()
