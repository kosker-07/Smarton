"""Candidate customer package: fixture-only certificate and edge composition."""
import base64,datetime,importlib.util,json,os,pathlib,tempfile,threading,http.client,unittest,socket,ssl
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.runtime.launch import load_configuration,_ROLES
from internal.runtime.railway_mtls_customer import CustomerReadOnlyBoundary
from internal.runtime.customer_private_tls import tls_contexts,SNI
from internal.runtime.railway_customer_mtls_main import CustomerPrivate,CustomerEdge,PrivateGenerations,ROTATE_SECONDS,MAX_AGE_SECONDS,RETRY_SECONDS

spec=importlib.util.spec_from_file_location("entry",pathlib.Path(__file__).parents[2]/"deploy/smarton/railway-customer-mtls-entry.py")
entry=importlib.util.module_from_spec(spec);spec.loader.exec_module(entry)
enc=lambda b:base64.b64encode(b).decode()
now=datetime.datetime.now(datetime.timezone.utc)
def name(v):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,v)])
def key():return ec.generate_private_key(ec.SECP256R1())
def pem(k):return k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
def cert(role,issuer,k,signer,ca=False):
    b=x509.CertificateBuilder().subject_name(name(role)).issuer_name(name(issuer)).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
    if not ca:b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
    return b.sign(signer,hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
def parse(role):
    return {"host":"smarton-db.railway.internal","port":"5432","dbname":"smarton","user":role,"password":"fixture-"+role,"sslmode":"verify-full","sslrootcert":"/run/secrets/smarton-db-ca.pem","connect_timeout":"5"}

class PackageInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        roles=(*_ROLES,"oidc_challenge_runtime","browser_session_runtime")
        rootkey=key();ca=cert("fixture","fixture",rootkey,rootkey,True)
        cls.env={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1","SMARTON_ORIGIN":"https://smarton.4you-tech.com","SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt","SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0",entry.CA_KEY:enc(ca),
          "SMARTON_CUSTOMER_OIDC_POLICY_B64":enc(json.dumps({"provider_ref":"smarton-customer","issuer":"https://customer.example.invalid"}).encode()),
          "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":enc(b"fictional-secret"),
          "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":enc(b"a"*32),"SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":enc(b"b"*32),
          **{"SMARTON_DB_"+r.upper():r for r in roles}}
        cls.roles=roles
        for role in roles:
            k=key();cls.env[entry.PREFIX+role.upper()+"_CERT_B64"]=enc(cert(role,"fixture",k,rootkey))
            cls.env[entry.PREFIX+role.upper()+"_KEY_B64"]=enc(pem(k))
    def read(self,e):return entry.inventory(e,load_configuration,parse)
    def test_exact_dynamic_inventory_and_private_files(self):
        ca,pairs,identity,remove=self.read(self.env)
        self.assertEqual(set(pairs),set(self.roles));self.assertNotIn(entry.EDGE,remove)
        self.assertEqual(len(identity),4)
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            entry.materialize(root,ca,pairs,identity)
            for p in [root/"smarton-db-ca.pem",*[(root/"roles"/(r+s)) for r in pairs for s in (".crt",".key")],*[root/n for n in identity]]:
                self.assertEqual(p.stat().st_mode&0o777,0o400)
            entry.materialize(root,ca,pairs,identity)
            outsider=root/"unexpected";outsider.write_text("fixture")
            with self.assertRaises(ValueError):entry.materialize(root,ca,pairs,identity)
    def test_owner_and_provider_and_extra_cert_blocked(self):
        for extra in ({"SMARTON_OWNER_USERNAME":"owner"},{"OPENAI_API_KEY":"fake"},{"SMARTON_RAILWAY_DB_CLIENT_ADMIN_CERT_B64":"fake"},{"PYTHONPATH":"/tmp"}):
            with self.subTest(extra=list(extra)),self.assertRaises((RuntimeError,ValueError)):self.read(self.env|extra)
    def test_bad_pair_missing_and_wrong_identity_policy(self):
        a,b=self.roles[:2];key_a=entry.PREFIX+a.upper()+"_KEY_B64";key_b=entry.PREFIX+b.upper()+"_KEY_B64"
        bad=(self.env|{key_a:self.env[key_b]},{k:v for k,v in self.env.items() if k!=key_a},
             self.env|{"SMARTON_CUSTOMER_OIDC_POLICY_B64":enc(b'{"provider_ref":"owner","issuer":"https://idp.invalid"}')},
             self.env|{"SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":self.env["SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64"]})
        for e in bad:
            with self.assertRaises((RuntimeError,ValueError)):self.read(e)
    def test_no_overwrite_or_symlink(self):
        ca,pairs,identity,_=self.read(self.env)
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);target=root/"outside";target.write_text("unchanged")
            (root/"smarton-db-ca.pem").symlink_to(target)
            with self.assertRaises(ValueError):entry.materialize(root,ca,pairs,identity)
            self.assertEqual(target.read_text(),"unchanged")

class ProcessEdge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();sc,cc,pin=tls_contexts(pathlib.Path(cls.tmp.name))
        cls.seen=[]
        def app(env,start):
            cls.seen.append((env["PATH_INFO"],env["wsgi.url_scheme"],env["HTTP_HOST"]))
            start("200 OK",[("Content-Length","0")]);return [b""]
        cls.private=CustomerPrivate(("127.0.0.1",0),sc,pin,CustomerReadOnlyBoundary(app,"https://smarton.4you-tech.com",set()),set())
        cls.edge=CustomerEdge(("127.0.0.1",0),"https://smarton.4you-tech.com",cls.private.server_port,cc,set())
        for s in (cls.edge,cls.private):threading.Thread(target=s.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(cls):
        for s in (cls.edge,cls.private):s.shutdown();s.server_close()
        cls.tmp.cleanup()
    def request(self,path,host="smarton.4you-tech.com"):
        c=http.client.HTTPConnection("127.0.0.1",self.edge.server_port,timeout=5)
        try:
            c.request("GET",path,headers={"Host":host,"X-Forwarded-Proto":"fake"});resp=c.getresponse();resp.read();return resp.status
        finally:c.close()
    def test_actual_private_tls_hop(self):
        before=len(self.seen);self.assertEqual(self.request("/login"),200)
        self.assertEqual(self.seen[before:],[("/login","https","smarton.4you-tech.com")])
    def test_liveness_without_broad_route_or_false_readiness(self):
        before=len(self.seen)
        self.assertEqual(self.request("/health","healthcheck.railway.app"),200)
        self.assertEqual(self.request("/ready","healthcheck.railway.app"),421)
        self.assertEqual(self.request("/owner/login"),404)
        self.assertEqual(self.request("/v1/jobs"),404)
        self.assertEqual(self.request("/login","smarton-app-production.up.railway.app"),421)
        self.assertEqual(len(self.seen),before)
class GenerationRotation(unittest.TestCase):
    def setUp(self):
        self.wall=1000000;self.mono=100
        self.entered=threading.Event();self.resume=threading.Event()
        def app(env,start):
            if env.get("PATH_INFO")=="/customer/":
                self.entered.set()
                if not self.resume.wait(3):raise RuntimeError("fixture timeout")
            start("200 OK",[("Content-Length","0")]);return [b""]
        self.manager=PrivateGenerations(CustomerReadOnlyBoundary(app,"https://smarton.4you-tech.com",set()),set(),wall=lambda:self.wall,mono=lambda:self.mono)
        self.edge=CustomerEdge(("127.0.0.1",0),"https://smarton.4you-tech.com",None,None,set(),generations=self.manager)
        threading.Thread(target=self.edge.serve_forever,daemon=True).start()
    def tearDown(self):
        self.edge.shutdown();self.edge.server_close();self.manager.close()
    def request(self,path="/login",host="smarton.4you-tech.com"):
        c=http.client.HTTPConnection("127.0.0.1",self.edge.server_port,timeout=5)
        try:
            c.request("GET",path,headers={"Host":host});r=c.getresponse();r.read();return r.status
        finally:c.close()
    def handshake(self,ctx,g):
        raw=socket.create_connection(("127.0.0.1",g.server.server_port),timeout=2)
        try:
            with ctx.wrap_socket(raw,server_hostname=SNI) as ss:
                peer=ss.getpeercert(binary_form=True)
                ss.sendall(b"GET /login HTTP/1.1\r\nHost: smarton.4you-tech.com\r\nConnection: close\r\n\r\n")
                self.assertIn(b"200 OK",ss.recv(4096))
                while ss.recv(4096):pass
                return peer
        finally:raw.close()
    def test_actual_tls_rotates_and_does_not_rebind_active_generation(self):
        g=self.manager.acquire()
        try:
            oldcert=self.handshake(g.client_tls,g)
            self.assertEqual(self.request(),200)
            self.mono+=ROTATE_SECONDS
            self.assertEqual(self.request(),200)
            new=self.manager.acquire()
            try:
                self.assertIsNot(new,g);self.assertTrue(g.retired)
                self.assertNotEqual(new.server.server_port,g.server.server_port)
                self.assertNotEqual(oldcert,self.handshake(new.client_tls,new))
                self.assertEqual(oldcert,self.handshake(g.client_tls,g))
                with self.assertRaises(ssl.SSLError):self.handshake(g.client_tls,new)
                with self.assertRaises(ssl.SSLError):self.handshake(new.client_tls,g)
                self.assertEqual(self.request("/owner/login"),404)
            finally:self.manager.release(new)
        finally:self.manager.release(g)
    def test_failed_renewal_is_bounded_then_fails_closed_and_recovers(self):
        original=self.manager.current
        self.mono+=ROTATE_SECONDS
        with patch.object(self.manager,"_new",side_effect=OSError("fixture")) as fail:
            self.assertEqual(self.request(),200)
            self.assertIs(self.manager.current,original)
            self.assertEqual(self.request(),200);self.assertEqual(fail.call_count,1)
            self.wall+=MAX_AGE_SECONDS
            self.assertEqual(self.request(),503)
            self.assertEqual(self.request("/health","healthcheck.railway.app"),503)
            self.mono+=RETRY_SECONDS
            self.assertEqual(self.request(),503);self.assertEqual(fail.call_count,2)
        self.mono+=RETRY_SECONDS
        self.assertEqual(self.request(),200)
        self.assertIsNot(self.manager.current,original)
    def test_inflight_public_request_finishes_across_rotation(self):
        old=self.manager.current;results=[]
        t=threading.Thread(target=lambda:results.append(self.request("/customer/")))
        t.start()
        try:
            self.assertTrue(self.entered.wait(2));self.assertEqual(old.users,1)
            self.mono+=ROTATE_SECONDS
            self.assertEqual(self.request(),200)
            self.assertTrue(old.retired);self.assertEqual(old.users,1)
            self.assertIsNot(self.manager.current,old)
        finally:
            self.resume.set();t.join(5)
        self.assertEqual(results,[200])
        self.assertEqual(old.users,0)
        # Old listener must close after the last lease, without restarting
        # the public listener or changing the new trust generation.
        done=threading.Event()
        for _ in range(40):
            if old.server.socket.fileno()==-1:break
            done.wait(.05)
        self.assertEqual(old.server.socket.fileno(),-1)
        self.assertEqual(self.request(),200)

    def test_parallel_leases_use_exact_same_published_generation(self):
        old=self.manager.acquire()
        try:
            self.mono+=ROTATE_SECONDS
            barrier=threading.Barrier(5);results=[];errors=[]
            def check():
                try:
                    barrier.wait(3);g=self.manager.acquire()
                    try:results.append((g.server.server_port,self.handshake(g.client_tls,g)))
                    finally:self.manager.release(g)
                except Exception as e:errors.append(str(e))
            ts=[threading.Thread(target=check) for _ in range(5)]
            for t in ts:t.start()
            for t in ts:t.join(5)
            self.assertFalse(errors);self.assertEqual(len(results),5)
            self.assertTrue(all(r==results[0] for r in results))
            self.assertNotEqual(results[0][0],old.server.server_port)
            self.assertEqual(old.users,1)
        finally:self.manager.release(old)

if __name__=="__main__":unittest.main()
