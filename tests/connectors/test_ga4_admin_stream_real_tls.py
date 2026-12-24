"""The GA4 Admin GET against a real TLS server on this machine.

Only the way to the address is changed: a connect to the fixed host lands on 127.0.0.1, and the
trusted authorities come from a file made here. The product's transport, http.client, the
certificate check and the name check are the real ones. No Google server is contacted.
"""
import contextlib,json,os,socket,ssl,threading,time,unittest
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding,NoEncryption,PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID
from internal.contracts.service import Context
from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier,HOST,MAX_RESPONSE
from internal.connectors.ga4_live import Binding,SCOPE,ScopedToken
from internal.connectors.marketing_reports import GOOGLE,MarketingBinding
from internal.connectors.read_broker import Grant

PATH="/v1beta/properties/222/dataStreams/333"
def authority(name):
    key=ec.generate_private_key(ec.SECP256R1());return key,x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
def certificate(issuer,name=None,days=1):
    """Without a name: the authority's own certificate. A negative number of days: already over."""
    signer,signed_by=issuer;now=datetime.now(timezone.utc);ca=name is None;key=signer if ca else ec.generate_private_key(ec.SECP256R1())
    b=(x509.CertificateBuilder().subject_name(signed_by if ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])).issuer_name(signed_by).public_key(key.public_key())
       .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=3)).not_valid_after(now+timedelta(days=days)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),True)
       .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False)
       .add_extension(x509.KeyUsage(not ca,False,False,False,False,ca,ca,False,False),True))
    if not ca:b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
    return b.sign(signer,hashes.SHA256()).public_bytes(Encoding.PEM),key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())

class Server:
    """One listener; it keeps every request byte it receives, for every connection."""
    def __init__(self,folder,cert,key):
        (folder/"server.pem").write_bytes(cert+key);self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.tls.load_cert_chain(folder/"server.pem")
        self.listener=socket.create_server(("127.0.0.1",0));self.listener.settimeout(.2);self.port=self.listener.getsockname()[1]
        self.reply=b"";self.requests=[];self.failed=[];self.shaken=threading.Event();self.answered=threading.Event();self.done=False
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def run(self):
        while not self.done:
            try:raw,_=self.listener.accept()
            except (TimeoutError,OSError):continue
            raw.settimeout(5)
            try:conn=self.tls.wrap_socket(raw,server_side=True)
            except OSError as exc:self.failed.append(type(exc).__name__);raw.close();continue
            got=b"";self.shaken.set()
            with conn:
                try:
                    while b"\r\n\r\n" not in got:
                        block=conn.recv(65536)
                        if not block:break
                        got+=block
                    if b"\r\n\r\n" in got:
                        conn.sendall(self.reply);self.answered.set();conn.settimeout(.3)
                        # Anything after the head would be a body, which this call never has.
                        with contextlib.suppress(OSError):got+=conn.recv(65536)
                except OSError:pass
                self.requests.append(got)
    def close(self):self.done=True;self.thread.join(timeout=8);self.listener.close()

def answer(body,status="200 OK",length=None,more=""):
    return f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(body) if length is None else length}\r\n{more}Connection: close\r\n\r\n".encode()+body

class RealTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=authority("fixture authority");cls.root_pem=certificate(cls.root)[0];cls.good=certificate(cls.root,HOST)
    def setUp(self):
        now=int(time.time());self.approved=True;self.connects=[];self.real=socket.create_connection
        self.binding=Binding(MarketingBinding("t",GOOGLE,"acct","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","Europe/Istanbul","EUR",3,8),"s","ga4-approved",1)
        self.grant=Grant("t","s",GOOGLE,"acct",frozenset({"property:read:sessions"}),True,True,now+600,8);self.context=Context("t","s",True,False)
        self.token=ScopedToken("fixture-token-not-real-0123",SCOPE,now+600,"ga4-approved")
        self.android={"name":PATH.removeprefix("/v1beta/"),"type":"ANDROID_APP_DATA_STREAM","displayName":"Fictional","androidAppStreamData":{"firebaseAppId":"1:111:android:af1200","packageName":"com.fixture.app"}}
    def connect(self,address,*args,**kwargs):
        self.connects.append(address)
        if address!=(HOST,443):raise AssertionError("connect to another address")
        return self.real(("127.0.0.1",self.server.port),*args,**kwargs)
    @contextlib.contextmanager
    def world(self,reply=None,cert=None,trusted=None,env={}):
        """A server with this certificate, and a client that trusts only this authority."""
        with TemporaryDirectory() as name:
            folder=Path(name);(folder/"none").mkdir();(folder/"ca.pem").write_bytes(trusted or self.root_pem);self.server=Server(folder,*(cert or self.good))
            self.server.reply=reply if reply is not None else answer(json.dumps(self.android).encode())
            try:
                with patch.dict(os.environ,{"SSL_CERT_FILE":str(folder/"ca.pem"),"SSL_CERT_DIR":str(folder/"none"),**env}),patch("socket.create_connection",self.connect):yield self.server
            finally:self.server.close()
    def verify(self,binding=None,authorize=None):
        return GA4AdminStreamVerifier(lambda ref:self.token,authorize or (lambda *_:self.approved),enabled=True).verify(self.context,binding or self.binding,self.grant)
    def refused(self,**kwargs):
        with self.assertRaises(ValueError) as caught:self.verify(**kwargs)
        error=caught.exception;self.assertEqual(str(error),"GA4 stream setup unavailable");self.assertTrue(error.__suppress_context__)
        self.assertNotIn(self.token.value,repr(error));self.assertEqual(self.connects,[(HOST,443)])
    def test_exact_android_and_ios(self):
        ios=replace(self.binding,inventory=replace(self.binding.inventory,platform="iOS",firebase_app_id="1:111:ios:ace123",app_id="com.fixture.ios"))
        other={"name":PATH.removeprefix("/v1beta/"),"type":"IOS_APP_DATA_STREAM","iosAppStreamData":{"firebaseAppId":"1:111:ios:ace123","bundleId":"com.fixture.ios"}}
        for binding,body in ((self.binding,self.android),(ios,other)):
            self.connects=[]
            with self.subTest(platform=binding.inventory.platform),self.world(answer(json.dumps(body).encode())) as server:
                proof=self.verify(binding);server.close()
                self.assertTrue(proof.fixed_transport);self.assertEqual(proof.binding_sha256,binding.inventory.fingerprint);self.assertNotIn(self.token.value,repr(proof))
                self.assertEqual((len(server.requests),self.connects,server.failed),(1,[(HOST,443)],[]))
                head,_,body_sent=server.requests[0].partition(b"\r\n\r\n");lines=head.decode("ascii").split("\r\n")
                self.assertEqual((lines[0],body_sent),("GET "+PATH+" HTTP/1.1",b""))
                self.assertEqual(sorted(lines[1:]),sorted(["Host: "+HOST,"Authorization: Bearer "+self.token.value,"Accept: application/json","Accept-Encoding: identity"]))
    def test_a_server_that_is_not_proven_gets_no_request(self):
        stranger=authority("somebody else")
        for name,cert,trusted in (("unknown authority",None,certificate(stranger)[0]),("signed by a stranger",certificate(stranger,HOST),None),("another name",certificate(self.root,"analyticsdata.googleapis.com"),None),("certificate is over",certificate(self.root,HOST,-1),None)):
            self.connects=[]
            with self.subTest(name),self.world(cert=cert,trusted=trusted) as server:
                self.refused();server.close();self.assertEqual(b"".join(server.requests),b"")
    def test_wrong_answers_are_refused_after_one_request(self):
        good=json.dumps(self.android).encode();changed=lambda **k:answer(json.dumps(self.android|k).encode())
        for name,reply in (("redirect",answer(b"","302 Found",more="Location: https://"+HOST+PATH+"\r\n")),("moved for good",answer(good,"308 Permanent Redirect",more="Location: https://"+HOST+"/v1beta/other\r\n")),
                ("not allowed",answer(b"{}","403 Forbidden")),("too large",answer(b" "*MAX_RESPONSE+good)),("shorter than announced",answer(good,length=len(good)+5)),("longer than announced",answer(good,length=len(good)-5)),
                ("another property",changed(name="properties/999/dataStreams/333")),("another stream",changed(name="properties/222/dataStreams/334")),("another kind",changed(type="IOS_APP_DATA_STREAM")),
                ("another app",changed(androidAppStreamData={"firebaseAppId":"1:111:android:af1200","packageName":"com.fixture.other"})),("another Firebase app",changed(androidAppStreamData={"firebaseAppId":"1:111:android:ffffff","packageName":"com.fixture.app"})),
                ("empty",answer(b"")),("a list of streams",answer(json.dumps({"dataStreams":[self.android]}).encode()))):
            self.connects=[]
            with self.subTest(name),self.world(reply) as server:
                self.refused();server.close();self.assertEqual(len(server.requests),1)
    def test_a_proxy_in_the_environment_is_not_used(self):
        with socket.create_server(("127.0.0.1",0)) as proxy:
            proxy.settimeout(.3);where="http://127.0.0.1:"+str(proxy.getsockname()[1])
            with self.world(env={k:where for k in ("HTTPS_PROXY","https_proxy","ALL_PROXY","all_proxy","HTTP_PROXY","http_proxy")}) as server:
                self.assertTrue(self.verify().fixed_transport);server.close();self.assertEqual((len(server.requests),self.connects),(1,[(HOST,443)]))
            with self.assertRaises(TimeoutError):proxy.accept()
    def test_right_taken_back_after_the_handshake_sends_nothing(self):
        asked=[]
        with self.world() as server:
            def authorize(*_):
                # The third question comes between the handshake and the request.
                asked.append(server.shaken.wait(5) if len(asked)==2 else server.shaken.is_set());return len(asked)<3
            self.refused(authorize=authorize);server.close()
            self.assertEqual((asked,server.failed,server.requests),([False,False,True],[],[b""]))
    def test_right_taken_back_after_the_answer_gives_no_proof(self):
        with self.world() as server:
            self.refused(authorize=lambda *_:not server.answered.is_set());server.close()
            self.assertEqual((len(server.requests),server.answered.is_set()),(1,True))
    def test_the_guard_of_this_test_works(self):
        with self.world(),self.assertRaises(AssertionError):socket.create_connection(("192.0.2.1",443),1)

if __name__=="__main__":unittest.main()
