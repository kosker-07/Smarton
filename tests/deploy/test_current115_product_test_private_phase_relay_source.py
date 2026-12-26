"""Pure private fixed projection and actual socketpair end-to-end TLS.
No business role, target network, provider or actual relay activation.
"""
import secrets,socket,ssl,tempfile,threading,time,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from cryptography.x509.oid import NameOID
from tests.deploy import current115_product_test_private_phase_relay as r
class Cases(unittest.TestCase):
    def config(self):
        return dict(purpose=r.PURPOSE,phase="START",scratch_token="a"*12,binding_sha="1"*64,scratch_sha="2"*64,native_approval_sha="3"*64,owner_permission_sha="4"*64,network_cidr="10.199.8.0/28",peer_ip="10.199.8.5",db_ip="10.199.8.2",gateway_ip="10.199.8.1",client_ca_sha="5"*64,server_ca_sha="6"*64,expires_at=int(time.time())+60,port=5432,fixture_only=True,admin_authorized=False,provider_authorized=False,receipt_authorized=False,transport_authorized=False)
    def parse(self,v):
        raw=r.canonical(v);return r.parse_projection(raw,expected_sha=r.sha(raw),now=int(time.time()))
    def test_fixed_peer_gateway_destination_port_expiry(self):
        v=self.config();p=self.parse(v);self.assertTrue(r._allowed_peer(("10.199.8.1",12345),p));self.assertFalse(r._allowed_peer(("10.199.8.6",12345),p));self.assertFalse(r._allowed_peer(("127.0.0.1",12345),p))
        for k,x in (("phase","BROKER"),("db_ip","8.8.8.8"),("db_ip",v["peer_ip"]),("gateway_ip","10.199.8.3"),("port",443),("network_cidr","0.0.0.0/0"),("provider_authorized",True),("admin_authorized",True),("expires_at",int(time.time())-1),("client_ca_sha",v["server_ca_sha"])):
            with self.assertRaises(Exception):self.parse(v|{k:x})
        with self.assertRaises(Exception):self.parse(v|{"host":"other"})
        profile=r.reviewed_profile();self.assertEqual(profile["phases"],["START","A01"]);self.assertEqual(profile["target_port"],5432);self.assertTrue(profile["opaque_tls"]);self.assertFalse(profile["generic_forwarding"]);self.assertFalse(profile["admin_authorized"]);self.assertFalse(profile["provider_authorized"])
        self.assertEqual(r.REVIEWED_PRIVATE_RELAY_PINS,())
        with self.assertRaises(Exception):r.gate()
    def test_actual_opaque_end_to_end_mutual_TLS_socketpairs(self):
        # One synthetic root and separate server/client leaves. The relay pump
        # sees raw TLS only; server verifies actual client certificate and
        # client verifies exact server hostname/pin. No TCP/network endpoints.
        at=datetime.now(timezone.utc)
        ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic TLS test")])
        ca=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=3)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(ca_key,hashes.SHA256())
        def leaf(name):
            key=rsa.generate_private_key(public_exponent=65537,key_size=2048);n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
            cert=x509.CertificateBuilder().subject_name(n).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=3)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),critical=False).sign(ca_key,hashes.SHA256())
            return key,cert
        sk,sc=leaf("business.product-test.smarton.invalid");ck,cc=leaf("synthetic-client")
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for name,raw in (("ca.pem",ca.public_bytes(Encoding.PEM)),("server.pem",sc.public_bytes(Encoding.PEM)),("client.pem",cc.public_bytes(Encoding.PEM)),("server.key",sk.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())),("client.key",ck.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()))):
                file=root/name;file.write_bytes(raw);file.chmod(0o600)
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.minimum_version=ssl.TLSVersion.TLSv1_2;server.verify_mode=ssl.CERT_REQUIRED;server.load_verify_locations(str(root/"ca.pem"));server.load_cert_chain(root/"server.pem",root/"server.key")
            client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);client.minimum_version=ssl.TLSVersion.TLSv1_2;client.load_verify_locations(str(root/"ca.pem"));client.load_cert_chain(root/"client.pem",root/"client.key")
            a,b=socket.socketpair();c,d=socket.socketpair()
            for sock in (a,b,c,d):sock.settimeout(3)
            until=time.time()+8;result=[]
            pump=threading.Thread(target=r._pump,args=(b,c),kwargs={"until":until})
            def serve():
                try:
                    with server.wrap_socket(d,server_side=True) as tls:
                        result.append(r.sha(tls.getpeercert(binary_form=True))==r.sha(cc.public_bytes(Encoding.DER)))
                        data=tls.recv(64);result.append(data==b"synthetic-only")
                        tls.sendall(b"fixed-reply")
                except Exception:result.append(False)
            backend=threading.Thread(target=serve)
            pump.start();backend.start()
            try:
                with client.wrap_socket(a,server_hostname="business.product-test.smarton.invalid") as tls:
                    self.assertEqual(r.sha(tls.getpeercert(binary_form=True)),r.sha(sc.public_bytes(Encoding.DER)))
                    tls.sendall(b"synthetic-only");self.assertEqual(tls.recv(64),b"fixed-reply")
            finally:
                for sock in (a,d):
                    try:sock.close()
                    except OSError:pass
                backend.join(4);pump.join(9)
            self.assertEqual(result,[True,True]);self.assertFalse(pump.is_alive());self.assertFalse(backend.is_alive())
if __name__=="__main__":unittest.main(verbosity=2)
