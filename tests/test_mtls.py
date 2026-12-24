import hashlib,ssl,threading,unittest,tempfile,socket,time,io,json,secrets,os,shutil
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch,Mock
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.connectors import firebase_receipt_mtls as m
from internal.runtime.owner_password_http import OwnerPasswordBoundary,OWNER
from internal.auth.owner_password_session import digest
class Test(unittest.TestCase):
    def test_real_local_mtls_and_owner_register(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);now=datetime.now(timezone.utc);name=lambda n:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,n)])
            key=ec.generate_private_key(ec.SECP256R1());ca=x509.CertificateBuilder().subject_name(name('fixture-ca')).issuer_name(name('fixture-ca')).public_key(key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(key,hashes.SHA256())
            cap=p/'ca';cap.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
            def leaf(n,server):
                k=ec.generate_private_key(ec.SECP256R1());b=x509.CertificateBuilder().subject_name(name(n)).issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),False)
                if server:b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(m.HOST)]),False)
                c=b.sign(key,hashes.SHA256());cp=p/(n+'.crt');kp=p/(n+'.key');cp.write_bytes(c.public_bytes(serialization.Encoding.PEM));kp.write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_verify_locations(cafile=cap);ctx.load_cert_chain(cp,kp)
                return ctx,hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()
            sc,sp=leaf('server',True);cc,cp=leaf('owner',False);wrong,_=leaf('wrong',False)
            private=p/'owner-mount';private.mkdir(mode=0o700)
            for src,dst in ((cap,'ca.pem'),(p/'owner.crt','client.crt'),(p/'owner.key','client.key')):
                shutil.copyfile(src,private/dst);os.chmod(private/dst,0o400)
            cc=m.receipt_tls_context(private)
            os.chmod(private/'client.key',0o644)
            with self.assertRaises(ValueError):m.receipt_tls_context(private)
            os.chmod(private/'client.key',0o400)
            (private/'client.crt').unlink();(private/'client.crt').symlink_to(p/'owner.crt')
            with self.assertRaises(OSError):m.receipt_tls_context(private)
            (private/'client.crt').unlink();os.mkfifo(private/'client.crt',0o400)
            with self.assertRaises(ValueError):m.receipt_tls_context(private)
            (private/'client.crt').unlink();shutil.copyfile(p/'owner.crt',private/'client.crt');os.chmod(private/'client.crt',0o400);cc=m.receipt_tls_context(private)
            actual={'state':'PROJECT_METADATA_VERIFIED','asOf':int(time.time()),'source':'Firebase Management API','receiptSha':'a'*64,'analyticsVerified':False,'readOnly':True};reader=Mock(return_value=actual)
            with m.ReceiptServer(('127.0.0.1',0),sc,cp,reader) as srv:
                th=threading.Thread(target=srv.serve_forever,daemon=True);th.start();original=socket.create_connection
                def local(addr,*args,**kw):
                    self.assertEqual(addr,(m.HOST,m.PORT));return original(('127.0.0.1',srv.server_port),*args,**kw)
                try:
                    with patch.object(socket,'create_connection',side_effect=local):
                        client=m.ReceiptClient(cc,sp);self.assertEqual(client(),actual);self.assertIsNone(m.ReceiptClient(wrong,sp)());self.assertIsNone(m.ReceiptClient(cc,'f'*64)());self.assertEqual(reader.call_count,1)
                        token=secrets.token_urlsafe(32);auth=Mock();auth.resolve.side_effect=lambda x:x==token
                        boundary=OwnerPasswordBoundary(lambda e,s:[],auth,origin='https://smarton.example',username='owner',setup_digest=digest(secrets.token_urlsafe(32)),assets=[],source_register=(),firebase_receipt_reader=client)
                        def req(cookie,tls=True):
                            captured=[];env={'PATH_INFO':'/owner/source-register','REQUEST_METHOD':'GET','HTTP_HOST':'smarton.example','HTTP_COOKIE':OWNER+'='+cookie if cookie else '', 'smarton.gateway.peer_verified':tls,'wsgi.url_scheme':'https','QUERY_STRING':'','CONTENT_LENGTH':'0','wsgi.input':io.BytesIO()}
                            body=b''.join(boundary(env,lambda status,headers:captured.append((status,dict(headers)))));return captured[0],body
                        self.assertEqual(req(None)[0][0],'401 Unauthorized');self.assertEqual(req(token,False)[0][0],'403 Forbidden');self.assertEqual(reader.call_count,1)
                        (status,headers),body=req(token);self.assertEqual(status,'200 OK');v=json.loads(body);self.assertEqual(v['generation'],headers['X-SMARTon-Owner-Generation']);self.assertEqual(v['firebase_project_metadata'],actual);self.assertFalse(v['provider_data_live'])
                        auth.resolve.side_effect=[True,False];self.assertEqual(req(token)[0][0],'401 Unauthorized')
                        def slow():time.sleep(.5);return actual
                        reader.side_effect=slow
                        with patch.object(m,'CLIENT_TIMEOUT',.15):
                            began=time.monotonic();self.assertIsNone(client());self.assertLess(time.monotonic()-began,.4)
                finally:srv.shutdown();th.join(5)
if __name__=='__main__':unittest.main()
