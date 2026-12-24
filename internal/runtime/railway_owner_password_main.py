"""Initial owner-only Railway web entry; private loopback mTLS, no provider calls."""
import hashlib,ipaddress,os,re,signal,ssl,tempfile,threading
from datetime import datetime,timedelta,timezone
from pathlib import Path
from types import SimpleNamespace
from http.server import ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
import psycopg
from psycopg.conninfo import conninfo_to_dict
from .railway_mtls_closed_db import create_application,params_for
from .railway_owner_ingress_081 import PrivateApp,ConcurrentAssetApp,PublicRequest,ASSET_SLOTS,BRAND_HOST
from .owner_password_http import OwnerPasswordBoundary
from .owner_source_register import parse_register
from .owner_asset_store import load_bucket_store
from internal.connectors.firebase_receipt_mtls import ReceiptClient,receipt_tls_context
from .customer import _ASSETS
from internal.auth.owner_password_session import OwnerAuthority
ROLE='owner_password_runtime'
ORIGIN='https://smarton-app-production.up.railway.app'
SNI='owner-app.internal'
class EdgeRequest(PublicRequest):
    def _forward(self):return self._forward_untrusted()
    do_GET=_forward;do_HEAD=_forward;do_POST=_forward
class Edge(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,bind,port,ctx,assets,asset_port):
        self.app_address='127.0.0.1';self.app_port=port;self.app_sni=SNI;self.app_tls=ctx;self.assets=frozenset(assets);self.owner_only=True
        self.slots=threading.BoundedSemaphore(16);self.asset_slots=threading.BoundedSemaphore(ASSET_SLOTS);self.asset_port=asset_port
        super().__init__(bind,EdgeRequest)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
def tls_contexts(directory):
    now=datetime.now(timezone.utc);name=lambda s:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,s)])
    rootkey=ec.generate_private_key(ec.SECP256R1());rootname=name('SMARTon ephemeral private loopback')
    ca=x509.CertificateBuilder().subject_name(rootname).issuer_name(rootname).public_key(rootkey.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=7)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(rootkey.public_key()),False).sign(rootkey,hashes.SHA256())
    def save(p,b):
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o400)
        with os.fdopen(fd,'wb') as f:f.write(b)
    ca_path=directory/'ca.pem';save(ca_path,ca.public_bytes(serialization.Encoding.PEM))
    def leaf(n,purpose):
        key=ec.generate_private_key(ec.SECP256R1())
        builder=x509.CertificateBuilder().subject_name(name(n)).issuer_name(rootname).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=7)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=None,decipher_only=None),True).add_extension(x509.ExtendedKeyUsage([purpose]),False).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rootkey.public_key()),False)
        if purpose==ExtendedKeyUsageOID.SERVER_AUTH:builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(SNI)]),False)
        cert=builder.sign(rootkey,hashes.SHA256());cp=directory/(n+'.pem');kp=directory/(n+'.key')
        save(cp,cert.public_bytes(serialization.Encoding.PEM));save(kp,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        return cp,kp,hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    server=leaf('server',ExtendedKeyUsageOID.SERVER_AUTH);client=leaf('gateway',ExtendedKeyUsageOID.CLIENT_AUTH)
    sc=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sc.minimum_version=ssl.TLSVersion.TLSv1_2;sc.load_cert_chain(server[0],server[1]);sc.load_verify_locations(cafile=ca_path);sc.verify_mode=ssl.CERT_REQUIRED
    cc=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);cc.minimum_version=ssl.TLSVersion.TLSv1_2;cc.load_cert_chain(client[0],client[1]);cc.load_verify_locations(cafile=ca_path)
    return sc,cc,client[2]
def owner_params(raw):
    p=conninfo_to_dict(raw)
    exact={'host':'smarton-db.railway.internal','port':'5432','dbname':'smarton','user':ROLE,'sslmode':'verify-full','sslrootcert':'/run/secrets/smarton-db-ca.pem','connect_timeout':'5'}
    if set(p)!=set(exact)|{'password'} or any(p[k]!=v for k,v in exact.items()) or not re.fullmatch(r'[A-Za-z0-9]{32,128}',p['password']):raise ValueError('owner DB configuration')
    p,serial=params_for(SimpleNamespace(connections={ROLE:p}),ROLE)
    with psycopg.connect(**p,autocommit=True) as db:
        result=db.execute("""SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial,
        NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
        NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
        FROM pg_roles r,pg_stat_ssl s WHERE rolname=current_user AND s.pid=pg_backend_pid()""").fetchone()
        if result is None or result[:4]!=('smarton',ROLE,ROLE,True) or result[4] not in ('CN='+ROLE,'/CN='+ROLE) or result[5:]!=(serial,True,True):raise ValueError('owner role proof')
        names=db.execute("""SELECT p.proname,pg_get_function_identity_arguments(p.oid),p.prosecdef,has_function_privilege(current_user,p.oid,'EXECUTE') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='owner_password_v1' ORDER BY 1""").fetchall()
        if len(names)!=6 or {x[0] for x in names}!={'reserve_attempt','enroll','read_verifier','issue_session','resolve_session','revoke_session'} or not all(x[2:] == (True,True) for x in names):raise ValueError('owner function proof')
        if db.execute("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='owner_password_v1' AND c.relkind='r' AND (has_table_privilege(current_user,c.oid,'SELECT') OR has_table_privilege(current_user,c.oid,'INSERT') OR has_table_privilege(current_user,c.oid,'UPDATE') OR has_table_privilege(current_user,c.oid,'DELETE'))""").fetchone()!=(0,):raise ValueError('owner raw table grant')
    return p
def main():
    if os.environ.pop('SMARTON_RAILWAY_OWNER_PASSWORD_ENABLE',None)!='1':raise ValueError('owner gate')
    username=os.environ.pop('SMARTON_OWNER_USERNAME');setup_hex=os.environ.pop('SMARTON_OWNER_SETUP_SHA256')
    if not re.fullmatch(r'[0-9a-f]{64}',setup_hex):raise ValueError('owner setup hash')
    source_register=parse_register(os.environ.pop('SMARTON_OWNER_SOURCE_REGISTER_JSON',None))
    asset_store=load_bucket_store(os.environ.pop('SMARTON_OWNER_ASSET_MANIFEST_JSON',None),os.environ)
    receipt_reader=None
    enabled=os.environ.pop('SMARTON_FIREBASE_RECEIPT_ENABLE',None);pin=os.environ.pop('SMARTON_FIREBASE_RECEIPT_SERVER_PIN',None)
    if enabled is not None or pin is not None:
        if enabled!='1' or not re.fullmatch('[0-9a-f]{64}',pin or ''):raise ValueError('firebase receipt gate')
        receipt_reader=ReceiptClient(receipt_tls_context(Path('/run/secrets/firebase-receipt')),pin)
    params=owner_params(os.environ.pop('SMARTON_DB_OWNER_PASSWORD_RUNTIME'))
    closed=create_application()
    def connect():return psycopg.connect(**params,autocommit=False,application_name='smarton-owner-password')
    authority=OwnerAuthority(connect,'smarton');authority.credential()
    owner=OwnerPasswordBoundary(closed,authority,origin=ORIGIN,username=username,setup_digest=bytes.fromhex(setup_hex),assets=_ASSETS,source_register=source_register,asset_store=asset_store,firebase_receipt_reader=receipt_reader,second_host=BRAND_HOST)
    with tempfile.TemporaryDirectory(prefix='smarton-owner-loopback-') as directory:
        sc,cc,pin=tls_contexts(Path(directory))
        private=PrivateApp(('127.0.0.1',0),sc,pin,owner,_ASSETS,owner_only=True,control_only=True)
        binary=ConcurrentAssetApp(('127.0.0.1',0),sc,pin,owner,_ASSETS)
        public=Edge(('0.0.0.0',8080),private.server_port,cc,_ASSETS,binary.server_port)
        # Private TLS worker starts before public serving. No raw forwarded
        # headers select an identity anywhere.
        for srv in (private,binary):threading.Thread(target=srv.serve_forever,daemon=True).start()
        def stop(*_):raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,stop)
        try:public.serve_forever()
        except KeyboardInterrupt:pass
        finally:
            public.server_close()
            for srv in (private,binary):srv.shutdown();srv.server_close()
if __name__=='__main__':
    try:main()
    except Exception:
        import sys
        print('SMARTon owner password runtime rejected',file=sys.stderr);sys.exit(1)
