"""Ephemeral, private customer ingress certificates. No persisted keys."""
import hashlib,os,ssl
from datetime import datetime,timedelta,timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
SNI="customer-app.internal"
def tls_contexts(directory):
    now=datetime.now(timezone.utc);name=lambda s:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,s)])
    rootkey=ec.generate_private_key(ec.SECP256R1());rootname=name('SMARTon ephemeral customer private loopback')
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
