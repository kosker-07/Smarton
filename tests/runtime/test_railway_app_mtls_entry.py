import base64,datetime,importlib.util,pathlib,unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
spec=importlib.util.spec_from_file_location('entry',pathlib.Path(__file__).parents[2]/'deploy/smarton/railway-app-mtls-entry.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
enc=lambda b:base64.b64encode(b).decode()
def key():return rsa.generate_private_key(public_exponent=65537,key_size=2048)
def name(s):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,s)])
now=datetime.datetime.now(datetime.timezone.utc)
def cert(subject,issuer,k,signer,ca=False,client=True):
 b=x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
 if not ca:b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
 return b.sign(signer,hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
def keypem(k):return k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
class ExactClientIdentity(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.ca_key=key();cls.ca=cert('fixture-ca','fixture-ca',cls.ca_key,cls.ca_key,True);cls.env={'SMARTON_RAILWAY_MTLS_ENABLE':'1','SMARTON_RAILWAY_CLOSED':'1','SMARTON_RAILWAY_DB_CA_B64':enc(cls.ca),'SMARTON_ORIGIN':'https://smarton-app-production.up.railway.app','SMARTON_DATABASE':'smarton','SMARTON_OIDC_ENABLE':'0','SMARTON_PROVIDER_MODE':'local_chatgpt','SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_GA4_ENABLE':'0',**{'SMARTON_DB_'+r.upper():'fixture-dsn' for r in m.ROLES}}
  for role in m.ROLES:
   k=key();cls.env[m.PREFIX+role.upper()+'_CERT_B64']=enc(cert(role,'fixture-ca',k,cls.ca_key));cls.env[m.PREFIX+role.upper()+'_KEY_B64']=enc(keypem(k))
 def test_exact_role_inventory(self):
  ca,pairs,names=m.inventory(self.env);self.assertEqual(ca,self.ca);self.assertEqual(set(pairs),set(m.ROLES));self.assertEqual(len(names),16)
 def test_wrong_role_key_and_missing_or_extra(self):
  a,b=m.ROLES[:2];ak=m.PREFIX+a.upper()+'_KEY_B64';bk=m.PREFIX+b.upper()+'_KEY_B64';ac=m.PREFIX+a.upper()+'_CERT_B64';bc=m.PREFIX+b.upper()+'_CERT_B64'
  for env in ({**self.env,ak:self.env[bk]}, {**self.env,ac:self.env[bc],ak:self.env[bk]}, {**self.env,'OPENAI_API_KEY':''}, {**self.env,'SMARTON_OTHER':'1'}, {**self.env,'SMARTON_RAILWAY_DB_CLIENT_SMARTON_ADMIN_CERT_B64':''}, {k:v for k,v in self.env.items() if k!=ak}):
   with self.assertRaises(ValueError):m.inventory(env)
 def test_wrong_eku(self):
  a=m.ROLES[0];k=key();env={**self.env,m.PREFIX+a.upper()+'_CERT_B64':enc(cert(a,'fixture-ca',k,self.ca_key,client=False)),m.PREFIX+a.upper()+'_KEY_B64':enc(keypem(k))}
  with self.assertRaises(ValueError):m.inventory(env)
if __name__=='__main__':unittest.main()
