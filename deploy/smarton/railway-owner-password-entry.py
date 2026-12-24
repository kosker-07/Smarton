"""Railway closed DB app: install exact role-specific client credentials only.
No DB admin or provider secret enters this service. Owner login has a separate restricted role.
"""
import base64,os,ssl,stat,sys
from datetime import datetime,timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
ROOT=Path('/run/secrets');CA=ROOT/'smarton-db-ca.pem';ROLE_DIR=ROOT/'roles'
ROLES=tuple(sorted(('snapshot_reader','queue_runtime','queue_reviewer','session_resolver','session_issuer','session_revoker','connector_reader','connector_audit','owner_password_runtime')))
PREFIX='SMARTON_RAILWAY_DB_CLIENT_'
ASSET_S3={'SMARTON_OWNER_ASSET_S3_'+k for k in ('BUCKET','ENDPOINT','REGION','READ_ONLY_ACCESS_KEY_ID','READ_ONLY_SECRET_ACCESS_KEY')}
FIREBASE_KEYS={'SMARTON_FIREBASE_RECEIPT_ENABLE','SMARTON_FIREBASE_RECEIPT_CA_B64','SMARTON_FIREBASE_RECEIPT_CERT_B64','SMARTON_FIREBASE_RECEIPT_KEY_B64','SMARTON_FIREBASE_RECEIPT_SERVER_PIN'}
FIREBASE_DIR=ROOT/'firebase-receipt'

def decode(encoded,kind):
    if type(encoded) is not str or not 1<=len(encoded)<=32768:raise ValueError('credential bounds')
    b=base64.b64decode(encoded,validate=True)
    begin=b'-----BEGIN '+kind+b'-----';end=b'-----END '+kind+b'-----'
    if not b.startswith(begin+b'\n') or not b.rstrip().endswith(end) or b.count(begin)!=1 or b.count(end)!=1:raise ValueError('credential format')
    return b

def public_key(key):return key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)

def validate_pair(role,cert,key):
    c=x509.load_pem_x509_certificate(cert);k=serialization.load_pem_private_key(key,password=None)
    common=c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(c.subject)!=1 or len(common)!=1 or common[0].value!=role:raise ValueError('client role identity')
    if c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('client CA')
    eku=c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if set(eku)!={ExtendedKeyUsageOID.CLIENT_AUTH}:raise ValueError('client purpose')
    now=datetime.now(timezone.utc)
    if not c.not_valid_before_utc<=now<c.not_valid_after_utc:raise ValueError('client cert validity')
    if public_key(c.public_key())!=public_key(k.public_key()):raise ValueError('client key mismatch')
    return c.serial_number,public_key(c.public_key())

def protected_file(path,data):
    if path.exists() or path.is_symlink():
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o777!=0o400 or st.st_nlink!=1 or path.read_bytes()!=data:raise ValueError('existing credential file')
        return
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o400)
    with os.fdopen(fd,'wb') as f:f.write(data)

def inventory(env):
    expected={PREFIX+r.upper()+'_'+kind for r in ROLES for kind in ('CERT_B64','KEY_B64')}
    fixed={'SMARTON_RAILWAY_MTLS_ENABLE':'1','SMARTON_RAILWAY_CLOSED':'1','SMARTON_DATABASE':'smarton','SMARTON_OIDC_ENABLE':'0','SMARTON_PROVIDER_MODE':'local_chatgpt','SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_GA4_ENABLE':'0','SMARTON_RAILWAY_OWNER_PASSWORD_ENABLE':'1'}
    allowed=set(fixed)|{'SMARTON_ORIGIN','SMARTON_RAILWAY_DB_CA_B64','SMARTON_OWNER_USERNAME','SMARTON_OWNER_SETUP_SHA256'}|{'SMARTON_DB_'+r.upper() for r in ROLES}|expected
    firebase=set(env)&FIREBASE_KEYS
    if firebase not in (set(),FIREBASE_KEYS):raise ValueError('firebase receipt inventory')
    asset_keys=set(env)&ASSET_S3
    if asset_keys!=(ASSET_S3 if 'SMARTON_OWNER_ASSET_MANIFEST_JSON' in env else set()):raise ValueError('asset bucket inventory')
    if set(k for k in env if k.startswith('SMARTON_'))-({'SMARTON_OWNER_SOURCE_REGISTER_JSON','SMARTON_OWNER_ASSET_MANIFEST_JSON'}|ASSET_S3|FIREBASE_KEYS)!=allowed or any(env.get(k)!=v for k,v in fixed.items()) or env.get('SMARTON_ORIGIN')!='https://smarton-app-production.up.railway.app' or env.get('PORT','8080')!='8080' or any(k.startswith(('PG','POSTGRES_','DATABASE_','OPENAI_','HIGGSFIELD_','AWS_','S3_')) for k in env):raise ValueError('closed credential inventory')
    import re
    if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,96}',env['SMARTON_OWNER_USERNAME']) or not re.fullmatch(r'[0-9a-f]{64}',env['SMARTON_OWNER_SETUP_SHA256']):raise ValueError('owner configuration')
    ca=decode(env['SMARTON_RAILWAY_DB_CA_B64'],b'CERTIFICATE');ssl.create_default_context(cadata=ca.decode('ascii'))
    out={};serials=set();keys=set()
    for r in ROLES:
        c=decode(env[PREFIX+r.upper()+'_CERT_B64'],b'CERTIFICATE');key=decode(env[PREFIX+r.upper()+'_KEY_B64'],b'PRIVATE KEY')
        serial,pub=validate_pair(r,c,key)
        if serial in serials or pub in keys:raise ValueError('credential reuse')
        serials.add(serial);keys.add(pub);out[r]=(c,key)
    receipt=None
    if firebase:
        if env['SMARTON_FIREBASE_RECEIPT_ENABLE']!='1' or not re.fullmatch(r'[0-9a-f]{64}',env['SMARTON_FIREBASE_RECEIPT_SERVER_PIN']):raise ValueError('firebase receipt config')
        rca=decode(env['SMARTON_FIREBASE_RECEIPT_CA_B64'],b'CERTIFICATE');rcert=decode(env['SMARTON_FIREBASE_RECEIPT_CERT_B64'],b'CERTIFICATE');rkey=decode(env['SMARTON_FIREBASE_RECEIPT_KEY_B64'],b'PRIVATE KEY')
        ssl.create_default_context(cadata=rca.decode('ascii'));serial,pub=validate_pair('firebase_receipt_reader',rcert,rkey)
        if serial in serials or pub in keys or rca==ca:raise ValueError('firebase receipt credential reuse')
        receipt=(rca,rcert,rkey)
    return ca,out,expected,receipt

def main():
    ca,pairs,expected,receipt=inventory(os.environ)
    env=dict(os.environ)
    for k in expected|{'SMARTON_RAILWAY_DB_CA_B64','SMARTON_FIREBASE_RECEIPT_CA_B64','SMARTON_FIREBASE_RECEIPT_CERT_B64','SMARTON_FIREBASE_RECEIPT_KEY_B64'}:env.pop(k,None);os.environ.pop(k,None)
    st=ROOT.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('private root')
    if set(ROOT.iterdir())- ({CA,ROLE_DIR}|({FIREBASE_DIR} if receipt else set())):raise ValueError('private root inventory')
    if not ROLE_DIR.exists():ROLE_DIR.mkdir(mode=0o700)
    st=ROLE_DIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('private role root')
    if set(ROLE_DIR.iterdir())-{ROLE_DIR/(r+suffix) for r in ROLES for suffix in ('.crt','.key')}:raise ValueError('role file inventory')
    protected_file(CA,ca)
    for r,(c,k) in pairs.items():protected_file(ROLE_DIR/(r+'.crt'),c);protected_file(ROLE_DIR/(r+'.key'),k)
    if receipt:
        if not FIREBASE_DIR.exists():FIREBASE_DIR.mkdir(mode=0o700)
        st=FIREBASE_DIR.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or set(FIREBASE_DIR.iterdir())-{FIREBASE_DIR/x for x in ('ca.pem','client.crt','client.key')}:raise ValueError('firebase private root')
        for name,value in zip(('ca.pem','client.crt','client.key'),receipt):protected_file(FIREBASE_DIR/name,value)
    argv=['/usr/bin/python3','-m','internal.runtime.railway_owner_password_main']
    os.execve(argv[0],argv,env)
if __name__=='__main__':
    try:main()
    except Exception:
        print('SMARTon Railway owner password entry rejected',file=sys.stderr);sys.exit(1)
