"""Hosted disposable 075 fixture only. Never execute against owner or live DB."""
import json, os, re, secrets, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'deploy/smarton'))
from roles import CANONICAL,OWNER,RUNTIME
from local_reader_074 import READERS
MANIFEST='5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270'

def run(*args):return subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout
def put(p,b,mode=0o600):
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,mode)
    with os.fdopen(fd,'wb') as f:f.write(b)
def protected(p):run('sudo','-n','chown','0:0',str(p));run('sudo','-n','chmod','0400',str(p))
def create(root):
    root.mkdir(mode=0o700)
    for rel in ('db','operator','operator/previous-passwords','operator/role-passwords','operator-ca','customer','customer/runtime','customer/secrets','web'):
        (root/rel).mkdir(mode=0o700)
    manifest=(ROOT/'deploy/smarton/role-release-069.review.json').read_bytes()
    import hashlib
    assert hashlib.sha256(manifest).hexdigest()==MANIFEST
    new_roles=set(json.loads(manifest)['roles']);assert len(new_roles)==48
    old_roles=set(CANONICAL)|{OWNER,'profile_reader','profile_writer','profile_approver','ga4_customer_reader','a13_customer_reader','a13_projection_writer','a13_promotion_writer'}
    assert not old_roles&new_roles
    passwords={r:secrets.token_hex(32).encode() for r in old_roles|new_roles}
    admin=secrets.token_hex(32).encode();assert len(set([admin,*passwords.values()]))==len(passwords)+1
    put(root/'db/db-admin-password',admin);put(root/'operator/admin-password',admin)
    for r in old_roles:put(root/'operator/previous-passwords'/r,passwords[r])
    for r in new_roles:put(root/'operator/role-passwords'/r,passwords[r])
    for r in RUNTIME:put(root/'customer/runtime'/r,passwords[r])
    for r,n in {'profile_reader':'smarton-profile-reader-password','ga4_customer_reader':'smarton-ga4-customer-reader-password','a13_customer_reader':'smarton-a13-customer-reader-password'}.items():put(root/'customer/secrets'/n,passwords[r])
    for r in READERS:put(root/'customer/secrets'/('smarton-local-074-'+r.replace('_','-')+'-password'),passwords[r])
    for rel,cn,cert,key in [('db','smarton-owner-local-074-db','db-server-cert','db-server-key'),('web','smarton.localhost','web-cert','web-key')]:
        run('openssl','req','-x509','-newkey','rsa:3072','-sha256','-nodes','-days','1','-keyout',str(root/rel/key),'-out',str(root/rel/cert),'-subj','/CN='+cn,'-addext','subjectAltName=DNS:'+cn)
    put(root/'operator-ca/smarton-db-ca.pem',(root/'db/db-server-cert').read_bytes())
    put(root/'customer/secrets/smarton-db-ca.pem',(root/'db/db-server-cert').read_bytes())
    put(root/'web-client-ca.pem',(root/'web/web-cert').read_bytes())
    # Fixture identity intentionally non-routable. No issuer access allowed.
    identity_key=run('openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048')
    identity_public=subprocess.run(['openssl','pkey','-pubout'],input=identity_key,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True).stdout.decode()
    issuer='https://identity-owner-local-075.invalid'
    policy={'issuer':issuer,'authorization_endpoint':issuer+'/authorize','token_endpoint':issuer+'/token','jwks_endpoint':issuer+'/keys','client_id':'local-075','provider_ref':'local075','keys':{'fixture':identity_public},'bindings':{'owner-fixture':{'tenant':'owner-fixture','subject':'owner-fixture'}},'mfa_acr':['mfa']}
    put(root/'customer/secrets/smarton-oidc-policy.json',json.dumps(policy).encode())
    put(root/'customer/secrets/smarton-oidc-client-secret',secrets.token_hex(32).encode())
    put(root/'customer/secrets/smarton-oidc-cookie-key',secrets.token_bytes(32))
    put(root/'customer/secrets/smarton-session-view-key',secrets.token_bytes(32))
    for d in ('operator/previous-passwords','operator/role-passwords'):
        for p in (root/d).iterdir():protected(p)
        run('sudo','-n','chown','0:0',str(root/d))
    protected(root/'operator/admin-password')
    run('sudo','-n','chown','0:0',str(root/'operator'))
    for d in ('customer/runtime','customer/secrets'):
        for p in (root/d).iterdir():
            run('sudo','-n','chown','0:65534',str(p));run('sudo','-n','chmod','0440',str(p))
        run('sudo','-n','chown','0:65534',str(root/d));run('sudo','-n','chmod','0750',str(root/d))
    # All customer credentials remain mapped only to this private CI cluster.
    for d in ('db','web','operator-ca'):
        for p in (root/d).iterdir():protected(p)
        run('sudo','-n','chown','0:0',str(root/d))
    print('random isolated fixture secrets created; no values printed')

def marker(root,cluster,receipt=None):
    if not re.fullmatch(r'[1-9][0-9]{5,30}',cluster):raise ValueError('invalid fixture cluster id')
    data={'scope':'owner-local-disposable','database':'smarton_owner_local_074','host':'smarton-owner-local-074-db','admin':'smarton_local_074_admin','clusterId':cluster,'manifest':MANIFEST}
    if receipt:
        raw=json.loads(Path(receipt).read_bytes())
        ledger=raw.get('priorLedgerSHA256')
        if not isinstance(ledger,str) or not re.fullmatch(r'[a-f0-9]{64}',ledger) or raw.get('productionApproved') is not False:raise ValueError('invalid fixture receipt')
        data['ledgerSHA256']=ledger
    staging=root/'marker-staging'
    put(staging,json.dumps(data,sort_keys=True,separators=(',',':')).encode())
    run('sudo','-n','install','-o','0','-g','0','-m','0400',str(staging),str(root/'operator/cluster.json'));staging.unlink()
    print('protected fixture marker installed; no credential printed')

if __name__=='__main__':
    assert os.environ.get('SMARTON_075_CI_DISPOSABLE')=='yes', 'CI only'
    root=Path(os.environ['SMARTON_LOCAL_075_ROOT'])
    temp=Path(os.environ['RUNNER_TEMP']).resolve()
    assert root.parent.resolve()==temp and root.name=='smarton-075-fixture' and not root.is_symlink()
    if sys.argv[1:] == ['prepare']:create(root)
    elif len(sys.argv)==3 and sys.argv[1]=='marker':marker(root,sys.argv[2])
    elif len(sys.argv)==4 and sys.argv[1]=='verify-marker':marker(root,sys.argv[2],sys.argv[3])
    else:raise SystemExit('explicit fixture phase')
