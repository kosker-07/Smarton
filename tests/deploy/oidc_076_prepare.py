"""Explicit disposable CI only; replace controlled fixture policy before start."""
import json,os,secrets,subprocess
from pathlib import Path
def run(*args):return subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout
def main():
    assert os.environ.get('SMARTON_075_CI_DISPOSABLE')=='yes' and os.environ.get('SMARTON_076_CI_DISPOSABLE')=='yes'
    root=Path(os.environ['SMARTON_LOCAL_075_ROOT']);assert root.parent.resolve()==Path(os.environ['RUNNER_TEMP']).resolve() and root.name=='smarton-075-fixture'
    issuer=root/'oidc076'; issuer.mkdir(mode=0o700)
    run('openssl','req','-x509','-newkey','rsa:3072','-sha256','-nodes','-days','1','-keyout',str(issuer/'tls-key.pem'),'-out',str(issuer/'tls-cert.pem'),'-subj','/CN=smarton-local-issuer.test','-addext','subjectAltName=DNS:smarton-local-issuer.test')
    run('openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(issuer/'sign-key.pem'))
    pub=run('openssl','pkey','-in',str(issuer/'sign-key.pem'),'-pubout').decode()
    iss='https://smarton-local-issuer.test'
    policy={'issuer':iss,'authorization_endpoint':iss+'/authorize','token_endpoint':iss+'/token','jwks_endpoint':iss+'/keys','client_id':'local-076','provider_ref':'local076','keys':{'fixture076':pub},'bindings':{'owner-fixture':{'tenant':'fixture-tenant-076','subject':'fixture-owner-076'}},'mfa_acr':['mfa']}
    stage=issuer/'policy.json';stage.write_text(json.dumps(policy),encoding='utf-8')
    client=secrets.token_hex(32)
    for name,value in [('password',secrets.token_hex(32)),('otp',str(secrets.randbelow(900000)+100000)),('client-secret',client)]:
        (issuer/name).write_text(value)
    (issuer/'ca.pem').write_bytes((issuer/'tls-cert.pem').read_bytes()+ (root/'web-client-ca.pem').read_bytes())
    run('sudo','-n','install','-o','0','-g','65534','-m','0440',str(stage),str(root/'customer/secrets/smarton-oidc-policy.json'))
    run('sudo','-n','install','-o','0','-g','65534','-m','0440',str(issuer/'client-secret'),str(root/'customer/secrets/smarton-oidc-client-secret'))
    # Separate driver credential directory; no signing key/client secret.
    driver=root/'oidc076-driver';driver.mkdir(mode=0o700)
    for n in ('password','otp','ca.pem'):(driver/n).write_bytes((issuer/n).read_bytes())
    for d in (issuer,driver):
        for p in d.iterdir():
            run('sudo','-n','chown','0:65534',str(p));run('sudo','-n','chmod','0440',str(p))
        run('sudo','-n','chown','0:65534',str(d));run('sudo','-n','chmod','0750',str(d))
    print('isolated local issuer and driver fixture prepared')
if __name__=='__main__':main()
