"""Disposable hosted fixture; never run with non-CI path or actual customer secrets."""
from pathlib import Path
import hashlib,json,os,secrets,sys,uuid

def main():
    root=Path(sys.argv[1])
    assert os.environ.get('SMARTON_CUSTOMER_IDP_CI_DISPOSABLE')=='yes'
    assert root==Path(os.environ['RUNNER_TEMP'])/'smarton-customer-idp-fixture'
    root.mkdir(mode=0o700,exist_ok=False)
    os.umask(0o077)
    realm=json.loads(Path('deploy/smarton/customer-idp/smarton-customers-realm.json').read_bytes())
    assert realm['enabled'] is False and realm['users']==[] and len(realm['clients'])==1 and realm['clients'][0]['enabled'] is False
    assert 'secret' not in realm['clients'][0]
    subject=str(uuid.uuid4()); password=secrets.token_urlsafe(30)+'-Az1!'; otp=secrets.token_hex(20); client_secret=secrets.token_urlsafe(43)
    realm['enabled']=True
    realm['clients'][0].update(enabled=True,secret=client_secret)
    realm['users']=[{'id':subject,'username':'fixture-customer','enabled':True,'emailVerified':True,
        'firstName':'Fixture','lastName':'Customer','email':'fixture@example.invalid','requiredActions':[],
        'credentials':[{'type':'password','value':password,'temporary':False},
                       {'type':'otp','userLabel':'fixture authenticator','secretData':json.dumps({'value':otp}),
                        'credentialData':json.dumps({'subType':'totp','digits':6,'counter':0,'period':30,'algorithm':'HmacSHA1'})}]}]
    (root/'fixture-realm.json').write_text(json.dumps(realm))
    (root/'fixture-only.json').write_text(json.dumps({'subject':subject,'password':password,'otp':otp,'client_secret':client_secret}))
    (root/'db-password').write_text(secrets.token_urlsafe(48)+'\n')

if __name__=='__main__':main()
