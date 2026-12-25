"""Drive a genuine Keycloak password+TOTP flow over CI-only verified TLS.
Never follow a customer callback or contact an actual external identity provider.
Use the unchanged SMARTon verifier and exchange adapter, not a test verifier.
"""
from base64 import urlsafe_b64encode
from hashlib import sha256,sha1
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode,urlsplit,parse_qs,urljoin
from urllib.request import build_opener,HTTPSHandler,HTTPCookieProcessor,HTTPRedirectHandler,ProxyHandler,Request
import hmac,importlib.util,json,os,secrets,socket,ssl,struct,sys,time
import jwt
from internal.auth.oidc_callback import ExchangeRequest
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.runtime.public_oidc import load_provider_files

HOST='identity.smarton.4you-tech.com'; ISS='https://'+HOST+'/realms/smarton-customers'
AUTH=ISS+'/protocol/openid-connect/auth'; TOKEN=ISS+'/protocol/openid-connect/token'; JWKS=ISS+'/protocol/openid-connect/certs'
CLIENT='smarton-customer-panel'; CALLBACK='https://smarton.4you-tech.com/oidc/callback'; PROVIDER='smarton-customer'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):return None
class Forms(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.forms=[];self.current=None
    def handle_starttag(self,tag,attrs):
        fields=dict(attrs)
        if tag=='form':
            self.current={'action':fields.get('action',''),'inputs':{}};self.forms.append(self.current)
        if tag=='input' and self.current is not None and fields.get('name'):
            self.current['inputs'][fields['name']]=fields.get('value','')
    def handle_endtag(self,tag):
        if tag=='form':self.current=None

def b64(value):return urlsafe_b64encode(value).decode().rstrip('=')
def check_host(url):
    u=urlsplit(url);assert u.scheme=='https' and u.netloc==HOST and u.path.startswith('/realms/smarton-customers/') and not u.fragment
    return url

def call(opener,url,data=None):
    check_host(url)
    req=Request(url,data=None if data is None else urlencode(data).encode(),headers={'Accept-Encoding':'identity'})
    try:response=opener.open(req,timeout=10)
    except HTTPError as exc:response=exc
    with response:
        raw=response.read(262145);assert len(raw)<=262144
        return response.status,response.headers.get('Location'),raw

def form(body,field):
    parser=Forms();parser.feed(body.decode('utf-8'));matched=[x for x in parser.forms if field in x['inputs']]
    assert len(matched)==1,'expected authentication form'
    action=urljoin(ISS+'/',matched[0]['action']);check_host(action)
    return action,matched[0]['inputs']

def otp(secret,counter=None):
    if counter is None:counter=int(time.time())//30
    digest=hmac.new(secret.encode(),struct.pack('>Q',counter),sha1).digest();o=digest[-1]&15
    return f'{(int.from_bytes(digest[o:o+4],"big")&0x7fffffff)%1000000:06d}'

def main():
    root=Path(sys.argv[1]);assert os.environ.get('SMARTON_CUSTOMER_IDP_CI_DISPOSABLE')=='yes'
    assert root==Path(os.environ['RUNNER_TEMP'])/'smarton-customer-idp-fixture'
    assert {ai[4][0] for ai in socket.getaddrinfo(HOST,443,type=socket.SOCK_STREAM)}=={'127.0.0.1'}
    cert=str(root/'front.pem');os.environ['SSL_CERT_FILE']=cert
    facts=json.loads((root/'fixture-only.json').read_bytes())
    def new_browser():return build_opener(ProxyHandler({}),NoRedirect(),HTTPCookieProcessor(CookieJar()),HTTPSHandler(context=ssl.create_default_context(cafile=cert)))
    checks=[]
    def passed(name):assert name not in checks;checks.append(name)
    browser=new_browser()
    code_verifier=secrets.token_urlsafe(48);challenge=b64(sha256(code_verifier.encode()).digest());nonce=secrets.token_urlsafe(32);state=secrets.token_urlsafe(32)
    params={'client_id':CLIENT,'redirect_uri':CALLBACK,'response_type':'code','scope':'openid','state':state,'nonce':nonce,
            'code_challenge':challenge,'code_challenge_method':'S256','prompt':'login','max_age':'300','acr_values':'2'}
    status,location,_=call(new_browser(),AUTH+'?'+urlencode({k:v for k,v in params.items() if not k.startswith('code_challenge')}))
    assert status in (302,400) and (status!=302 or ('error=' in location and 'code=' not in location));passed('pkce_missing_denied')
    status,location,_=call(new_browser(),AUTH+'?'+urlencode({**params,'redirect_uri':'https://wrong.example.invalid/oidc/callback'}))
    assert status==400 and location is None;passed('foreign_callback_denied')
    downgraded=new_browser()
    status,location,raw=call(downgraded,AUTH+'?'+urlencode({**params,'acr_values':'1'}));assert status==200 and location is None
    action,fields=form(raw,'username');fields.update(username='fixture-customer',password=facts['password'])
    status,location,raw=call(downgraded,action,fields);assert status==200 and location is None
    form(raw,'otp');passed('lower_acr_request_still_requires_otp')
    status,location,raw=call(browser,AUTH+'?'+urlencode(params));assert status==200 and location is None
    action,fields=form(raw,'username');fields.update(username='fixture-customer',password=facts['password'])
    status,location,raw=call(browser,action,fields);assert status==200 and location is None;passed('password_alone_has_no_code')
    action,fields=form(raw,'otp');counter=int(time.time())//30
    wrong=next(f'{x:06d}' for x in range(10) if f'{x:06d}' not in {otp(facts['otp'],counter+y) for y in (-1,0,1)})
    fields.update(otp=wrong)
    status,location,raw=call(browser,action,fields);assert status==200 and location is None;passed('wrong_otp_has_no_code')
    action,fields=form(raw,'otp');fields.update(otp=otp(facts['otp']))
    status,location,_=call(browser,action,fields);assert status in (302,303) and location is not None
    u=urlsplit(location);assert u._replace(query='').geturl()==CALLBACK and not u.fragment
    query=parse_qs(u.query,strict_parsing=True);assert query.get('state')==[state] and query.get('iss')==[ISS] and len(query.get('code',[]))==1;passed('correct_factors_code_exact_callback')
    status,_,raw=call(new_browser(),JWKS);assert status==200
    # Reviewed public keys and real fixture subject -> private customer policy,
    # then load the exact existing product configuration/transport.
    spec=importlib.util.spec_from_file_location('customer_idp_compile','deploy/smarton/customer-idp/compile-policy.py')
    compiler=importlib.util.module_from_spec(spec);spec.loader.exec_module(compiler)
    jwk=json.loads(raw)['keys'];kids=sorted(x['kid'] for x in jwk if x.get('use')=='sig' and x.get('alg')=='RS256');assert kids
    enc=lambda value:json.dumps(value,sort_keys=True,separators=(',',':')).encode()
    bindings=enc({'schema':1,'bindings':[{'external_sub':facts['subject'],'tenant':'fixture-tenant','subject':'fixture-customer','approved_enrollment_sha256':secrets.token_hex(32)}]})
    review=enc({'schema':1,'issuer':ISS,'client_id':CLIENT,'provider_ref':PROVIDER,'mfa_acr':['2'],'jwks_sha256':compiler.digest(raw),'bindings_sha256':compiler.digest(bindings),'vetted_kids':kids})
    try:compiler.verified_policy(raw,bindings,review,'0'*64)
    except ValueError:passed('unreviewed_policy_digest_denied')
    else:raise AssertionError('unreviewed policy digest')
    try:compiler.verified_policy(raw,bindings+b' ',review,compiler.digest(review))
    except ValueError:passed('binding_drift_denied')
    else:raise AssertionError('binding drift')
    policy_doc=compiler.verified_policy(raw,bindings,review,compiler.digest(review))
    private=root/'fixture-customer-policy';private.mkdir(mode=0o700,exist_ok=False)
    files={'smarton-oidc-policy.json':enc(policy_doc),'smarton-oidc-client-secret':facts['client_secret'].encode(),
           'smarton-oidc-cookie-key':secrets.token_bytes(32),'smarton-session-view-key':secrets.token_bytes(32)}
    for name,value in files.items():
        path=private/name;path.write_bytes(value);path.chmod(0o400)
    policy,_,_,exchange=load_provider_files(private)
    assert policy.provider_ref==PROVIDER and set(policy.keys)==set(kids);passed('compiled_actual_customer_policy_loaded')
    result=exchange(ExchangeRequest(PROVIDER,query['code'][0],code_verifier,CALLBACK))
    token=result.id_token
    consumed=set()
    def redeem(n):
        if n in consumed:return False
        consumed.add(n);return True
    verifier=OIDCIdentityVerifier(issuer=policy.issuer,audience=policy.client_id,keys=policy.keys,bindings=policy.bindings,mfa_acr=policy.mfa_acr,redeem_nonce=redeem)
    assert verifier.verify(token,expected_nonce='x'*43) is None and not consumed;passed('wrong_nonce_denied')
    actual=verifier.verify(token,expected_nonce=nonce)
    claims=jwt.decode(token,options={'verify_signature':False});header=jwt.get_unverified_header(token)
    # Redacted compatibility diagnostics only. Never print the token, claim
    # values, credentials, subjects, authorization code, or JWT identifiers.
    if actual is None:
        now=int(time.time())
        times=(claims.get('auth_time'),claims.get('iat'),claims.get('exp'))
        required=('iss','sub','aud','exp','iat','auth_time','nonce','acr','amr')
        valid_times=all(type(x) is int for x in times) and times[0]<=times[1]<=now<times[2] and now-times[0]<=300 and times[2]-times[1]<=600
        print(json.dumps({'fixtureCompatibility':{'requiredPresent':{k:k in claims for k in required},'headerShape':not bool(set(header)-{'alg','kid','typ'}),'rs256':header.get('alg')=='RS256','typOk':header.get('typ','JWT')=='JWT','knownKid':header.get('kid') in policy.keys,'issuerMatches':claims.get('iss')==ISS,'audienceMatches':claims.get('aud') in (CLIENT,[CLIENT]),'azpMatches':claims.get('azp',CLIENT)==CLIENT,'subjectMatches':claims.get('sub')==facts['subject'],'nonceMatches':claims.get('nonce')==nonce,'timesValid':valid_times,'acrMatches':claims.get('acr')=='2','amrMatches':type(claims.get('amr')) is list and set(claims['amr'])=={'pwd','mfa'},'nonceRedeemed':bool(consumed)}}))
    assert actual is not None and actual.tenant=='fixture-tenant' and actual.subject=='fixture-customer' and actual.mfa is True
    assert claims['acr']=='2' and set(claims['amr'])=={'pwd','mfa'};passed('unchanged_verifier_accepted_actual_rs256_mfa')
    assert verifier.verify(token,expected_nonce=nonce) is None;passed('nonce_replay_denied')
    try:exchange(ExchangeRequest(PROVIDER,query['code'][0],code_verifier,CALLBACK))
    except ValueError:passed('provider_code_replay_denied')
    else:raise AssertionError('authorization code replay')
    print(json.dumps({'actualKeycloak':True,'actualVerifiedTLS':True,'actualCustomerVerifier':True,'checks':checks,'passed':len(checks),'failed':0,'realCustomerLogin':False,'externalProviderCalls':0}))

if __name__=='__main__':main()
