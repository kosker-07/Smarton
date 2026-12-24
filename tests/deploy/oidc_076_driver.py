"""Real private HTTPS protocol; cookies exclusively from HTTPS response."""
import http.client,json,os,ssl,socket
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit,urlencode
APP='https://smarton.localhost'
PRIVATE=os.environ.get('SMARTON_078_CI_DISPOSABLE')=='yes'
ISS='https://smarton-owner-idp.localhost:8444' if PRIVATE else 'https://smarton-local-issuer.test'
ROOT=Path(os.environ['RUNNER_TEMP'])/'oidc078-host-driver' if PRIVATE else Path('/run/oidc076')
if PRIVATE:
    assert os.environ.get('SMARTON_075_CI_DISPOSABLE')=='yes' and os.environ.get('SMARTON_076_CI_DISPOSABLE')=='yes' and ROOT.parent.resolve()==Path(os.environ['RUNNER_TEMP']).resolve() and ROOT.is_dir() and not ROOT.is_symlink()
ctx=ssl.create_default_context(cafile=str(ROOT/'ca.pem'))
class AppConnection(http.client.HTTPSConnection):
    def connect(self):
        # Fixed internal proxy DNS; TLS still verifies smarton.localhost.
        sock=socket.create_connection(('127.0.0.1',443) if PRIVATE else ('proxy',8443),timeout=self.timeout)
        self.sock=ctx.wrap_socket(sock,server_hostname='smarton.localhost')
class PrivateIssuerConnection(http.client.HTTPSConnection):
    def connect(self):
        sock=socket.create_connection(('127.0.0.1',8444),timeout=self.timeout)
        self.sock=ctx.wrap_socket(sock,server_hostname='smarton-owner-idp.localhost')
class Browser:
    def __init__(self):self.cookies={}
    def send(self,url,method='GET',fields=None,site='same-origin',tag=None,csrf=True):
        u=urlsplit(url); assert u.scheme=='https' and u.netloc in ('smarton.localhost',urlsplit(ISS).netloc)
        app=u.netloc=='smarton.localhost'
        c=AppConnection(u.netloc,8443,context=ctx,timeout=8) if app else PrivateIssuerConnection(u.hostname,8444,context=ctx,timeout=8) if PRIVATE else http.client.HTTPSConnection(u.netloc,443,context=ctx,timeout=8)
        h={'Host':u.netloc,'Sec-Fetch-Site':site}
        if app:
            pairs=[(name,value) for name,(value,strict) in self.cookies.items() if not(strict and site=='cross-site')]
            if pairs:h['Cookie']='; '.join(k+'='+v for k,v in pairs)
            if tag:h['X-SMARTon-Session-View']=tag
            if method=='POST':
                h['Origin']=APP
                if csrf:h['X-SMARTON-CSRF']='1'
        body=None if fields is None else urlencode(fields)
        if body is not None:h['Content-Type']='application/x-www-form-urlencoded'
        try:
            c.request(method,u.path+('?' + u.query if u.query else ''),body=body,headers=h);r=c.getresponse()
            for k,v in r.getheaders():
                if app and k.lower()=='set-cookie':
                    parsed=SimpleCookie();parsed.load(v)
                    for name,m in parsed.items():
                        assert m['secure'] and m['httponly'] and m['path']=='/' and not m['domain']
                        if m['max-age']=='0':self.cookies.pop(name,None)
                        else:self.cookies[name]=(m.value,m['samesite'].lower()=='strict')
            return r.status,r.getheader('Location'),r.read(65537)
        finally:c.close()
def start(b):
    status,loc,_=b.send(APP+'/login',site='none')
    assert status==303 and loc=='/login'
    status,loc,_=b.send(APP+'/login')
    assert status==303 and loc.startswith(ISS+'/authorize?')
    status,_,body=b.send(loc,site='cross-site');assert status==200
    return json.loads(body)['challenge']
def authenticate(b,challenge,user='owner-fixture',otp=None):
    return b.send(ISS+'/authenticate','POST',{'challenge':challenge,'user':user,'password':(ROOT/'password').read_text().strip(),'otp':otp if otp is not None else (ROOT/'otp').read_text().strip()})
def main():
    checks=[]
    def check(n,v):
        assert v,n
        checks.append(n)
        print(('078' if PRIVATE else '076')+' passed: '+n,flush=True)
    b=Browser()
    check('anonymous_session',b.send(APP+'/v1/session/status')[0]==401)
    check('anonymous_strategy',b.send(APP+'/v1/customer/strategy/approved-draft')[0]==401)
    challenge=start(b);s,_,_=authenticate(b,challenge,otp='wrong');check('wrong_mfa_denied',s==401)
    check('wrong_mfa_no_session',b.send(APP+'/v1/session/status')[0]==401)
    b=Browser();s,loc,_=authenticate(b,start(b),user='foreign-fixture');check('signed_unmapped_issuer_identity',s==303)
    check('foreign_subject_denied',b.send(loc,site='cross-site')[0] in (403,409))
    check('foreign_subject_no_session',b.send(APP+'/v1/session/status')[0]==401)
    b=Browser();s,loc,_=authenticate(b,start(b));check('issuer_mfa_success',s==303)
    status,redirect,_=b.send(loc,site='cross-site');check('actual_pkce_token_callback',status==303 and redirect=='/customer/')
    check('customer_shell',b.send(APP+redirect)[0]==200)
    status,_,body=b.send(APP+'/v1/session/status');tag=json.loads(body).get('viewTag')
    check('actual_authenticated_session',status==200 and isinstance(tag,str) and len(tag)==64)
    check('no_view_tag_denied',b.send(APP+'/v1/customer/connections/status')[0]==409)
    status,_,body=b.send(APP+'/v1/customer/connections/status',tag=tag)
    value=json.loads(body)
    check('scoped_customer_read',status==200 and value.get('readOnly') is True and value.get('providerRequestMade') is False)
    check('empty_unobserved_sources',set(value['sources'])=={'ga4','firebase','google_play','app_store','apple_ads','meta'} and all(r=={'state':'NOT_VERIFIED','asOf':None} for r in value['sources'].values()))
    status,_,body=b.send(APP+'/v1/customer/strategy/approved-draft',tag=tag)
    check('no_fabricated_draft',status==403 and json.loads(body)=={})
    check('separate_browser_denied',Browser().send(APP+'/v1/customer/connections/status',tag=tag)[0]==401)
    check('callback_replay_denied',b.send(loc,site='cross-site')[0] in (403,409))
    check('logout_without_csrf_denied',b.send(APP+'/v1/session/logout','POST',tag=tag,csrf=False)[0]==403)
    check('csrf_denial_retains_session',b.send(APP+'/v1/session/status')[0]==200)
    status,_,body=b.send(APP+'/v1/session/logout','POST',tag=tag)
    check('logout',status==200 and json.loads(body)=={'authenticated':False})
    check('logout_session_denied',b.send(APP+'/v1/session/status')[0]==401)
    check('logout_prior_tag_denied',b.send(APP+'/v1/customer/connections/status',tag=tag)[0]==401)
    print(json.dumps({'passed':len(checks),'checks':checks,'actualOidcProtocol':True,'actualOwnerLogin':False,'externalProviderCalls':0,**({'actualPrivateFixedPortProtocol':True} if PRIVATE else {})}))
if __name__=='__main__':main()

