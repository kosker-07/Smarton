import io, unittest, urllib.parse, secrets
from internal.runtime.owner_password_http import OwnerPasswordBoundary,OWNER,CSRF
from internal.auth.owner_password_session import digest,kdf
class Authority:
    def __init__(self):self.v=None;self.token=None;self.n=0
    def credential(self):return self.v
    def reserve(self):self.n+=1;return self.n<=5
    def enroll(self,p):
        if self.v:return False
        self.v=(b'a'*32,kdf(p,b'a'*32));return True
    def issue(self):self.token=secrets.token_urlsafe(32);return self.token
    def resolve(self,t):return t is not None and t==self.token
    def revoke(self,t):
        if not self.resolve(t):return False
        self.token=None;return True
class Test(unittest.TestCase):
    def setUp(self):
        self.auth=Authority();self.key=secrets.token_urlsafe(32);self.seen=[]
        def runtime(e,start):
            self.assertNotIn('HTTP_COOKIE',e);self.seen.append(e['PATH_INFO']);body=b'<html><body>genuine</body></html>';start('200 OK',[('Content-Type','text/html; charset=utf-8'),('Content-Length',str(len(body)))]);return [body]
        self.app=OwnerPasswordBoundary(runtime,self.auth,origin='https://smarton.example',username='owner',setup_digest=digest(self.key),assets=['/customer/','/customer/index.html','/customer/panel.css'])
    def req(self,path,method='GET',values=None,jar='',origin='https://smarton.example',host='smarton.example',tls=True):
        raw=urllib.parse.urlencode(values or {}).encode() if method=='POST' else b''; out=[]
        env={'PATH_INFO':path,'REQUEST_METHOD':method,'HTTP_HOST':host,'smarton.gateway.peer_verified':tls,'wsgi.url_scheme':'https','HTTP_COOKIE':jar,'HTTP_ORIGIN':origin,'QUERY_STRING':'','CONTENT_LENGTH':str(len(raw)),'wsgi.input':io.BytesIO(raw)}
        if method=='POST':env['CONTENT_TYPE']='application/x-www-form-urlencoded'
        body=b''.join(self.app(env,lambda status,headers:out.append((status,headers))))
        return out[0][0],out[0][1],body
    def getcsrf(self,p,jar=''):
        status,h,b=self.req(p,jar=jar);self.assertEqual(status,'200 OK');c=[v.split(';')[0] for k,v in h if k=='Set-Cookie'][0];self.assertIn(c.split('=')[1].encode(),b);return c
    def enroll(self):
        c=self.getcsrf('/owner/setup');v={'csrf':c.split('=')[1],'username':'owner','password':'secret-password','setup_token':self.key};self.assertEqual(self.req('/owner/setup','POST',v,c)[0],'303 See Other');self.assertEqual(self.req('/owner/setup','POST',v,c)[0],'401 Unauthorized')
    def login(self):
        c=self.getcsrf('/owner/login');v={'csrf':c.split('=')[1],'username':'owner','password':'secret-password'};s,h,b=self.req('/owner/login','POST',v,c);self.assertEqual(s,'303 See Other');v=[v for k,v in h if k=='Set-Cookie' and v.startswith(OWNER+'=')][0];self.assertIn('Secure; HttpOnly; SameSite=Strict; Max-Age=900',v);return v.split(';')[0]
    def test_owner_flow(self):
        self.assertEqual(self.req('/customer/')[0],'303 See Other');self.enroll();jar=self.login();s,h,b=self.req('/customer/',jar=jar);self.assertEqual(s,'200 OK');self.assertIn(b'Owner sign-in',b);self.assertIn(b'genuine',b);self.assertIn(b'owner-password-only',self.req('/owner/status',jar=jar)[2]);self.assertEqual(self.req('/v1/session',jar=jar)[0],'503 Service Unavailable');c=self.getcsrf('/owner/logout',jar);self.assertEqual(self.req('/owner/logout','POST',{'csrf':c.split('=')[1]},jar+'; '+c)[0],'303 See Other');self.assertEqual(self.req('/owner/status',jar=jar)[0],'401 Unauthorized')
    def test_csrf_origin_caps(self):
        c=self.getcsrf('/owner/setup');v={'csrf':c.split('=')[1],'username':'owner','password':'secret-password','setup_token':self.key};self.assertEqual(self.req('/owner/setup','POST',v,c,origin='https://evil.example')[0],'400 Bad Request');self.assertEqual(self.req('/owner/setup','POST',dict(v,csrf='x'),c)[0],'400 Bad Request');self.assertEqual(self.auth.n,0);self.assertEqual(self.req('/owner/setup',tls=False)[0],'403 Forbidden');self.auth.n=5;self.assertEqual(self.req('/owner/setup','POST',v,c)[0],'429 Too Many Requests');self.assertEqual(self.req('/owner/setup',host='evil.example')[0],'421 Misdirected Request')
if __name__=='__main__':unittest.main()
