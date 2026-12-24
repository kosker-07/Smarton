"""Two exact names over real HTTPS and the private mTLS hop; certificates disposable."""
import hashlib,os,re,secrets,socket,ssl,tempfile,threading,unittest,urllib.parse
from pathlib import Path
from internal.auth.owner_password_session import digest
from internal.runtime import railway_owner_ingress_081 as gw
from internal.runtime.owner_password_http import OwnerPasswordBoundary,OWNER
from internal.runtime.railway_closed import ClosedRailwayBoundary
from test_owner_asset_tls import certificates,client,server
from test_owner_password_http import Authority

class TwoHosts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);root=Path(self.temp.name);self.ca,pairs=certificates(root)
        self.auth=Authority();self.auth.enroll('secret-password');self.auth.reserve=lambda:True;self.seen=[]
        def runtime(env,start):
            self.seen.append((env['HTTP_HOST'],env.get('HTTP_ORIGIN')))
            if env.get('HTTP_ORIGIN') not in (None,gw.ORIGIN):start('403 Forbidden',[('Content-Length','0')]);return [b'']
            body=b'<html><body>genuine</body></html>';start('200 OK',[('Content-Type','text/html; charset=utf-8'),('Content-Length',str(len(body)))]);return [body]
        assets=['/customer/','/customer/panel.css'];closed=ClosedRailwayBoundary(runtime,origin=gw.ORIGIN,assets=assets)
        app=OwnerPasswordBoundary(closed,self.auth,origin=gw.ORIGIN,username='owner',setup_digest=digest(secrets.token_urlsafe(32)),assets=assets,second_host=gw.BRAND_HOST)
        pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pairs['gateway'][0].read_text())).hexdigest()
        self.private=gw.PrivateApp(('127.0.0.1',0),server(pairs['private'],self.ca),pin,app,assets,owner_only=True)
        self.edge=gw.PublicGateway(('127.0.0.1',0),server(pairs['public']),app_address='127.0.0.1',app_port=self.private.server_port,app_sni='private.localhost',app_tls=client(self.ca,pairs['gateway']),assets=assets,owner_only=True)
        for s in (self.private,self.edge):
            threading.Thread(target=s.serve_forever,daemon=True).start();self.addCleanup(s.server_close);self.addCleanup(s.shutdown)
    def ask(self,host,path,method='GET',jar=None,fields=None,origin=None,sni=None):
        c=gw.NumericHTTPS('127.0.0.1',self.edge.server_port,sni or gw.PANEL_HOST,client(self.ca));h={'Host':host}
        if jar:h['Cookie']='; '.join(k+'='+v for k,v in jar.items())
        if origin is not None:h['Origin']=origin
        body=None
        if fields is not None:body=urllib.parse.urlencode(fields).encode();h['Content-Type']='application/x-www-form-urlencoded'
        try:
            c.request(method,path,body=body,headers=h);r=c.getresponse();b=r.read()
            return r.status,b,[v for k,v in r.getheaders() if k.lower()=='set-cookie'],r.getheader('Location')
        finally:c.close()
    def form(self,host,path,jar=None):
        s,b,cookies,_=self.ask(host,path,jar=jar,sni=host);self.assertEqual(s,200)
        name,value=cookies[0].split(';')[0].split('=');self.assertNotIn('domain',cookies[0].lower());return {**(jar or {}),name:value},value
    def login(self,host):
        jar,csrf=self.form(host,'/owner/login');fields={'csrf':csrf,'username':'owner','password':'secret-password'}
        other=next(iter(gw.HOSTS-{host}))
        for origin in ('https://'+other,'http://'+host,'https://'+host+':443','https://x.'+host,'null',None):
            self.assertEqual(self.ask(host,'/owner/login','POST',jar,fields,origin,host)[0],400,origin)
        s,_,cookies,where=self.ask(host,'/owner/login','POST',jar,fields,'https://'+host,host);self.assertEqual((s,where),(303,'/customer/'))
        issued=next(c for c in cookies if c.startswith(OWNER+'='))
        for part in ('Path=/','Secure','HttpOnly','SameSite=Strict'):self.assertIn(part,issued)
        self.assertNotIn('domain',issued.lower());return {OWNER:issued.split(';')[0].split('=')[1]}
    def test_both_names_complete_sign_in(self):
        self.assertEqual(gw.HOSTS,{'smarton-app-production.up.railway.app','smarton.4you-tech.com'})
        for host in sorted(gw.HOSTS):
            with self.subTest(host):
                self.assertEqual(self.ask(host,'/health',sni=host)[0],200);self.assertEqual(self.ask(host,'/customer/',sni=host)[3],'/owner/login')
                jar=self.login(host);s,b,_,_=self.ask(host,'/customer/',jar=jar,sni=host);self.assertEqual(s,200);self.assertIn(b'genuine',b)
                out,csrf=self.form(host,'/owner/logout',jar);other=next(iter(gw.HOSTS-{host}))
                self.assertEqual(self.ask(host,'/owner/logout','POST',out,{'csrf':csrf},'https://'+other,host)[0],400);self.assertEqual(self.ask(host,'/owner/status',jar=jar,sni=host)[0],200)
                self.assertEqual(self.ask(host,'/owner/logout','POST',out,{'csrf':csrf},'https://'+host,host)[0],303);self.assertEqual(self.ask(host,'/owner/status',jar=jar,sni=host)[0],401)
        self.assertEqual({h for h,_ in self.seen},{gw.PANEL_HOST})
    def test_screen_origin_belongs_to_its_name(self):
        for host in sorted(gw.HOSTS):
            other=next(iter(gw.HOSTS-{host}))
            for origin,status in (('https://'+host,200),('https://'+other,403),('https://evil.invalid',403)):
                self.assertEqual(self.ask(host,'/customer/panel.css',origin=origin)[0],status,(host,origin))
    def test_every_other_name_refused(self):
        b=gw.BRAND_HOST
        for host in ('evil.invalid','4you-tech.com','www.4you-tech.com','x.'+b,b+'.',b+':443',b.upper(),b+'.evil.invalid','smarton-app-production.up.railway.app.evil.invalid','other.up.railway.app','127.0.0.1','','bed4book.com'):
            for path in ('/health','/owner/login','/customer/panel.css'):self.assertEqual(self.ask(host,path)[0],421,host)
        self.assertEqual(self.ask('healthcheck.railway.app','/owner/login')[0],421);self.assertEqual(self.seen,[])
    def test_two_host_headers_and_forwarded_name(self):
        def raw(lines):
            with socket.create_connection(('127.0.0.1',self.edge.server_port),timeout=5) as s,client(self.ca).wrap_socket(s,server_hostname=gw.BRAND_HOST) as t:
                t.sendall(('GET /health HTTP/1.1\r\n'+''.join(x+'\r\n' for x in lines)+'\r\n').encode());return t.recv(64)
        self.assertIn(b' 421',raw(['Host: '+gw.BRAND_HOST,'Host: '+gw.PANEL_HOST]));self.assertIn(b' 421',raw([]))
        self.assertIn(b' 421',raw(['Host: evil.invalid','X-Forwarded-Host: '+gw.BRAND_HOST]))
    def test_private_hop_refuses_other_names_itself(self):
        app=lambda **k:OwnerPasswordBoundary(lambda e,s:[],self.auth,origin=gw.ORIGIN,username='owner',setup_digest=b'x'*32,assets=[],**k)
        for bad in ('*.4you-tech.com','https://x.example','X.example','',gw.PANEL_HOST,'x.example:443',5):
            with self.assertRaises(ValueError):app(second_host=bad)
        out=[];env={'smarton.gateway.peer_verified':True,'wsgi.url_scheme':'https','HTTP_HOST':gw.BRAND_HOST,'PATH_INFO':'/health','REQUEST_METHOD':'GET'}
        app()(env,lambda s,h:out.append(s));self.assertEqual(out,['421 Misdirected Request'])
if __name__=='__main__':unittest.main()
