"""Explicit initial owner-only boundary for the genuine *closed* SMARTon runtime.
The owner cookie is never forwarded to customer, MFA, queue or provider code.
"""
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from urllib.parse import parse_qs,urlsplit
from internal.auth.owner_password_session import digest,kdf
from .owner_source_register import response_rows
from .owner_asset_store import AssetStore,SHARE,byte_range
from internal.connectors.firebase_owner_projection import status as firebase_status

OWNER='__Host-smarton-owner'; CSRF='__Host-smarton-owner-csrf'
TOKEN=re.compile(r'[A-Za-z0-9_-]{43}',re.ASCII)
USERNAME=re.compile(r'[A-Za-z0-9_.@-]{1,96}',re.ASCII)
SECURITY=[('Cache-Control','no-store'),('Pragma','no-cache'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','same-origin'),('Strict-Transport-Security','max-age=31536000'),('Content-Security-Policy',"default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; style-src 'self'; script-src 'self'; connect-src 'self'")]

def cookie(name,value,max_age):
    return ('Set-Cookie',f'{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}')

def cookies(raw):
    if not isinstance(raw,str) or len(raw)>2048:return None
    result={}
    for part in raw.split(';') if raw else ():
        if '=' not in part:return None
        name,value=part.strip().split('=',1)
        if name not in (OWNER,CSRF) or name in result or not TOKEN.fullmatch(value):return None
        result[name]=value
    return result

def reply(start,status,body=b'',kind='text/html; charset=utf-8',extra=(),head=False):
    if not body and status[:1] in ('4','5'):
        body=('<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SMARTon</title><main><h1>Giriş tamamlanamadı / Sign-in could not be completed</h1><p>Bilgileri kontrol et ve tekrar dene. / Check your details and try again.</p><a href="/owner/login">Girişe dön / Return to sign-in</a></main></html>').encode('utf-8')
    start(status,[*SECURITY,('Content-Type',kind),('Content-Length',str(len(body))),*extra]);return [b'' if head else body]

def redirect(start,path,extra=()):return reply(start,'303 See Other',extra=[('Location',path),*extra])
def generation(token):return hashlib.sha256(b'smarton-owner-view-v1\0'+token.encode('ascii')).hexdigest()

class OwnerPasswordBoundary:
    """Only read-only shell assets; provider and customer identity remain closed."""
    def __init__(self,closed,authority,*,origin,username,setup_digest,assets,source_register=(),asset_store=None,firebase_receipt_reader=None,second_host=None):
        p=urlsplit(origin)
        if origin!='https://'+str(p.hostname) or not p.hostname or not USERNAME.fullmatch(username) or type(setup_digest) is not bytes or len(setup_digest)!=32:raise ValueError('owner configuration')
        if second_host is not None and (type(second_host) is not str or not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+',second_host) or second_host==p.hostname):raise ValueError('owner configuration')
        self._closed=closed;self.hosts=frozenset({p.hostname}|({second_host} if second_host else set()));self.authority=authority;self.origin=origin;self.host=p.hostname;self.username=username;self.setup_digest=setup_digest;self.assets=frozenset(assets);self.source_register=source_register;self.asset_store=asset_store if asset_store is not None else AssetStore({});self.firebase_receipt_reader=firebase_receipt_reader
    def closed(self,env,start):
        # The closed screen knows one name only. The second name was compared
        # whole before this; an Origin that is not its own stays refused.
        host=env.get('HTTP_HOST')
        if host!=self.host:
            env={**env,'HTTP_HOST':self.host}
            if env.get('HTTP_ORIGIN') is not None:env['HTTP_ORIGIN']=self.origin if env['HTTP_ORIGIN']=='https://'+host else 'null'
        return self._closed(env,start)
    def _form(self,start,action,session=False,head=False):
        csrf=secrets.token_urlsafe(32);setup=action=='setup'
        fields='' if session else '<label>Kullanıcı adı / Username <input name="username" autocomplete="username" required></label><label>Şifre / Password <input name="password" type="password" autocomplete="'+('new-password' if setup else 'current-password')+'" required></label>'
        if setup:fields+='<label>Tek kullanımlık kurulum kodu / One-time setup code <input name="setup_token" type="password" autocomplete="off" required></label>'
        label='Çıkış / Sign out' if session else ('Kur / Set up' if setup else 'Giriş / Sign in')
        body=('<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SMARTon</title><link rel="stylesheet" href="/customer/panel.css"><main><h1>SMARTon · '+label+'</h1><p>Yalnızca ilk sahip erişimi / Initial owner access only</p><form method="post" action="/owner/'+action+'"><input type="hidden" name="csrf" value="'+html.escape(csrf)+'">'+fields+'<button type="submit">'+label+'</button></form></main></html>').encode('utf-8')
        return reply(start,'200 OK',body,'text/html; charset=utf-8',[cookie(CSRF,csrf,600)],head=head)
    def _post(self,env,jar,expected):
        if env.get('HTTP_ORIGIN')!='https://'+env['HTTP_HOST'] or env.get('HTTP_SEC_FETCH_SITE') not in (None,'same-origin') or env.get('CONTENT_TYPE') not in ('application/x-www-form-urlencoded','application/x-www-form-urlencoded; charset=UTF-8'):raise ValueError('origin')
        length=env.get('CONTENT_LENGTH','')
        if not re.fullmatch(r'[1-9][0-9]{0,3}',length) or int(length)>2048:raise ValueError('body')
        raw=env['wsgi.input'].read(int(length));
        if len(raw)!=int(length):raise ValueError('body')
        d=parse_qs(raw.decode('ascii'),strict_parsing=True,keep_blank_values=True,max_num_fields=4,encoding='utf-8',errors='strict')
        if set(d)!=expected|{'csrf'} or any(len(v)!=1 for v in d.values()):raise ValueError('form')
        d={k:v[0] for k,v in d.items()}
        if not TOKEN.fullmatch(d['csrf']) or not jar.get(CSRF) or not hmac.compare_digest(d['csrf'],jar[CSRF]):raise ValueError('csrf')
        return d
    def _customer_shell(self,env,start,token):
        # Explicit assurance marker only on the owner-authenticated HTML route.
        # Never mutate files or customer state; serve underlying existing CSP.
        if env.get('REQUEST_METHOD')=='HEAD':return self.closed(env,start)
        captured=[]
        def collect(status,headers,exc_info=None):captured.append((status,list(headers)))
        result=self.closed(env,collect)
        try:body=b''.join(result)
        finally:
            if hasattr(result,'close'):result.close()
        if len(captured)!=1:raise ValueError('shell response')
        status,headers=captured[0];typ=[v for k,v in headers if k.lower()=='content-type']
        if status!='200 OK' or typ!=['text/html; charset=utf-8'] or body.count(b'<body>')!=1:raise ValueError('shell response')
        banner=('<aside id="smarton-owner-assurance" data-generation="'+generation(token)+'" role="status">Sahip girişi: kullanıcı adı ve şifre / Owner sign-in: username and password. Müşteri MFA, veri ve sağlayıcılar kapalıdır / Customer MFA, data and providers are disabled. <a href="/owner/logout">Çıkış / Sign out</a></aside>').encode('utf-8')
        body=body.replace(b'<body>',b'<body>'+banner,1)
        headers=[(k,v+"; media-src 'self'" if k.lower()=='content-security-policy' else v) for k,v in headers if k.lower() not in ('content-length','cache-control','etag','last-modified')]
        if not self.authority.resolve(token):return redirect(start,'/owner/login')
        start(status,[*headers,('Content-Length',str(len(body))),('Cache-Control','no-store'),('X-SMARTon-Owner-Generation',generation(token))]);return [body]
    def __call__(self,env,start):
        path=env.get('PATH_INFO'); method=env.get('REQUEST_METHOD');head=method=='HEAD'
        if env.get('smarton.gateway.peer_verified') is not True or env.get('wsgi.url_scheme')!='https':return reply(start,'403 Forbidden')
        if env.get('HTTP_HOST') not in self.hosts:return reply(start,'421 Misdirected Request')
        if env.get('QUERY_STRING') or env.get('HTTP_TRANSFER_ENCODING') or any(env.get(k) for k in ('HTTP_AUTHORIZATION','HTTP_X_SMARTON_SESSION_VIEW')):return reply(start,'400 Bad Request')
        if method not in ('GET','HEAD','POST'):return reply(start,'405 Method Not Allowed')
        if method!='POST' and (env.get('CONTENT_LENGTH') not in (None,'','0') or env.get('CONTENT_TYPE')):return reply(start,'400 Bad Request')
        jar=cookies(env.get('HTTP_COOKIE',''))
        if jar is None:return reply(start,'400 Bad Request')
        token=jar.get(OWNER)
        clean={k:v for k,v in env.items() if k not in ('HTTP_COOKIE','HTTP_FORWARDED','HTTP_X_REAL_IP') and not k.startswith('HTTP_X_FORWARDED_')}
        try:
            if path in ('/health','/ready') and method in ('GET','HEAD'):return self.closed(clean,start)
            if path in ('/owner/login','/owner/setup','/owner/logout'):
                action=path.rsplit('/',1)[1]
                if method in ('GET','HEAD'):
                    if action=='logout' and not self.authority.resolve(token):return redirect(start,'/owner/login')
                    if action=='setup' and self.authority.credential() is not None:return redirect(start,'/owner/login')
                    if action=='login' and self.authority.credential() is None:return redirect(start,'/owner/setup')
                    return self._form(start,action,action=='logout',head)
                try:d=self._post(env,jar,set() if action=='logout' else ({'username','password','setup_token'} if action=='setup' else {'username','password'}))
                except (ValueError,UnicodeError,KeyError,TypeError):return reply(start,'400 Bad Request')
                if action=='logout':
                    if token is None or not self.authority.resolve(token) or not self.authority.revoke(token):return reply(start,'401 Unauthorized',extra=[cookie(OWNER,'',0),cookie(CSRF,'',0)])
                    return redirect(start,'/owner/login',[cookie(OWNER,'',0),cookie(CSRF,'',0)])
                if not self.authority.reserve():return reply(start,'429 Too Many Requests',extra=[('Retry-After','300')])
                username=d['username']; password=d['password']
                if not USERNAME.fullmatch(username) or not 1<=len(password.encode('utf-8'))<=256:return reply(start,'401 Unauthorized')
                user_ok=hmac.compare_digest(username,self.username)
                if action=='setup':
                    t=digest(d['setup_token'])
                    if not user_ok or t is None or not hmac.compare_digest(t,self.setup_digest) or len(password)<12 or not self.authority.enroll(password):return reply(start,'401 Unauthorized')
                    return redirect(start,'/owner/login',[cookie(CSRF,'',0)])
                credential=self.authority.credential();salt,verifier=credential if credential else (b'\0'*32,b'\0'*32)
                valid=hmac.compare_digest(kdf(password,salt),verifier)
                if not (user_ok and credential and valid):return reply(start,'401 Unauthorized')
                issued=self.authority.issue()
                if not issued:return reply(start,'503 Service Unavailable')
                return redirect(start,'/customer/',[cookie(OWNER,issued,900),cookie(CSRF,'',0)])
            if method=='POST':return reply(start,'503 Service Unavailable')
            if path=='/owner/assets':
                if not self.authority.resolve(token):return reply(start,'401 Unauthorized')
                body=json.dumps({'version':1,'generation':generation(token),'assets':self.asset_store.metadata()},ensure_ascii=False,separators=(',',':')).encode('utf-8')
                if not self.authority.resolve(token):return reply(start,'401 Unauthorized')
                return reply(start,'200 OK',body,'application/json; charset=utf-8',extra=[('X-SMARTon-Owner-Generation',generation(token))],head=head)
            target=SHARE.fullmatch(path or '')
            if target:
                if not self.authority.resolve(token) or not hmac.compare_digest(target[1],generation(token)):return reply(start,'401 Unauthorized')
                asset=self.asset_store.get(target[2])
                if asset is None:return reply(start,'404 Not Found')
                try:lo,hi,partial=byte_range(env.get('HTTP_RANGE'),len(asset.body))
                except ValueError:return reply(start,'416 Range Not Satisfiable',extra=[('Content-Range','bytes */'+str(len(asset.body)))],head=head)
                if not self.authority.resolve(token):return reply(start,'401 Unauthorized')
                headers=[*SECURITY,('Content-Type',asset.mime),('Content-Length',str(hi-lo+1)),('Accept-Ranges','bytes'),('Content-Disposition','inline'),('Cross-Origin-Resource-Policy','same-origin'),('X-SMARTon-Owner-Generation',generation(token))]
                if partial:headers.append(('Content-Range',f'bytes {lo}-{hi}/{len(asset.body)}'))
                start('206 Partial Content' if partial else '200 OK',headers)
                if head:return [b'']
                def stream():
                    # Existing authorized response only; stop a long transfer when
                    # current owner validation fails, never send further bytes.
                    deadline=env.get('smarton.asset.deadline',time.monotonic()+10.)
                    timeout=env.get('smarton.asset.timeout')
                    for pos in range(lo,hi+1,256*1024):
                        if time.monotonic()>=deadline or not self.authority.resolve(token):return
                        left=deadline-time.monotonic()
                        if left<=0:return
                        if callable(timeout):timeout(left)
                        yield asset.body[pos:min(pos+256*1024,hi+1)]
                return stream()
            if path=='/owner/source-register':
                if not self.authority.resolve(token):return reply(start,'401 Unauthorized')
                metadata=firebase_status(self.firebase_receipt_reader)
                body=json.dumps({'version':1,'generation':generation(token),'provider_data_live':False,'rows':response_rows(self.source_register),'firebase_project_metadata':metadata},ensure_ascii=False,separators=(',',':')).encode('utf-8')
                if not self.authority.resolve(token):return reply(start,'401 Unauthorized')
                return reply(start,'200 OK',body,'application/json; charset=utf-8',extra=[('X-SMARTon-Owner-Generation',generation(token))],head=head)
            if path=='/owner/status':
                if not self.authority.resolve(token):return reply(start,'401 Unauthorized')
                body=json.dumps({'authenticated':True,'assurance':'owner-password-only','customer_mfa':False,'customer_data_ready':False,'provider_ready':False,'generation':generation(token)},separators=(',',':')).encode()
                return reply(start,'200 OK',body,'application/json',extra=[('X-SMARTon-Owner-Generation',generation(token))],head=head)
            if path=='/customer/panel.css':return self.closed(clean,start) # public stylesheet, no data
            if path not in self.assets and path not in ('/','/customer'):return reply(start,'503 Service Unavailable')
            if not self.authority.resolve(token):return redirect(start,'/owner/login')
            if path in ('/','/customer'):return redirect(start,'/customer/')
            if path in ('/customer/','/customer/index.html'):return self._customer_shell(clean,start,token)
            return self.closed(clean,start)
        except Exception:return reply(start,'503 Service Unavailable')
