"""The whole signed-in customer visit in a real browser, once in Turkish and once in English.

Real: the customer image as it would be deployed (its own entry, nonroot, read-only), its public
listener, its own mTLS hop inside, one client certificate per database login, PostgreSQL 16 that
refuses a password without that certificate, the sign-in with PKCE and signed tokens.
Not real: the identity provider (a test server of this file, no person behind it), the HTTPS edge
in front of the container (a small relay here, Railway's own later), the certificate authority,
and every customer. The network of the container has no way out; both names point to this machine.
"""
import base64,html,http.client,json,os,secrets,ssl,time
from contextlib import contextmanager
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import parse_qsl,urlencode,urlsplit
import subprocess
from wsgiref.simple_server import make_server
import jwt
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec,rsa
from cryptography.hazmat.primitives.serialization import Encoding,NoEncryption,PrivateFormat,PublicFormat
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID
from playwright.sync_api import sync_playwright
from session_http_harness import TLSQuiet
from profile_019_harness import ConcurrentFixtureServer
from internal.auth.oidc_identity import SubjectBinding

HOST='smarton.4you-tech.com';ORIGIN='https://'+HOST;IDP='fixture-idp.example.invalid';ISSUER='https://'+IDP
CLIENT='fixture-customer-panel';ACR='fixture:mfa';AT={HOST:'127.41.7.3',IDP:'127.41.7.2'}
VIEWS=('overview','strategy','agents','competitors','creative','connections','profiles','budget','reports','audit')
TEXT={'tr':dict(pick='Türkçe',sign_in='Giriş yap',sign_out='Çıkış yap',verified='Doğrulanmış oturum',ga4='Gözlemi görüntüle',ga4_none='Doğrulanmış gözlem kullanılamıyor',draft='Onaylı taslağı oku',draft_none='Güncel onaylı strateji içeriği bulunmuyor.',
        views=('Genel bakış','Strateji','Ajanlar ve faaliyetler','Rakip analizi','İçerik stüdyosu','Bağlantılar','Pazarlama profilleri','Maliyetler ve bütçeler','Raporlar','Denetim ve istisnalar')),
      'en':dict(pick='English',sign_in='Sign in',sign_out='Sign out',verified='Verified session',ga4='View observation',ga4_none='No verified observation available',draft='Read approved draft',draft_none=None,
        views=('Overview','Strategy','Agents and activity','Competitor insights','Creative studio','Connections','Marketing profiles','Costs and budgets','Reports','Audit and exceptions'))}

# Every private answer the customer address lets through, and the panel's own reads it does not.
PRIVATE=('/v1/customer/connections/status','/v1/customer/strategy/final-status','/v1/customer/strategy/approved-draft','/v1/observations/gm/readiness','/v1/observations/a13/latest','/v1/observations/ga4/latest',
    '/v1/observations/ga4/reports/overview','/v1/observations/ga4/reports/channels','/v1/observations/ga4/reports/daily',*('/v1/profiles/'+k+'/latest' for k in ('product','brand','market','price','goal')))
NOT_LET_THROUGH=('/v1/jobs/status','/v1/budgets/operating/2026-12-01/USD','/v1/snapshots/x/versions/1')
class TestIdentityProvider:
    """A separate site: it asks who signs in, and gives one code for one exact token request."""
    def __init__(self,secret):
        self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048);self.secret=secret;self.codes={};self.visits=[];self.exchanges=[]
    def token(self,ask,who):
        now=int(time.time());mfa=who!='no-mfa'
        return jwt.encode({'iss':ISSUER,'sub':who,'aud':CLIENT,'exp':now+120,'iat':now-1,'auth_time':now-2,'nonce':ask['nonce'],'acr':ACR if mfa else 'fixture:password','amr':['pwd','mfa'] if mfa else ['pwd']},self.key,algorithm='RS256',headers={'kid':'k1'})
    def __call__(self,env,start):
        path,method=env['PATH_INFO'],env['REQUEST_METHOD'];form=dict(parse_qsl(env['wsgi.input'].read(int(env.get('CONTENT_LENGTH') or 0)).decode())) if method=='POST' else {}
        def say(status,body=b'',kind='text/html; charset=utf-8',*more):start(status,[('Content-Type',kind),('Content-Length',str(len(body))),('Cache-Control','no-store'),*more]);return [body]
        if (method,path)==('GET','/authorize'):
            ask=dict(parse_qsl(env['QUERY_STRING'],strict_parsing=True))
            good=(ask.get('response_type'),ask.get('client_id'),ask.get('redirect_uri'),ask.get('code_challenge_method'),ask.get('scope'),ask.get('prompt'),ask.get('acr_values'))==('code',CLIENT,ORIGIN+'/oidc/callback','S256','openid','login',ACR) and all(ask.get(k) for k in ('state','nonce','code_challenge'))
            self.visits.append((good,'__Host-smarton' in env.get('HTTP_COOKIE','')))
            if not good:return say('400 Bad Request')
            ticket=secrets.token_urlsafe(24);self.codes[ticket]=ask
            return say('200 OK',('<!doctype html><title>Test sign-in</title><h1>Test identity provider, no real person</h1><form method="post" action="/approve"><input type="hidden" name="ticket" value="'+html.escape(ticket)+'">'+''.join('<button name="who" value="'+w+'">'+w+'</button>' for w in ('customer','other-tenant','stranger','no-mfa'))+'</form>').encode())
        if (method,path)==('POST','/approve') and form.get('ticket') in self.codes:
            ask=self.codes.pop(form['ticket']);code=secrets.token_urlsafe(24);self.codes[code]=(ask,form['who'])
            return say('303 See Other',b'','text/plain',('Location',ask['redirect_uri']+'?'+urlencode({'code':code,'state':ask['state']})))
        if (method,path)==('POST','/token'):
            found=self.codes.pop(form.get('code'),None)
            good=type(found) is tuple and form.get('grant_type')=='authorization_code' and form.get('client_id')==CLIENT and secrets.compare_digest(form.get('client_secret',''),self.secret) and form.get('redirect_uri')==ORIGIN+'/oidc/callback' and base64.urlsafe_b64encode(sha256(form.get('code_verifier','').encode()).digest()).rstrip(b'=').decode()==found[0]['code_challenge']
            self.exchanges.append(good)
            return say('200 OK',json.dumps({'id_token':self.token(*found),'token_type':'Bearer'}).encode(),'application/json') if good else say('400 Bad Request',b'{}','application/json')
        return say('404 Not Found')

@contextmanager
def served(address,app,cert,key):
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
    for left in range(20,-1,-1):
        # Once a run found this port taken; who holds it is printed, and the start waits a little.
        try:server=make_server(address,443,app,server_class=ConcurrentFixtureServer,handler_class=TLSQuiet);break
        except OSError:
            if left in (20,0):print('STAT port taken',address,subprocess.run('sudo ss -tanp | grep :443; grep -i :01BB /proc/net/tcp /proc/net/tcp6',shell=True,text=True,capture_output=True).stdout[-1500:],flush=True)
            if not left:raise
            time.sleep(.5)
    with server:
        server.socket=tls.wrap_socket(server.socket,server_side=True);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield
        finally:server.shutdown();thread.join(timeout=5)

IMAGE='smarton-customer-mtls:local';NET='smarton-customer-net';BOX='smarton-customer-box';DB_HOST='smarton-customer-db.railway.internal'
# Every reader the customer program can have today; the 046 reports are not installed in this fixture.
ON=('PROFILE','GA4_CUSTOMER','A13_CUSTOMER','GM_READINESS','GM_FINAL_STATUS','GM_CUSTOMER_DRAFT')
READERS=('oidc_challenge_runtime','browser_session_runtime','profile_reader','ga4_customer_reader','a13_customer_reader','gm_readiness_reader','gm_final_status_reader','gm_customer_draft_reader')

def sh(*x,ok=True,data=None):
    r=subprocess.run(x,text=True,capture_output=True,timeout=90,input=data)
    if ok and r.returncode:raise AssertionError('step '+' '.join(x[:5])+': '+(r.stdout+r.stderr)[-600:])
    return r

class Authority:
    """One test authority: the certificates of the database logins and of the identity provider."""
    def __init__(self):
        self.key=ec.generate_private_key(ec.SECP256R1());self.name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'SMARTon test authority')]);self.pem=self.make('SMARTon test authority',self.key,None)
    def make(self,name,key,use,names=()):
        now=datetime.now(timezone.utc);ca=use is None;flags=dict.fromkeys(('digital_signature','content_commitment','key_encipherment','data_encipherment','key_agreement','key_cert_sign','crl_sign','encipher_only','decipher_only'),False)
        flags.update({'key_cert_sign':True,'crl_sign':True} if ca else {'digital_signature':True})
        b=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])).issuer_name(self.name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(hours=6)).add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),True).add_extension(x509.KeyUsage(**flags),True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),False))
        if use is not None:b=b.add_extension(x509.ExtendedKeyUsage([use]),False)
        if names:b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),False)
        return b.sign(self.key,hashes.SHA256()).public_bytes(Encoding.PEM)
    def pair(self,name,use,names=()):
        key=ec.generate_private_key(ec.SECP256R1());return self.make(name,key,use,names),key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())

TOOK={}
@contextmanager
def customer_program(idp,secret,bindings,expect,asking=False,display=False,budget_only=False,budget_enabled=False):
    """The deployed program, reached the way its host would reach it. Nothing in it is patched."""
    import w07_service_harness as pg
    from internal.runtime.launch import _ROLES
    b64=lambda b:base64.b64encode(b).decode();roles=(*_ROLES,'oidc_challenge_runtime','browser_session_runtime',*(('customer_budget_reader',) if budget_enabled else ())) if budget_only else (*_ROLES,*READERS,*(('customer_strategy_requester',) if asking else ()));authority=Authority();usual=pg.DB
    psql=lambda command:sh('docker','exec','-u','postgres','role055-pg16','psql','-U',pg.ADMIN_USER,'-d','postgres','-v','ON_ERROR_STOP=1','-Atc',command).stdout.strip()
    def rename(old,new):
        end=time.monotonic()+15
        while psql("SELECT count(*) FROM pg_stat_activity WHERE datname='"+old+"'")!='0':
            if time.monotonic()>end:raise AssertionError('still connected: '+psql("SELECT string_agg(usename||' '||state,', ') FROM pg_stat_activity WHERE datname='"+old+"'"))
            time.sleep(.2)
        psql(f'ALTER DATABASE {old} RENAME TO {new}')
    with TemporaryDirectory() as folder:
        root=Path(folder);(root/'ca.pem').write_bytes(authority.pem);(root/'ca.pem').chmod(0o644)
        for name,pem in zip(('idp.pem','idp.key'),authority.pair('test identity provider',ExtendedKeyUsageOID.SERVER_AUTH,(IDP,))):(root/name).write_bytes(pem)
        policy={'issuer':ISSUER,'authorization_endpoint':ISSUER+'/authorize','token_endpoint':ISSUER+'/token','jwks_endpoint':ISSUER+'/jwks','client_id':CLIENT,'provider_ref':'smarton-customer','keys':{'k1':idp.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
            'bindings':{who:{'tenant':b.tenant,'subject':b.subject} for who,b in bindings.items()},'mfa_acr':[ACR]}
        env={'SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE':'1','SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE':'1','SMARTON_ORIGIN':ORIGIN,'SMARTON_DATABASE':'smarton','SMARTON_OIDC_ENABLE':'1','SMARTON_PROVIDER_MODE':'local_chatgpt','SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_GA4_ENABLE':'0','SMARTON_PROFILE_ENABLE':'0' if budget_only else '1',
            **({} if budget_only else {'SMARTON_'+x+y:'1' for x in ON[1:] for y in ('_ENABLE','_READ_AUTHORIZED')}),**({'SMARTON_CUSTOMER_BUDGET_READ_ENABLE':'1','SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED':'1'} if budget_enabled else {}),**({'SMARTON_CUSTOMER_STRATEGY_REQUEST'+y:'1' for y in ('_ENABLE','_AUTHORIZED')} if asking else {}),**({'SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1':'1'} if display else {}),'SMARTON_RAILWAY_DB_CA_B64':b64(Path(os.environ['ROLE052_TEST_CA']).read_bytes()),'SMARTON_CUSTOMER_OIDC_POLICY_B64':b64(json.dumps(policy).encode()),
            'SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64':b64(secret.encode()),'SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64':b64(secrets.token_bytes(32)),'SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64':b64(secrets.token_bytes(32))}
        for role in roles:
            crt,key=authority.pair(role,ExtendedKeyUsageOID.CLIENT_AUTH);name=role.upper();env['SMARTON_RAILWAY_DB_CLIENT_'+name+'_CERT_B64']=b64(crt);env['SMARTON_RAILWAY_DB_CLIENT_'+name+'_KEY_B64']=b64(key)
            env['SMARTON_DB_'+name]=f'host={DB_HOST} port=5432 dbname=smarton user={role} password={pg.ROLES[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem'
        (root/'env').write_text(''.join(k+'='+v+'\n' for k,v in env.items()));(root/'env').chmod(0o600)
        try:
            sh('docker','network','create','--internal',NET);net=json.loads(sh('docker','network','inspect',NET).stdout)[0]['IPAM']['Config'][0]
            sh('docker','network','connect','--alias',DB_HOST,NET,'role055-pg16')
            # The rule for each login is the one of the deployed database: the password and the certificate with its own name.
            rules=''.join(f"hostssl smarton {r} {net['Subnet']} scram-sha-256 clientcert=verify-full clientname=CN\n" for r in roles)+f"host all all {net['Subnet']} reject\n"
            sh('docker','exec','-i','-u','postgres','role055-pg16','sh','-ec','cat >/tmp/client-ca.pem',data=authority.pem.decode())
            sh('docker','exec','-i','-u','postgres','role055-pg16','sh','-ec','f=$(psql -U "$POSTGRES_USER" -d postgres -Atc "SHOW hba_file"); cp "$f" /tmp/hba.before; { cat; cat /tmp/hba.before; } >/tmp/hba.new; cat /tmp/hba.new >"$f"',data=rules)
            psql("ALTER SYSTEM SET ssl_ca_file='/tmp/client-ca.pem'");psql('SELECT pg_reload_conf()');rename(usual,'smarton')
            with served(net['Gateway'],idp,str(root/'idp.pem'),str(root/'idp.key')):
                sh('docker','run','-d','--name',BOX,'--network',NET,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/run/secrets:uid=65534,gid=65534,mode=0700','--tmpfs','/tmp:mode=1777','--add-host',IDP+':'+net['Gateway'],'-v',str(root/'ca.pem')+':/etc/ssl/certs/ca-certificates.crt:ro','--env-file',str(root/'env'),IMAGE)
                see=json.loads(sh('docker','inspect',BOX).stdout)[0];address=see['NetworkSettings']['Networks'][NET]['IPAddress']
                def ask(path,host=HOST,method='GET',**headers):
                    c=http.client.HTTPConnection(address,8080,timeout=30)
                    try:c.request(method,path,headers={'Host':host,**headers});r=c.getresponse();return r.status,r.getheaders(),r.read()
                    finally:c.close()
                end=time.monotonic()+40
                while True:
                    try:
                        if ask('/health','healthcheck.railway.app')[0]==200:break
                    except OSError:pass
                    if time.monotonic()>end or not json.loads(sh('docker','inspect',BOX).stdout)[0]['State']['Running']:raise AssertionError('customer program did not start: '+sh('docker','logs',BOX,ok=False).stderr[-600:])
                    time.sleep(.3)
                h=see['HostConfig'];expect('program_closed',(see['Config']['User'],h['ReadonlyRootfs'],h['CapDrop'],h['SecurityOpt'],h['PortBindings'] or {},h['Privileged']),('65534:65534',True,['ALL'],['no-new-privileges'],{},False))
                inside=lambda code:sh('docker','exec',BOX,'/usr/bin/python3','-Ic',code,ok=False)
                expect('program_keeps_no_key_in_its_environment',inside("e=open('/proc/1/environ').read();print('KEY_B64' in e,'SECRET_B64' in e,'POLICY_B64' in e)").stdout.strip(),'False False False')
                # The hop inside: the listener that marks a request as verified speaks to nobody without its client certificate.
                expect('inner_listener_needs_its_certificate',inside("""import ssl,socket
ports=[int(l.split()[1].split(':')[1],16) for l in open('/proc/net/tcp') if l.split()[3]=='0A' and l.split()[1].startswith('0100007F:')]
assert len(ports)==1,ports
c=ssl._create_unverified_context();got=b''
try:
    s=c.wrap_socket(socket.create_connection(('127.0.0.1',ports[0]),5),server_hostname='customer-app.internal');s.sendall(b'GET /v1/session/status HTTP/1.1\\r\\nHost: smarton.4you-tech.com\\r\\n\\r\\n');got=s.recv(100)
except (ssl.SSLError,ConnectionError):pass
print('silent' if not got else got)""").stdout.strip(),'silent')
                expect('password_without_certificate_refused',inside("""import os,sys
sys.path.insert(0,'/app');import psycopg
try:psycopg.connect(os.environ['SMARTON_DB_SESSION_ISSUER']);print('in')
except psycopg.OperationalError as e:print('certificate' in str(e))""").stdout.strip(),'True')
                expect('claimed_gateway_header_gives_nothing',ask('/v1/session/status',**{'X-Smarton-Gateway':'verified','X-Forwarded-Proto':'https'})[0],401)
                expect('other_names_refused',(ask('/customer/',host='example.invalid')[0],ask('/customer/',host='smarton-app-production.up.railway.app')[0]),(421,421))
                def edge(env,start):
                    headers={k[5:].replace('_','-').title():v for k,v in env.items() if k.startswith('HTTP_') and k not in ('HTTP_HOST','HTTP_CONNECTION')};size=int(env.get('CONTENT_LENGTH') or 0)
                    if size:raise AssertionError('no customer request has a body')
                    began=time.monotonic();status,back,body=ask(env['PATH_INFO']+('?'+env['QUERY_STRING'] if env['QUERY_STRING'] else ''),env['HTTP_HOST'],env['REQUEST_METHOD'],**headers,**{'X-Forwarded-Proto':'https','X-Forwarded-For':'192.0.2.1'})
                    TOOK.setdefault('asset' if env['PATH_INFO'].startswith('/customer/') else env['PATH_INFO'],[]).append(round(1000*(time.monotonic()-began)));start(str(status)+' '+http.client.responses[status],[(k,v) for k,v in back if k.lower() not in ('connection','date','server')]);return [body]
                yield edge
                sh('docker','stop','-t','20',BOX);expect('program_stops_cleanly',json.loads(sh('docker','inspect',BOX).stdout)[0]['State']['ExitCode'],0)
        except BaseException:print('STAT customer program log',sh('docker','logs','--tail','30',BOX,ok=False).stderr[-1500:],flush=True);raise
        finally:
            sh('docker','rm','-f',BOX,ok=False)
            if psql("SELECT count(*) FROM pg_database WHERE datname='smarton'")=='1':rename('smarton',usual)
            sh('docker','exec','-u','postgres','role055-pg16','sh','-ec','[ ! -f /tmp/hba.before ] || cat /tmp/hba.before >"$(psql -U "$POSTGRES_USER" -d postgres -Atc "SHOW hba_file")"',ok=False);psql('ALTER SYSTEM RESET ssl_ca_file');psql('SELECT pg_reload_conf()')
            sh('docker','network','disconnect','-f',NET,'role055-pg16',ok=False);sh('docker','network','rm',NET,ok=False)

def run(shared,*,draft,display):
    tenant,subject=shared['tenant'],shared['subject'];checks=[];cert,key=(os.environ[k] for k in ('GM_PROVIDER_CERT','GM_PROVIDER_KEY'))
    def expect(name,actual,wanted):
        if actual!=wanted:raise AssertionError('signed-in flow: '+name+': '+repr(actual)[:300])
        checks.append(name)
    secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret)
    bindings={'customer':SubjectBinding(tenant,subject),'other-tenant':SubjectBinding('Çam',subject),'no-mfa':SubjectBinding(tenant,subject)}
    pin=base64.b64encode(sha256(x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    with customer_program(idp,secret,bindings,expect,display=True) as edge,served(AT[HOST],edge,cert,key),served(AT[IDP],idp,cert,key),sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin,'--host-resolver-rules='+','.join('MAP '+n+' '+a for n,a in AT.items())+',MAP * ~NOTFOUND'])
        try:
            for lang in ('tr','en'):began=time.monotonic();display.renew();visit(chrome,lang,TEXT[lang],draft,expect);print('STAT visit',lang,round(time.monotonic()-began),'s; answers in ms, median and slowest',{k:(sorted(v)[len(v)//2],max(v)) for k,v in sorted(TOOK.items())},flush=True)
            display.over();late_visit(chrome,'tr',TEXT['tr'],draft,expect,display,'ACCEPTED_SHOWN')
            display.asked();late_visit(chrome,'en',TEXT['en'],draft,expect,display,'ACCEPTED_SHOWN')
        finally:chrome.close()
    expect('every_authorization_exact_and_without_customer_cookies',set(idp.visits),{(True,False)});expect('every_code_exchanged_once',(len(idp.exchanges),set(idp.exchanges)),(len(idp.visits),{True}))
    print(json.dumps({'signed_in_customer_flow':len(checks),'languages':['tr','en'],'program':'customer image with its own mTLS','identity':'test provider, not a real customer identity','failed':0,'checks':checks}),flush=True)

def run_asking(shared):
    """The same image once more with the one request switched on; in `run` it was closed and stayed closed."""
    import customer_strategy_request_flow as request
    subject=shared['subject'];checks=[];cert,key=(os.environ[k] for k in ('GM_PROVIDER_CERT','GM_PROVIDER_KEY'))
    def expect(name,actual,wanted):
        if actual!=wanted:raise AssertionError('asking flow: '+name+': '+repr(actual)[:300]+' wanted '+repr(wanted)[:120])
        checks.append(name)
    secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret);bindings={'other-tenant':SubjectBinding(request.ASKER,subject)}
    pin=base64.b64encode(sha256(x509.load_pem_x509_certificate(Path(cert).read_bytes()).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    before=request.everybody_else(shared);request.install(shared,expect);request.database(shared,expect);request.dispatch(shared,expect);request.older(shared,0,48)
    import gm_accepted_display_flow as shown
    with shared['admin']() as c:c.execute(shown.read(shown.UP),prepare=False);c.commit()
    with customer_program(idp,secret,bindings,expect,True,True) as edge,served(AT[HOST],edge,cert,key),served(AT[IDP],idp,cert,key),sync_playwright() as p:
        chrome=p.chromium.launch(headless=True,chromium_sandbox=True,args=['--ignore-certificate-errors-spki-list='+pin,'--host-resolver-rules='+','.join('MAP '+n+' '+a for n,a in AT.items())+',MAP * ~NOTFOUND'])
        try:
            for lang in ('tr','en'):asking_visit(chrome,lang,TEXT[lang],expect,request,shared)
        finally:chrome.close()
    with shared['admin']() as c:c.execute(shown.read(shown.DOWN),prepare=False);c.commit()
    expect('ask_clicks_create_no_queue_work',request.rows(shared)[-2:],[(request.ASKER,subject,'WISH',None,None,None,None,None,0)]*2)
    request.remove(shared,expect);expect('ask_other_customers_untouched',request.everybody_else(shared)==before,True)
    print(json.dumps({'customer_strategy_request':len(checks),'languages':['tr','en'],'provider_calls':0,'identity':'test provider, not a real customer identity','failed':0,'checks':checks}),flush=True)

def until(page,seen):
    # Asked from here: the page's own rules forbid evaluated text in it, and they stay as they are.
    end=time.monotonic()+15
    while not seen():
        if time.monotonic()>end:raise AssertionError('signed-in flow: the page never showed it')
        page.wait_for_timeout(50)

def visit(chrome,lang,text,draft,expect):
    context=chrome.new_context(service_workers='block',locale='tr-TR' if lang=='tr' else 'en-GB',reduced_motion='reduce',viewport={'width':1440,'height':900});page=context.new_page();page.set_default_timeout(15000);asked=[];page.on('request',lambda r:asked.append(urlsplit(r.url).path))
    ok=lambda name,actual,wanted=True:expect(lang+'_'+name,actual,wanted)
    button=lambda name:page.get_by_role('button',name=name,exact=True)
    fetch=lambda path,method='GET':page.evaluate("async ([path,method])=>{const s=await fetch('/v1/session/status').then(r=>r.json()).catch(()=>({}));const r=await fetch(path,{method,redirect:'manual',headers:s.viewTag?{'x-smarton-session-view':s.viewTag}:{}});return [r.status,await r.text()]}",[path,method])
    # One look at many answers: the page's own view mark is asked once, not once for each address.
    def answers(paths):return page.evaluate("async paths=>{const s=await fetch('/v1/session/status').then(r=>r.json()).catch(()=>({})),out={};for(const p of paths)out[p]=(await fetch(p,{headers:s.viewTag?{'x-smarton-session-view':s.viewTag}:{}})).status;return out}",list(paths))
    say=lambda key:page.evaluate("async ([lang,key])=>(await import('/customer/locale.mjs')).text(lang,key)",[lang,key])
    def shot(name):
        target=os.getenv('SMARTON_SIGNED_IN_SCREENSHOTS')
        if target:Path(target).mkdir(parents=True,exist_ok=True);page.screenshot(path=str(Path(target)/('signed-in-'+lang+'-'+name+'.png')),full_page=True)
    def signed_out(name):
        button(text['sign_in']).wait_for();ok(name+'_no_session',fetch('/v1/session/status')[0],401)
        ok(name+'_no_private_data',answers(PRIVATE),{x:401 for x in PRIVATE})
    def sign_in(who):
        button(text['sign_in']).click();page.wait_for_url(ISSUER+'/authorize?**');ok(who+'_sees_the_other_site',page.get_by_role('heading',level=1).inner_text(),'Test identity provider, no real person')
        with page.expect_navigation(url=lambda u:u.startswith(ORIGIN+'/')):button(who).click()
    def open_view(name):page.get_by_role('navigation').get_by_role('button',name=text['views'][VIEWS.index(name)],exact=True).click()
    def read(label,path):
        with page.expect_response(lambda r:urlsplit(r.url).path==path) as event:button(label).click()
        return event.value.status
    try:
        page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');button(text['pick']).click();ok('page_language',page.evaluate('document.documentElement.lang'),lang);signed_out('before')
        # A stranger and a sign-in without the second factor come back without a session.
        for who in ('stranger','no-mfa'):
            sign_in(who);ok(who+'_refused',urlsplit(page.url).path,'/oidc/callback');page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');signed_out(who)
        sign_in('customer');button(text['sign_out']).wait_for();ok('back_on_the_panel',page.url,ORIGIN+'/customer/');ok('language_kept',page.evaluate('document.documentElement.lang'),lang)
        ok('verified_session_shown',text['verified'] in page.locator('.status-strip').inner_text());ok('cookies_hidden_from_page',page.evaluate("document.cookie.includes('__Host-smarton')"),False)
        for name,label in zip(VIEWS,text['views']):
            for width,height in ((1440,900),(390,844)):
                page.set_viewport_size({'width':width,'height':height});open_view(name)
                ok(name+'_'+str(width),(page.locator('#view-title').inner_text(),page.evaluate('document.documentElement.scrollWidth<=innerWidth')),(label,True))
        page.set_viewport_size({'width':1440,'height':900})
        # The customer's own numbers: what the page shows is what the database holds for this person.
        open_view('reports');ok('ga4_read',read(text['ga4'],'/v1/observations/ga4/latest'),200);body=json.loads(fetch('/v1/observations/ga4/latest')[1])
        shown=page.locator('[data-ga4-key="sessions"] dd');until(page,lambda:page.locator('[data-ga4-key=day] dd').inner_text().startswith('20'))
        contents(page,lang,ok,answers,say,open_view,read,shot);open_view('reports');read(text['ga4'],'/v1/observations/ga4/latest');until(page,lambda:page.locator('[data-ga4-key=day] dd').inner_text().startswith('20'));ok('ga4_shown_is_recorded',(shown.inner_text(),page.locator('[data-ga4-key="day"] dd').inner_text()),(f"{body['sessions']:,}".replace(',','.' if lang=='tr' else ','),body['day']));shot('ga4')
        open_view('strategy');ok('draft_read',read(text['draft'],'/v1/customer/strategy/approved-draft'),200);area=page.locator('[data-gm-customer-draft]');strategy=draft['strategy']
        area.get_by_text(strategy['objective'][lang],exact=True).wait_for();ok('draft_body_exact',json.loads(fetch('/v1/customer/strategy/approved-draft')[1])==draft)
        other='en' if lang=='tr' else 'tr';ok('draft_every_recommendation_in_this_language',[(area.get_by_text(x['title'][lang],exact=True).count()>=1,x['title'][other]!=x['title'][lang] and area.get_by_text(x['title'][other],exact=True).count()>0) for x in strategy['recommendations']],[(True,False)]*len(strategy['recommendations']));shot('draft')
        page.set_viewport_size({'width':390,'height':844});ok('draft_mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'));shot('draft-mobile');page.set_viewport_size({'width':1440,'height':900})
        ok('page_asked_nothing_closed',sorted({x for x in asked if x.startswith(('/v1/jobs','/v1/budgets','/v1/snapshots','/v1/admin','/owner'))}),[])
        # A signed-in customer gets nothing of the owner, of the queue or of the key vault.
        for path,method in (('/owner/login','GET'),('/owner/login','POST'),('/owner/setup','GET'),('/owner/status','GET'),('/owner/assets','GET'),('/owner/source-register','GET'),('/v1/admin/provider-key/status','GET'),('/v1/admin/provider-key/rotate','POST'),('/v1/jobs','POST'),*((x,'GET') for x in NOT_LET_THROUGH)):
            ok('closed_'+method+path.replace('/','_'),fetch(path,method),[404,''])
        def leave(name):
            button(text['sign_out']).click();signed_out(name);page.reload(wait_until='domcontentloaded');signed_out(name+'_after_reload')
        leave('customer_left');open_view('strategy');ok('draft_gone_from_page',strategy['objective'][lang] in page.locator('main').inner_text(),False)
        # Another customer in the same browser sees none of it.
        sign_in('other-tenant');button(text['sign_out']).wait_for();open_view('strategy');ok('other_tenant_no_draft',read(text['draft'],'/v1/customer/strategy/approved-draft'),404)
        if text['draft_none']:page.locator('[data-gm-customer-draft]').get_by_text(text['draft_none'],exact=True).wait_for()
        open_view('reports');ok('other_tenant_no_ga4',read(text['ga4'],'/v1/observations/ga4/latest'),404);page.locator('.ga4-block [role=status]').get_by_text(text['ga4_none'],exact=True).wait_for()
        ok('other_tenant_sees_nothing_of_the_first',strategy['objective'][lang] in page.locator('body').inner_text(),False);leave('other_tenant_left')
    finally:context.close()

def late_visit(chrome,lang,text,draft,expect,display,state):
    """The run time of all finished work is over; in the second visit a newer request is queued too. The approved draft is still there, until it is taken back."""
    context=chrome.new_context(service_workers='block',locale='tr-TR' if lang=='tr' else 'en-GB',reduced_motion='reduce',viewport={'width':1440,'height':900});page=context.new_page();page.set_default_timeout(15000)
    ok=lambda name,actual,wanted=True:expect(lang+'_late_'+name,actual,wanted);button=lambda name:page.get_by_role('button',name=name,exact=True)
    say=lambda key:page.evaluate("async ([lang,key])=>(await import('/customer/locale.mjs')).text(lang,key)",[lang,key])
    def read(label,path):
        with page.expect_response(lambda r:urlsplit(r.url).path==path) as event:button(label).click()
        return event.value.status
    try:
        page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');button(text['pick']).click();button(text['sign_in']).click();page.wait_for_url(ISSUER+'/authorize?**')
        with page.expect_navigation(url=lambda u:u.startswith(ORIGIN+'/')):button('customer').click()
        button(text['sign_out']).wait_for();page.get_by_role('navigation').get_by_role('button',name=text['views'][1],exact=True).click()
        path='/v1/customer/strategy/approved-draft';area=page.locator('[data-gm-customer-draft]');objective=draft['strategy']['objective'][lang]
        ok('draft_read',read(text['draft'],path),200);area.get_by_text(objective,exact=True).wait_for()
        ok('final_status_read',read(say('gm.final.read'),'/v1/customer/strategy/final-status'),200);page.locator('[data-gm-final-status]').get_by_text(say('gm.final.'+state),exact=True).wait_for()
        ok('status_does_not_take_the_approved_draft_away',area.get_by_text(objective,exact=True).wait_for() is None)
        target=os.getenv('SMARTON_SIGNED_IN_SCREENSHOTS')
        if target:page.screenshot(path=str(Path(target)/('signed-in-'+lang+'-late-draft.png')),full_page=True)
        if lang=='en':
            ok('taken_back',display.revoke());ok('draft_closed_at_once',read(text['draft'],path),404);until(page,lambda:objective not in page.locator('main').inner_text());ok('draft_gone_from_page',True)
            ok('final_status_after_taking_back',read(say('gm.final.read'),'/v1/customer/strategy/final-status'),200);page.locator('[data-gm-final-status]').get_by_text(say('gm.final.NOT_AVAILABLE'),exact=True).wait_for()
    finally:context.close()

def asking_visit(chrome,lang,text,expect,request,shared):
    """One click on the real page puts one request in the queue; nothing else on this address opens with it."""
    context=chrome.new_context(service_workers='block',locale='tr-TR' if lang=='tr' else 'en-GB',reduced_motion='reduce',viewport={'width':1440,'height':900});page=context.new_page();page.set_default_timeout(15000);sent=[]
    page.on('request',lambda r:sent.append((r.method,urlsplit(r.url).path,r.post_data)) if r.method!='GET' and r.url.startswith(ORIGIN) else None)
    ok=lambda name,actual,wanted=True:expect(lang+'_ask_'+name,actual,wanted);button=lambda name:page.get_by_role('button',name=name,exact=True)
    say=lambda key:page.evaluate("async ([lang,key])=>(await import('/customer/locale.mjs')).text(lang,key)",[lang,key])
    # The same call the page makes, with one thing left out or wrong each time.
    def post(path='/v1/customer/strategy/request',drop=(),method='POST',**more):return page.evaluate("async ([path,method,drop,more])=>{const s=await fetch('/v1/session/status').then(r=>r.json()).catch(()=>({}));const h={'x-smarton-session-view':s.viewTag||'0'.repeat(64),'x-smarton-csrf':'1','x-smarton-request-key':'0'.repeat(48),...more};for(const x of drop)delete h[x];const r=await fetch(path,{method,headers:h});return r.status}",[path,method,list(drop),{k.replace('_','-'):v for k,v in more.items()}])
    def enter(who):
        button(text['sign_in']).click();page.wait_for_url(ISSUER+'/authorize?**')
        with page.expect_navigation(url=lambda u:u.startswith(ORIGIN+'/')):button(who).click()
        button(text['sign_out']).wait_for();page.get_by_role('navigation').get_by_role('button',name=text['views'][1],exact=True).click()
    def click(state,status):
        area=page.locator('.strategy-block');area.get_by_text(say('strategy.state.IDLE'),exact=True).wait_for()
        with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/customer/strategy/request') as event:button(say('strategy.request')).click()
        area.get_by_text(say('strategy.state.'+state),exact=True).wait_for();ok(state.lower()+'_shown',(event.value.status,button(say('strategy.request')).is_disabled()),(status,True))
        target=os.getenv('SMARTON_SIGNED_IN_SCREENSHOTS')
        if target:page.screenshot(path=str(Path(target)/('signed-in-'+lang+'-ask-'+state.lower()+'.png')),full_page=True)
    try:
        page.goto(ORIGIN+'/customer/',wait_until='domcontentloaded');button(text['pick']).click();ok('nothing_without_sign_in',post(),401)
        enter('other-tenant');ok('page_says_what_it_does',(page.locator('.closed-block').count(),page.locator('.strategy-block').get_by_text(say('strategy.narrow_rule'),exact=True).count()),(0,1))
        ok('refused_when_something_is_missing',(post(drop=['x-smarton-csrf']),post(drop=['x-smarton-request-key']),post(x_smarton_request_key='F'*48),post(x_smarton_session_view='0'*64),post(method='GET')),(403,400,400,409,404))
        state=lambda **more:page.evaluate("async more=>{const s=await fetch('/v1/session/status').then(r=>r.json());const r=await fetch('/v1/customer/strategy/request-status',{headers:{'x-smarton-session-view':s.viewTag,...more}});return [r.status,await r.text()]}",{k.replace('_','-'):v for k,v in more.items()})
        ok('state_needs_the_view_mark_and_get',(state(x_smarton_session_view='0'*64)[0],post('/v1/customer/strategy/request-status')),(409,404));before=state()
        ok('general_paths_still_closed',(post('/v1/jobs'),post('/v1/jobs/status',method='GET'),post('/v1/admin/provider-key/rotate'),post('/owner/login'),post('/v1/budgets/operating/2026-12-01/USD',method='GET')),(404,)*5)
        sent.clear();click('QUEUED',202);ok('page_sent_one_request_without_a_body',sent,[('POST','/v1/customer/strategy/request',None)])
        ok('state_tells_queued',(before[0],before[1]!='{"state":"QUEUED"}',state()),(200,True,[200,'{"state":"QUEUED"}']))
        page.set_viewport_size({'width':390,'height':844});ok('mobile_no_overflow',page.evaluate('document.documentElement.scrollWidth<=innerWidth'));page.set_viewport_size({'width':1440,'height':900})
        # A new sign-in of the same person is a new page, and still only one open request.
        # The page knows it before any click, and its button stays off; the same call by hand is refused by the database.
        button(text['sign_out']).click();button(text['sign_in']).wait_for();enter('other-tenant');area=page.locator('.strategy-block')
        area.get_by_text(say('strategy.state.OPEN'),exact=True).wait_for();told=lambda:page.locator('[data-strategy-request-state]').inner_text()
        ok('new_page_knows_the_open_request',(told(),button(say('strategy.request')).is_disabled(),post(x_smarton_request_key=secrets.token_hex(24))),(say('strategy.request_state.QUEUED'),True,429))
        request.older(shared,borrowed='smarton')
        with page.expect_response(lambda r:urlsplit(r.url).path=='/v1/customer/strategy/request-status') as event:button(say('strategy.request_state.read')).click()
        area.get_by_text(say('strategy.state.IDLE'),exact=True).wait_for();ok('expired_is_said_and_the_button_is_back',(event.value.status,told(),button(say('strategy.request')).is_disabled()),(200,say('strategy.request_state.EXPIRED'),False))
        target=os.getenv('SMARTON_SIGNED_IN_SCREENSHOTS')
        if target:page.screenshot(path=str(Path(target)/('signed-in-'+lang+'-ask-expired.png')),full_page=True)
    finally:context.close()

# What this fixture holds for this person; everything else must say that it is missing.
SIGNED_IN={**{x:200 for x in PRIVATE},'/v1/observations/a13/latest':404,**{'/v1/observations/ga4/reports/'+x:503 for x in ('overview','channels','daily')},**{'/v1/profiles/'+x+'/latest':404 for x in ('product','market','price')}}
def contents(page,lang,ok,answers,say,open_view,read,shot):
    """The words and values of every view, not only its title. Nothing missing may look like a zero or a result."""
    ok('private_answers',answers(PRIVATE),SIGNED_IN);none=say('data.no_value');main=page.locator('main');values=lambda where:page.locator(where).all_inner_texts()
    # What is closed at this address says so in this language and offers no control for it.
    for name,note in (('overview','snapshot'),('agents','queue'),('budget','budget'),('strategy','strategy'),('connections','vault')):
        open_view(name);box=page.locator('.closed-block');ok(name+'_closed_part_says_so',(box.count(),box.locator('.queue-badge').inner_text(),box.locator('.queue-note').inner_text(),box.locator('button,input,select').count()),(1,say('closed.badge'),say('closed.'+note),0))
        if name in ('budget','strategy'):shot('closed-'+name)
    open_view('strategy');ok('no_request_button',(page.get_by_role('button',name=say('strategy.request'),exact=True).count(),page.get_by_role('button',name=say('budget.read'),exact=True).count()),(0,0))
    for name in ('competitors','creative','audit'):
        open_view(name);ok(name+'_says_not_connected',page.locator('.notice').inner_text().split('\n\n'),[say('panel.section_unavailable'),say('panel.section_unavailable_hint')])
    open_view('connections');ok('connections_read',read(say('source.refresh'),'/v1/customer/connections/status'),200);page.locator('[data-source-key=ga4] dd').get_by_text(say('source.observed'),exact=True).wait_for()
    ok('connections_only_ga4_observed',{x:page.locator('[data-source-key='+x+'] dd').inner_text() for x in ('ga4','firebase','google_play','app_store','apple_ads','meta')},{**dict.fromkeys(('ga4','firebase'),say('source.observed')),**dict.fromkeys(('google_play','app_store','apple_ads','meta'),say('source.unverified'))})
    ok('connections_no_key_form',page.locator('.vault-block,input[type=password]').count(),0);shot('connections')
    open_view('profiles')
    for kind,shown in (('brand','Fixture Brand'),('goal','100'),('price',None)):
        page.locator('select[name=profile-kind]').select_option(kind);ok('profile_'+kind+'_read',read(say('profile.read'),'/v1/profiles/'+kind+'/latest'),200 if shown else 404)
        page.locator('.profile-block [role=status]').get_by_text(say('profile.verified' if shown else 'profile.unavailable'),exact=True).wait_for();rows=values('.profile-records dd');ok('profile_'+kind+'_shown',(rows[-1:],len(rows)),([shown],3) if shown else ([],0))
        if kind=='brand':shot('profile')
    open_view('strategy');ok('final_status_read',read(say('gm.final.read'),'/v1/customer/strategy/final-status'),200);page.locator('[data-gm-final-status]').get_by_text(say('gm.final.ACCEPTED_CURRENT'),exact=True).wait_for()
    ok('evidence_read',read(say('gm.read'),'/v1/observations/gm/readiness'),200);until(page,lambda:none not in values('[data-gm-key]'))
    ok('evidence_all_six_ready',values('[data-gm-key]'),[say('gm.state.READY')]*6)
    ok('no_analysis_no_figures',read(say('a13.read'),'/v1/observations/a13/latest'),404);page.locator('.a13-block [role=status]').get_by_text(say('a13.unavailable'),exact=True).wait_for();ok('analysis_all_missing',set(values('[data-a13-key]')),{none})
