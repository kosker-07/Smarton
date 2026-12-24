"""Runs the real `python -m internal.runtime.gm_launch` against disposable TLS
PostgreSQL and a local HTTPS server named api.openai.com. CI only; synthetic key."""
import json,os,secrets,socket,ssl,subprocess,sys,tempfile,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import w07_service_harness as pg
from internal.runtime.role_process_preflight import PROCESS_ROLES,REVIEW_MANIFEST_SHA,dsn_name
from internal.runtime.worker import Tick
ROOT=Path('/run/secrets')

class GMProcess:
    def __init__(self,*,master,scope,planned,authorization,send,expect,calls,during_tls=None,after_body=None,slow=0):
        if os.getenv('GM_ACTUAL_PROCESS')!='yes' or os.getenv('GITHUB_ACTIONS')!='true' or pg.HOST!='127.0.0.1' or ROOT.exists():raise AssertionError('CI fixture only')
        self.provider=authorization['provider'];host,path={'openai':('api.openai.com','/v1/responses'),'deepseek':('api.deepseek.com','/chat/completions')}[self.provider]
        if any(socket.gethostbyname(n)!='127.0.0.1' for n in ('api.openai.com','api.deepseek.com')):raise AssertionError('provider name must be local')
        self.expect=expect;self.calls=calls;key=planned.key
        self.handshakes=0;self.bodies=0;self.sudo('install','-d','-o','root','-m','0755',str(ROOT))
        roles=PROCESS_ROLES['GM_WORKER']
        with pg.admin_connect() as conn:
            for role in roles:
                pg.ROLES[role]=secrets.token_hex(24);conn.execute('ALTER ROLE "'+role+'" PASSWORD \''+pg.ROLES[role]+"'")
        files={dsn_name(r):f"host=127.0.0.1 port={pg.PORT} dbname={pg.DB} user={r} password={pg.ROLES[r]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem" for r in roles}
        files['smarton-db-ca.pem']=Path(os.environ['ROLE052_TEST_CA']).read_text()
        files[master[0]]=master[1]
        files['smarton-process-authorization']=json.dumps({'process':'GM_WORKER','tenant':scope.tenant,'subject':scope.subject,'actor':scope.actor,'database':pg.DB,'job':key.job_id,
            'generation':1,'scopeGrant':planned.scope_grant_id,'scopeGeneration':1,'roleJobSHA256':authorization['roleJobSHA256'],'sourceManifestSHA256':REVIEW_MANIFEST_SHA})
        self.good={**authorization,'job':key.job_id,'scopeGrant':planned.scope_grant_id}
        files['smarton-gm-authorization']=json.dumps(self.good)
        for name,text in files.items():self.mount(name,text)
        owner=self
        class Provider(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                began=time.monotonic();body=self.rfile.read(int(self.headers['Content-Length']));owner.bodies+=1
                print('provider: request %.2fs after process start'%(began-owner.began),file=sys.stderr)
                try:
                    if self.path!=path or self.headers['Host']!=host:raise AssertionError('request')
                    reply=send(body,self.headers['Authorization'].removeprefix('Bearer '),30);status=200
                except Exception as exc:owner.failure=repr(exc);reply=b'{}';status=500
                if after_body:after_body(owner)
                time.sleep(slow)
                self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(reply)));self.end_headers();self.wfile.write(reply)
                print('provider: answered in %.2fs'%(time.monotonic()-began),file=sys.stderr)
        self.failure=None
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(os.environ['GM_PROVIDER_CERT'],os.environ['GM_PROVIDER_KEY'])
        class Server(ThreadingHTTPServer):
            def get_request(self):
                raw,address=self.socket.accept()
                # The client is connected and has already passed its first check.
                if during_tls:during_tls(owner)
                secure=context.wrap_socket(raw,server_side=True);owner.handshakes+=1
                return secure,address
            def handle_error(self,*_):pass
        server=Server(('127.0.0.1',443),Provider)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.refusals()
    def sudo(self,*args):subprocess.run(['sudo','-n',*args],check=True,timeout=20)
    def mount(self,name,text):
        with tempfile.NamedTemporaryFile('w') as f:
            f.write(text);f.flush();self.sudo('install','-o','root','-g',str(os.getgid()),'-m','0440',f.name,str(ROOT/name))
    def start(self,**extra):
        env={'PATH':os.environ['PATH'],'PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1','PYTHON_VERSION':'as-in-image','SMARTON_GM_WORKER_ENABLE':'authorized',
            'SMARTON_PROVIDER_MODE':'customer_api_key','SMARTON_DELIVERY_AUTHORIZED':'1','SMARTON_VAULT_KEY_VERSION':'fixture-v1',**extra}
        self.began=time.monotonic()
        child=self.child=subprocess.Popen([sys.executable,'-B','-m','internal.runtime.gm_launch'],cwd=pg.ROOT,env={k:v for k,v in env.items() if v is not None},stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        out,err=child.communicate(timeout=70);p=subprocess.CompletedProcess([],child.returncode,out,err)
        if any(x in p.stdout+p.stderr for x in ('synthetic-never-sent','password=',*(pg.ROLES[r] for r in PROCESS_ROLES['GM_WORKER']))):raise AssertionError('secret in process output')
        print('gm process: %.2fs'%(time.monotonic()-self.began),p.returncode,p.stdout.strip()[-160:],p.stderr.strip()[-600:],file=sys.stderr)
        return p.returncode,p.stdout.strip()
    def refusals(self):
        hold=lambda code:(78,'gm worker: HOLD ('+code+')')
        self.expect('GM_process_disabled_by_default',self.start(SMARTON_GM_WORKER_ENABLE=None),hold('disabled'))
        self.expect('GM_process_ambient_key_refused',self.start(OPENAI_API_KEY='x'),hold('ambient authority'))
        for name in ('SSL_CERT_FILE','PYTHONPATH','LD_PRELOAD','HTTPS_PROXY'):
            self.expect('GM_process_'+name+'_refused',self.start(**{name:'/nonexistent'}),hold('ambient authority'))
        self.expect('GM_process_no_delivery_refused',self.start(SMARTON_DELIVERY_AUTHORIZED='0')[0],78)
        # The other provider's name on this job: refused before any key is read.
        other=('deepseek','deepseek-flash') if self.provider=='openai' else ('openai','gpt-approved-test')
        for name,change,code in ((other[0],{'provider':other[0],'model':other[1]},'authorization shape'),('unknown_provider',{'provider':'other'},'provider not composed'),
            ('fixture_model',{'model':'gpt-fixture-1'},'model'),('other_job',{'job':'other-job'},'authorization job'),('expired',{'expiresAt':1},'authorization expired'),('low_cap',{'capMicroUSD':1},'cost ceiling'),*((('partial_context',{'approvedInputTokens':20000},'limits'),) if self.provider=='deepseek' else ())):
            self.mount('smarton-gm-authorization',json.dumps({**self.good,**change}))
            self.expect('GM_process_'+name+'_refused',self.start(),hold(code))
        self.mount('smarton-gm-authorization',json.dumps(self.good))
        extra='smarton-vault-master-fixture-v1' if self.provider=='deepseek' else 'smarton-deepseek-vault-master-fixture-v1'
        self.mount(extra,'y'*32);self.expect('GM_process_other_provider_key_refused',self.start(),hold('secret inventory'));self.sudo('rm',str(ROOT/extra))
        self.mount('smarton-queue-reviewer-dsn','x');self.expect('GM_process_reviewer_mount_refused',self.start(),hold('secret inventory'));self.sudo('rm',str(ROOT/'smarton-queue-reviewer-dsn'))
        self.expect('GM_process_refusals_sent_nothing',self.calls,[])
    def tick(self):
        if not getattr(self,'measured',False):
            self.measured=True
            with pg.admin_connect() as conn:conn.execute('CREATE EXTENSION IF NOT EXISTS pg_stat_statements');conn.execute('SELECT pg_stat_statements_reset()')
        code,text=self.start()
        self.seconds=time.monotonic()-self.began
        if self.failure:raise AssertionError(self.failure)
        self.last=text
        return {0:Tick.REVIEW_PENDING,78:Tick.HOLD,-9:'KILLED'}[code]
