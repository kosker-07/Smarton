"""Actual disposable Docker PG16/TLS/role lifecycle, no production or external providers.
Run only on isolated CI with SMARTON_RAILWAY_CONTAINER_FIXTURE=yes.
"""
import base64,hashlib,http.client,os,pathlib,secrets,subprocess,tempfile,time
from deploy.smarton.roles import CANONICAL,OWNER,RUNTIME
from deploy.smarton.railway_private_network import render_hba

ROOT=pathlib.Path(__file__).resolve().parents[2]
NET='smarton-railway-ci-'+secrets.token_hex(6)
DB=NET+'-db'; APP=NET+'-app'; IMAGES={}; TRANSIENTS=set()
DBHOST='db.railway.internal'; BADHOST='wrong.railway.internal'
CIDR='10.231.77.0/24'

def progress(message):print(message,flush=True)

def call(args, *, allow_fail=False, capture=True, timeout=120):
    try:
        result=subprocess.run(args,cwd=ROOT,stdout=subprocess.PIPE if capture else subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=timeout)
    except subprocess.TimeoutExpired:
        # Never echo full argv, environment, stdout/stderr, or exception
        # payload: Docker env-file paths and sensitive fixture data stay private.
        raise AssertionError('command timed out: '+args[0]+' '+args[1]) from None
    if result.returncode and not allow_fail:raise AssertionError('command failed: '+args[0]+' '+args[1])
    return result

def docker(*args,allow_fail=False,timeout=120):return call(['docker',*args],allow_fail=allow_fail,timeout=timeout)

def transient(label,*args,allow_fail=False,timeout=120):
    name=NET+'-'+label;TRANSIENTS.add(name)
    try:return docker('run','--rm','--name',name,*args,allow_fail=allow_fail,timeout=timeout)
    finally:docker('rm','-f','-v',name,allow_fail=True,timeout=20)
def b64(content):return base64.b64encode(content).decode('ascii')
def write_env(path,values):
    with open(path,'x',encoding='ascii') as f:
        os.fchmod(f.fileno(),0o600)
        for k,v in values.items():
            assert isinstance(v,str) and '\n' not in v and '\r' not in v
            f.write(k+'='+v+'\n')
def build(name,file):
    image=NET+':'+name;IMAGES[name]=image
    progress('build_begin_'+name);docker('build','-f',file,'-t',image,'.',timeout=300);progress('build_ok_'+name);return image

def wait_probe(container,args,timeout=90):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        r=docker('exec',container,*args,allow_fail=True,timeout=5)
        if r.returncode==0:return
        time.sleep(1)
    raise AssertionError('container readiness timeout')

def run():
    assert os.environ.get('SMARTON_RAILWAY_CONTAINER_FIXTURE')=='yes'
    assert os.environ.get('GITHUB_ACTIONS')=='true'
    owned=[];volume=NET+'-volume';created_net=False;created_volume=False
    try:
        with tempfile.TemporaryDirectory(prefix='smarton-railway-ci-') as tmp:
            td=pathlib.Path(tmp);os.chmod(td,0o700)
            progress('fixture_begin')
            # Entirely disposable secrets, never printed or in Git. No provider credentials.
            ca_key=td/'ca.key';ca=td/'ca.pem';key=td/'server.key';csr=td/'server.csr';crt=td/'server.crt';ext=td/'cert.ext'
            ext.write_text('subjectAltName=DNS:'+DBHOST+'\nextendedKeyUsage=serverAuth\n')
            call(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=disposable SMARTon CA','-keyout',str(ca_key),'-out',str(ca)])
            call(['openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+DBHOST,'-keyout',str(key),'-out',str(csr)])
            call(['openssl','x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(ca_key),'-CAcreateserial','-days','1','-extfile',str(ext),'-out',str(crt)])
            wrong_ca=td/'wrong-ca.pem';wrong_key=td/'wrong-ca.key'
            call(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=wrong disposable CA','-keyout',str(wrong_key),'-out',str(wrong_ca)])
            pws={r:secrets.token_hex(32) for r in (OWNER,*CANONICAL)};admin=secrets.token_hex(32)
            hba=render_hba([CIDR]).encode('ascii')
            db_env={'SMARTON_RAILWAY_PG_ENABLE':'1','SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED':'1','SMARTON_RAILWAY_DB_ADMIN_PASSWORD':admin,'SMARTON_RAILWAY_DB_SERVER_CERT_B64':b64(crt.read_bytes()),'SMARTON_RAILWAY_DB_SERVER_KEY_B64':b64(key.read_bytes()),'SMARTON_RAILWAY_PG_HBA_B64':b64(hba),'SMARTON_RAILWAY_PG_HBA_SHA256':hashlib.sha256(hba).hexdigest()}
            write_env(td/'db.env',db_env)
            common={'SMARTON_RAILWAY_DB_HOST':DBHOST,'SMARTON_RAILWAY_DB_CA_B64':b64(ca.read_bytes())}
            write_env(td/'bootstrap.env',{**common,'SMARTON_RAILWAY_OPERATOR_MODE':'bootstrap','SMARTON_RAILWAY_DB_ADMIN_PASSWORD':admin,**{'SMARTON_RAILWAY_ROLE_'+r.upper():v for r,v in pws.items()}})
            write_env(td/'migrate.env',{**common,'SMARTON_RAILWAY_OPERATOR_MODE':'migrate','SMARTON_RAILWAY_ROLE_SNAPSHOT_OWNER':pws[OWNER]})
            runtime_roles=tuple(r for r in RUNTIME if r not in ('oidc_challenge_runtime','browser_session_runtime'))
            def app_env(host=DBHOST,mode='verify-full',cafile=ca):
                return {'SMARTON_RAILWAY_CLOSED':'1','SMARTON_ORIGIN':'https://example.up.railway.app','SMARTON_DATABASE':'smarton','SMARTON_OIDC_ENABLE':'0','SMARTON_PROVIDER_MODE':'local_chatgpt','SMARTON_DELIVERY_AUTHORIZED':'0','SMARTON_GA4_ENABLE':'0','SMARTON_RAILWAY_DB_CA_B64':b64(cafile.read_bytes()),'PORT':'8080',**{'SMARTON_DB_'+r.upper():f'host={host} port=5432 dbname=smarton user={r} password={pws[r]} sslmode={mode} sslrootcert=/run/secrets/smarton-db-ca.pem connect_timeout=3' for r in runtime_roles}}
            write_env(td/'app.env',app_env())
            dbimage=build('db','deploy/smarton/Dockerfile.railway-postgres');opimage=build('operator','deploy/smarton/Dockerfile.railway-operator');appimage=build('app','Dockerfile.railway-closed-db')
            progress('internal_network_begin');docker('network','create','--internal','--subnet',CIDR,NET);created_net=True
            docker('volume','create',volume);created_volume=True
            transient('railway-volume-fixture','--network','none','-v',volume+':/var/lib/postgresql/data','--entrypoint','/bin/sh',dbimage,'-c','mkdir -m 0700 /var/lib/postgresql/data/lost+found',timeout=20)
            progress('pg_start_begin');owned.append(DB);docker('run','-d','--name',DB,'--network',NET,'--network-alias',DBHOST,'--network-alias',BADHOST,'--env-file',str(td/'db.env'),'-v',volume+':/var/lib/postgresql/data',dbimage)
            wait_probe(DB,['pg_isready','-h','127.0.0.1','-p','5432','-U','smarton_admin','-d','smarton'])
            # Do not wait on a bootstrap temporary Unix-only server. TCP and final proc environment required.
            def assert_db_final():
                r=docker('exec','--user','postgres',DB,'sh','-c',"test \"$(cat /proc/1/comm)\" = postgres && awk 'BEGIN{RS=\"\\0\";bad=0;n=0} {p=index($0,\"=\"); if(p>1){n++;k=substr($0,1,p-1);if(k==\"POSTGRES_PASSWORD\"||k==\"POSTGRES_PASSWORD_FILE\"||k==\"PGPASSWORD\"||k~/^SMARTON_RAILWAY_DB_/)bad=1}} END{if(bad||n<1)exit 1}' /proc/1/environ")
                assert r.returncode==0
            assert_db_final();progress('pg16_final_secret_names_absent')
            docker('exec',DB,'sh','-c','test -d /var/lib/postgresql/data/lost+found && test -f /var/lib/postgresql/data/pgdata/PG_VERSION');progress('railway_mount_subdirectory_preserved')
            # One-shot only. Never restart/replay bootstrap in service operation.
            progress('bootstrap_begin');transient('bootstrap','--network',NET,'--env-file',str(td/'bootstrap.env'),opimage,'bootstrap',timeout=120);progress('canonical_bootstrap_ok')
            progress('canonical_migrate_begin');transient('migrate','--network',NET,'--env-file',str(td/'migrate.env'),opimage,'migrate',timeout=180);progress('canonical_migration_ok')
            progress('pg_restart_begin');docker('restart',DB);wait_probe(DB,['pg_isready','-h','127.0.0.1','-p','5432','-U','smarton_admin','-d','smarton']);assert_db_final();progress('pg16_same_container_restart_ok')
            progress('app_start_begin');owned.append(APP);docker('run','-d','--name',APP,'--network',NET,'--env-file',str(td/'app.env'),appimage)
            probe="import http.client; c=http.client.HTTPConnection('127.0.0.1',8080,timeout=2); c.request('GET','/health',headers={'Host':'example.up.railway.app'}); r=c.getresponse(); assert r.status==200"
            wait_probe(APP,['/usr/bin/python3','-c',probe]);progress('actual_db_backed_app_startup_ok')
            # HTTP checks use real app processes and no exposed network ports.
            check="""import http.client
cases=[('/customer/',200,'example.up.railway.app'),('/ready',503,'example.up.railway.app'),('/v1/jobs',503,'example.up.railway.app'),('/customer/',421,'wrong.example'),('/health',200,'healthcheck.railway.app')]
for path,expected,host in cases:
 c=http.client.HTTPConnection('127.0.0.1',8080,timeout=3);c.request('GET',path,headers={'Host':host});r=c.getresponse();body=r.read();assert r.status==expected and 'no-store' in r.getheader('Cache-Control','');
 if path=='/customer/' and expected==200:assert b'NOT READY' in body
 c.close()
"""
            docker('exec',APP,'/usr/bin/python3','-c',check);progress('real_http_closed_and_host_fence_ok')
            # Actual PostgreSQL wire negatives, not merely startup config rejection.
            wire="""import os,psycopg
from psycopg.conninfo import conninfo_to_dict
params=conninfo_to_dict(os.environ['SMARTON_DB_SNAPSHOT_READER'])
with psycopg.connect(**params,autocommit=True) as db: assert db.execute('SELECT current_setting(%s),current_user,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())',('server_version_num',)).fetchone()==('160016','snapshot_reader',True)
for change in ({'host':'wrong.railway.internal'},{'sslmode':'disable'},{'sslrootcert':'/run/secrets/wrong-ca.pem'}):
 try:
  with psycopg.connect(**(params|change),autocommit=True):pass
 except psycopg.OperationalError:continue
 raise AssertionError('unauthorized wire connection accepted')
"""
            # mount wrong CA in separate disposable client, not the actual app.
            progress('wire_negative_begin');transient('wire','--network',NET,'--env-file',str(td/'app.env'),'--mount','type=bind,src='+str(ca)+',dst=/run/secrets/smarton-db-ca.pem,readonly','--mount','type=bind,src='+str(wrong_ca)+',dst=/run/secrets/wrong-ca.pem,readonly','--entrypoint','/usr/bin/python3',appimage,'-c',wire,timeout=40);progress('actual_tls_wrong_host_wrong_ca_cleartext_denied')
            # Strict environment rejection before DB startup; no extra credentials accepted.
            for index,name in enumerate(('DATABASE_URL','DATABASE_FOO','OPENAI_API_KEY','HIGGSFIELD_API_KEY','POSTGRES_PASSWORD','PGHOST','PGPORT','POSTGRES_INITDB_WALDIR')):
                progress('app_negative_'+name)
                r=transient('app-negative-'+str(index),'--network',NET,'--env-file',str(td/'app.env'),'-e',name+'=',appimage,allow_fail=True,timeout=20)
                assert r.returncode!=0 and 'SMARTon Railway DB-backed customer entry rejected' in r.stderr
            progress('app_empty_override_names_denied')
            for index,name in enumerate(('POSTGRES_PASSWORD','POSTGRES_HOST_AUTH_METHOD','PGOPTIONS','PGPORT','POSTGRES_INITDB_WALDIR','DATABASE_URL','OPENAI_API_KEY','HIGGSFIELD_API_KEY')):
                progress('db_negative_'+name)
                r=transient('db-negative-'+str(index),'--network',NET,'--env-file',str(td/'db.env'),'-e',name+'=',dbimage,allow_fail=True,timeout=20)
                assert r.returncode!=0 and 'SMARTon private PostgreSQL configuration rejected' in r.stderr
            progress('db_empty_override_names_denied')
            progress('provider_calls=0; production_ready=false')
    finally:
        cleanup=[('rm','-f','-v',name) for name in sorted(TRANSIENTS)]+[('rm','-f',name) for name in reversed(owned)]
        if created_volume:cleanup.append(('volume','rm',volume))
        if created_net:cleanup.append(('network','rm',NET))
        cleanup.extend(('image','rm',image) for image in IMAGES.values())
        cleanup_errors=0
        for args in cleanup:
            try:docker(*args,allow_fail=True,timeout=20)
            except AssertionError:cleanup_errors+=1
        if cleanup_errors:raise AssertionError('one or more fixture cleanup commands timed out') from None

if __name__=='__main__':run()
