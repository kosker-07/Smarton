"""Real disposable PG16 initial deny-only bootstrap; no production/private credentials."""
import hashlib,os,pathlib,secrets,tempfile
from railway_private_container_ci import (NET,DB,DBHOST,CIDR,IMAGES,call,docker,b64,write_env,build,wait_probe,transient,TRANSIENTS,progress)
from deploy.smarton.railway_flow_evidence import DENY_HEAD,DENY_TAIL

def main():
    assert os.environ.get('SMARTON_RAILWAY_CONTAINER_FIXTURE')=='yes' and os.environ.get('GITHUB_ACTIONS')=='true'
    vol=NET+'-volume';owned=[];net=False;volume=False
    try:
        with tempfile.TemporaryDirectory(prefix='smarton-deny-ci-') as tmp:
            td=pathlib.Path(tmp);os.chmod(td,0o700);ca=td/'ca.pem';cakey=td/'ca.key';key=td/'db.key';csr=td/'db.csr';cert=td/'db.pem';ext=td/'ext';ext.write_text('subjectAltName=DNS:'+DBHOST+'\nextendedKeyUsage=serverAuth\n');pw=secrets.token_hex(32)
            call(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=disposable deny CA','-keyout',str(cakey),'-out',str(ca)])
            call(['openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+DBHOST,'-keyout',str(key),'-out',str(csr)])
            call(['openssl','x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(cakey),'-CAcreateserial','-days','1','-extfile',str(ext),'-out',str(cert)])
            hba=(DENY_HEAD+DENY_TAIL).encode('ascii')
            db_env={'SMARTON_RAILWAY_PG_ENABLE':'1','SMARTON_RAILWAY_PG_DENY_ONLY':'1','SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED':'1','SMARTON_RAILWAY_DB_ADMIN_PASSWORD':pw,'SMARTON_RAILWAY_DB_SERVER_CERT_B64':b64(cert.read_bytes()),'SMARTON_RAILWAY_DB_SERVER_KEY_B64':b64(key.read_bytes()),'SMARTON_RAILWAY_PG_HBA_B64':b64(hba),'SMARTON_RAILWAY_PG_HBA_SHA256':hashlib.sha256(hba).hexdigest()}
            write_env(td/'db.env',db_env);write_env(td/'client.env',{'PGPASSWORD':pw,'PGSSLMODE':'verify-full','PGSSLROOTCERT':'/fixture-ca.pem','PGCONNECT_TIMEOUT':'5'})
            image=build('deny-db','deploy/smarton/Dockerfile.railway-pg-deny')
            docker('network','create','--internal','--subnet',CIDR,NET);net=True
            docker('volume','create',vol);volume=True
            transient('railway-volume-fixture','--network','none','-v',vol+':/var/lib/postgresql/data','--entrypoint','/bin/sh',image,'-c','mkdir -m 0700 /var/lib/postgresql/data/lost+found',timeout=20)
            owned.append(DB);docker('run','-d','--name',DB,'--network',NET,'--network-alias',DBHOST,'--env-file',str(td/'db.env'),'-v',vol+':/var/lib/postgresql/data',image)
            wait_probe(DB,['pg_isready','-h','127.0.0.1','-p','5432','-U','smarton_admin','-d','smarton'])
            for attempt in range(2):
                actual=docker('exec','--user','postgres',DB,'psql','-XAt','-U','smarton_admin','-d','smarton','-c',"SELECT current_setting('server_version_num'),current_user,inet_client_addr() IS NULL").stdout.strip()
                assert actual=='160016|smarton_admin|t'
                docker('exec',DB,'sh','-c','test -d /var/lib/postgresql/data/lost+found && test -f /var/lib/postgresql/data/pgdata/PG_VERSION')
                r=transient('deny-tls-'+str(attempt),'--network',NET,'--env-file',str(td/'client.env'),'--mount','type=bind,src='+str(ca)+',dst=/fixture-ca.pem,readonly','--entrypoint','/usr/local/bin/psql',image,'-h',DBHOST,'-U','smarton_admin','-d','smarton','-XAt','-c','SELECT 1',allow_fail=True,timeout=20)
                assert r.returncode!=0 and 'pg_hba.conf rejects connection' in r.stderr and 'SSL certificate' not in r.stderr
                r=transient('deny-clear-'+str(attempt),'--network',NET,'--env-file',str(td/'client.env'),'-e','PGSSLMODE=disable','--entrypoint','/usr/local/bin/psql',image,'-h',DBHOST,'-U','smarton_admin','-d','smarton','-XAt','-c','SELECT 1',allow_fail=True,timeout=20)
                assert r.returncode!=0 and 'pg_hba.conf rejects connection' in r.stderr
                progress('deny_only_real_pg16_local_socket_and_remote_tls_cleartext_reject_'+str(attempt))
                if attempt==0:docker('restart',DB);wait_probe(DB,['pg_isready','-h','127.0.0.1','-p','5432','-U','smarton_admin','-d','smarton'])
            for idx,name in enumerate(('POSTGRES_PASSWORD','PGPORT','POSTGRES_INITDB_WALDIR','OPENAI_API_KEY')):
                r=transient('deny-env-'+str(idx),'--network',NET,'--env-file',str(td/'db.env'),'-e',name+'=',image,allow_fail=True,timeout=20)
                assert r.returncode!=0 and 'SMARTon private PostgreSQL configuration rejected' in r.stderr
            progress('deny_only_env_overrides_rejected; provider_calls=0; production_ready=false')
    finally:
        for name in sorted(TRANSIENTS):docker('rm','-f','-v',name,allow_fail=True,timeout=20)
        for name in reversed(owned):docker('rm','-f',name,allow_fail=True,timeout=20)
        if volume:docker('volume','rm',vol,allow_fail=True,timeout=20)
        if net:docker('network','rm',NET,allow_fail=True,timeout=20)
        for image in IMAGES.values():docker('image','rm',image,allow_fail=True,timeout=20)
if __name__=='__main__':main()
