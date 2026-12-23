"""Nonroot Railway app entry installs only the private DB CA, never admin secrets."""
import base64
import os
from pathlib import Path
import ssl
import sys

CA=Path('/run/secrets/smarton-db-ca.pem')

def install_ca(encoded, path=CA):
    if type(encoded) is not str or not 1<=len(encoded)<=32768:raise ValueError('CA')
    value=base64.b64decode(encoded,validate=True)
    if not value.startswith(b'-----BEGIN CERTIFICATE-----\n') or not value.rstrip().endswith(b'-----END CERTIFICATE-----') or b'PRIVATE KEY' in value:raise ValueError('CA')
    ssl.create_default_context(cadata=value.decode('ascii'))
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o400)
    try:
        with os.fdopen(fd,'wb',closefd=False) as f:f.write(value)
    except BaseException:
        path.unlink(missing_ok=True);raise
    finally:os.close(fd)


def main():
    env=dict(os.environ)
    if env.get('SMARTON_RAILWAY_CLOSED')!='1' or any(k.startswith(('PG','POSTGRES_','DATABASE_','OPENAI_','HIGGSFIELD_')) for k in env):raise ValueError('explicit closed DB mode')
    encoded=env.pop('SMARTON_RAILWAY_DB_CA_B64')
    os.environ.pop('SMARTON_RAILWAY_DB_CA_B64',None)
    root=CA.parent;st=root.stat()
    if root.is_symlink() or not root.is_dir() or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('private root')
    present=list(root.iterdir())
    if not present:install_ca(encoded)
    elif present==[CA] and not CA.is_symlink() and CA.is_file():
        stored=CA.stat()
        if stored.st_uid!=os.geteuid() or stored.st_mode&0o777!=0o400 or stored.st_size>24576 or CA.read_bytes()!=base64.b64decode(encoded,validate=True):raise ValueError('CA restart mismatch')
        ssl.create_default_context(cadata=CA.read_text(encoding='ascii'))
    else:raise ValueError('private root inventory')
    argv=['/usr/bin/gunicorn','--bind','0.0.0.0:8080','--workers','2','--timeout','30','--limit-request-line','2048','--limit-request-fields','40','--limit-request-field_size','4096','--worker-tmp-dir','/tmp','--forwarded-allow-ips','','internal.runtime.railway_closed_db:create_application()']
    try:os.execve(argv[0],argv,env)
    except BaseException:CA.unlink(missing_ok=True);raise
if __name__=='__main__':
    try:main()
    except Exception:
        print('SMARTon Railway DB-backed customer entry rejected',file=sys.stderr);sys.exit(1)
