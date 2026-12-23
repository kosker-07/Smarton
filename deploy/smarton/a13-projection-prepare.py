"""Offline writer DSN preparation. No connection, no plaintext output, no overwrite."""
from pathlib import Path
import os,stat,sys

def prepare(root):
    from psycopg.conninfo import make_conninfo
    checkout=Path(__file__).resolve().parents[2]
    if os.geteuid()!=0 or not root.is_absolute() or root.resolve(strict=True)!=root or root.is_symlink() or not root.is_dir() or root==checkout or checkout in root.parents:
        raise ValueError('protected external root required')
    source=root/'a13'/'operator'/'smarton-a13-projection-writer-password'
    folder=root/'delivery'/'worker'
    if source.resolve(strict=True)!=source or folder.resolve(strict=True)!=folder:
        raise ValueError('symlink denied')
    fs=folder.lstat()
    if not stat.S_ISDIR(fs.st_mode) or (fs.st_uid,fs.st_gid,stat.S_IMODE(fs.st_mode))!=(0,65534,0o550):
        raise ValueError('protected worker folder required')
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))!=(0,65534,0o440) or not 32<=st.st_size<=1025:
            raise ValueError('protected role password required')
        raw=os.read(fd,1026)
        if len(raw)!=st.st_size:raise ValueError('password changed')
        password=raw.decode('ascii').removesuffix('\n')
        if not 32<=len(password)<=1024 or any(not 33<=ord(c)<=126 for c in password):raise ValueError('invalid password')
    finally:os.close(fd)
    dsn=make_conninfo(host='smarton-db',port=5432,dbname='smarton',user='a13_projection_writer',password=password,sslmode='verify-full',sslrootcert='/run/secrets/smarton-db-ca.pem',connect_timeout=3)
    target=folder/'smarton-a13-projection-writer-dsn'
    with target.open('xb') as out:out.write(dsn.encode('utf-8'));out.flush();os.fsync(out.fileno())
    os.chown(target,0,65534);os.chmod(target,0o440)

if __name__=='__main__':
    try:
        os.umask(0o077)
        if len(sys.argv)!=2:raise ValueError('external root required')
        prepare(Path(sys.argv[1]));print('A13 writer DSN prepared for worker only; no connection made.')
    except Exception:raise SystemExit('A13 projection preparation rejected; no overwrite') from None
