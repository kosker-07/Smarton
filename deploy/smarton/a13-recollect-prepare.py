"""Offline copy of an operator-reviewed exact re-collection plan; no DB or provider."""
import os,stat,sys,time
from pathlib import Path
from internal.runtime.a13_collect_launch import parse_plan

def prepare(root,approved):
    checkout=Path(__file__).resolve().parents[2]
    if os.geteuid()!=0 or not root.is_absolute() or root.resolve(strict=True)!=root or root.is_symlink() or not root.is_dir() or root==checkout or checkout in root.parents:
        raise ValueError('protected root required')
    if not approved.is_absolute() or approved.resolve(strict=True)!=approved or approved.is_symlink() or approved==checkout or checkout in approved.parents:
        raise ValueError('external approved plan required')
    fd=os.open(approved,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode) not in (0o400,0o440,0o600) or not 0<st.st_size<=4096:raise ValueError('protected approved plan required')
        raw=os.read(fd,4097)
        if len(raw)!=st.st_size:raise ValueError('approved plan changed')
        parse_plan(raw,int(time.time()))
    finally:os.close(fd)
    base=root/'a13'
    if base.resolve(strict=True)!=base or not base.is_dir():raise ValueError('A13 external input directory required')
    folder=base/'recollect';os.mkdir(folder,0o700)
    path=folder/'smarton-a13-collection-plan.json'
    with path.open('xb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    os.chown(path,0,65534);os.chmod(path,0o440)
    os.chown(folder,0,65534);os.chmod(folder,0o550)

if __name__=='__main__':
    try:
        os.umask(0o077)
        if len(sys.argv)!=3:raise ValueError('external root and approved plan required')
        prepare(Path(sys.argv[1]),Path(sys.argv[2]));print('Protected A13 re-collection plan prepared; no contact made.')
    except Exception:raise SystemExit('A13 re-collection preparation rejected; no overwrite') from None
