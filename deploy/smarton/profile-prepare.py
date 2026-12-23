"""Create only new protected profile role secrets in an existing external root."""
import os,secrets,sys
from pathlib import Path
from preflight import PROFILE_READER,PROFILE_WRITERS

def prepare(root):
    checkout=Path(__file__).resolve().parents[2]
    if os.geteuid()!=0 or not root.is_absolute() or root.is_symlink() or root.resolve(strict=True)!=root or root==checkout or checkout in root.parents or not root.is_dir():raise ValueError('protected external root')
    profile=root/'profile'
    os.mkdir(profile,0o700)
    for dirname,names in (('customer',(PROFILE_READER,)),('operator',PROFILE_WRITERS)):
        folder=profile/dirname;os.mkdir(folder,0o700)
        for name in names:
            f=folder/name
            with f.open('xb') as out:out.write(secrets.token_hex(32).encode('ascii'))
            os.chown(f,0,65534);os.chmod(f,0o440)
        os.chown(folder,0,65534);os.chmod(folder,0o550)

if __name__=='__main__':
    try:
        os.umask(0o077)
        if len(sys.argv)!=2:raise ValueError('one protected root required')
        prepare(Path(sys.argv[1]));print('Profile role secret files prepared; no roles or schema created.')
    except Exception:raise SystemExit('Profile preparation rejected; no overwrite or automatic cleanup') from None
