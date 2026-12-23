"""Prepare one protected GA4 customer reader secret; no database or provider access."""
import os,secrets,sys
from pathlib import Path
from preflight import GA4_CUSTOMER_READER

def prepare(root):
    checkout=Path(__file__).resolve().parents[2]
    if os.geteuid()!=0 or not root.is_absolute() or root.is_symlink() or root.resolve(strict=True)!=root or root==checkout or checkout in root.parents or not root.is_dir():raise ValueError('protected external root required')
    folder=root/'ga4-customer';os.mkdir(folder,0o700)
    path=folder/GA4_CUSTOMER_READER
    with path.open('xb') as out:out.write(secrets.token_hex(32).encode('ascii'))
    os.chown(path,0,65534);os.chmod(path,0o440)
    os.chown(folder,0,65534);os.chmod(folder,0o550)

if __name__=='__main__':
    try:
        os.umask(0o077)
        if len(sys.argv)!=2:raise ValueError('one protected root required')
        prepare(Path(sys.argv[1]));print('GA4 customer read role file prepared; no role or schema created.')
    except Exception:raise SystemExit('GA4 customer preparation rejected; no overwrite or automatic cleanup') from None
