"""Candidate explicit preparation only: create three protected files, no DB access."""
import os,secrets,sys
from pathlib import Path
from preflight import A13_CUSTOMER_READER,A13_OPERATOR_WRITERS

def prepare(root):
    checkout=Path(__file__).resolve().parents[2]
    if os.geteuid()!=0 or not root.is_absolute() or root.is_symlink() or root.resolve(strict=True)!=root or root==checkout or checkout in root.parents or not root.is_dir():
        raise ValueError('protected external root required')
    base=root/'a13';os.mkdir(base,0o700)
    for dirname,names in (('customer',(A13_CUSTOMER_READER,)),('operator',A13_OPERATOR_WRITERS)):
        folder=base/dirname;os.mkdir(folder,0o700)
        for name in names:
            p=folder/name
            with p.open('xb') as out:out.write(secrets.token_hex(32).encode('ascii'))
            os.chown(p,0,65534);os.chmod(p,0o440)
        os.chown(folder,0,65534);os.chmod(folder,0o550)
    os.chown(base,0,65534);os.chmod(base,0o550)

if __name__=='__main__':
    try:
        os.umask(0o077)
        if len(sys.argv)!=2:raise ValueError('one protected root required')
        prepare(Path(sys.argv[1]));print('Dedicated A13 protected files prepared; no role or schema created.')
    except Exception:raise SystemExit('A13 preparation rejected; no overwrite or automatic cleanup') from None
