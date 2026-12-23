"""Fresh local DB passwords and two private dev certificates; no provider, no log secrets.

Run locally as a privileged operator on the owner PC. Never overwrite existing files.
The real identity folder is left EMPTY: add vetted provider files manually.
"""
import os
from pathlib import Path
import secrets
import subprocess
import sys

from roles import CANONICAL, OWNER, RUNTIME

def write(path, value):
    with path.open("xb") as f:
        f.write(value)

def cmd(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def prepare(root):
    if not root.is_absolute() or root.exists() or root.parent.is_symlink():
        raise ValueError("new absolute external directory required")
    parent=root.parent.resolve(strict=True)
    checkout=Path(__file__).resolve().parents[2]
    if parent==checkout or checkout in parent.parents:
        raise ValueError("refuse checkout-local secrets")
    root=parent/root.name
    os.mkdir(root,0o700)
    for dirname in ("bootstrap","migrate","customer","identity"):
        os.mkdir(root/dirname,0o700)
    write(root/"db-admin-password",secrets.token_hex(32).encode("ascii"))
    for name in (OWNER,*CANONICAL):
        value=secrets.token_hex(32).encode("ascii")
        write(root/"bootstrap"/name,value)
        if name==OWNER:write(root/"migrate"/name,value)
        if name in RUNTIME:write(root/"customer"/name,value)
    # Local CA private key remains exclusively operator-owned; no auto-trust.
    ca=root/"local-ca-key"
    cert=root/"local-ca-cert.pem"
    cmd("openssl","req","-x509","-newkey","rsa:3072","-nodes","-days","365",
        "-subj","/CN=SMARTon owner PC development CA","-keyout",str(ca),"-out",str(cert))
    for name,dns in (("db-server","smarton-db"),("web","smarton.localhost")):
        key,public=root/(name+"-key"),root/(name+"-cert")
        csr,ext=root/(name+".csr"),root/(name+".ext")
        cmd("openssl","req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+dns,
            "-keyout",str(key),"-out",str(csr))
        write(ext,("subjectAltName=DNS:"+dns+"\nextendedKeyUsage=serverAuth\n").encode("ascii"))
        cmd("openssl","x509","-req","-in",str(csr),"-CA",str(cert),"-CAkey",str(ca),
            "-CAcreateserial","-days","90","-extfile",str(ext),"-out",str(public))
    write(root/"smarton-db-ca.pem",cert.read_bytes())
    # Local Compose file-backed secrets preserve host permissions. App and
    # operator images use uid 65534, while admin root and proxy retain own files.
    for dirname in ("bootstrap","migrate","customer","identity"):
        folder=root/dirname
        os.chown(folder,65534,65534)
        for f in folder.iterdir():
            os.chown(f,65534,65534)
            os.chmod(f,0o400)
    os.chown(root/"db-admin-password",65534,65534)
    os.chmod(root/"db-admin-password",0o400)
    os.chmod(root/"smarton-db-ca.pem",0o444)
    print("Local infrastructure credentials created; no keys displayed.")
    print("Identity directory remains empty. Configure approved IdP files before install.")
    print("Trust local-ca-cert.pem manually on this PC only after verification.")

if __name__=="__main__":
    try:
        os.umask(0o077)
        if len(sys.argv)!=2 or os.geteuid()!=0:
            raise ValueError("one directory argument and root required")
        prepare(Path(sys.argv[1]))
    except Exception:
        raise SystemExit("Local preparation rejected; no overwrite or automatic cleanup") from None
