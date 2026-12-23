"""Validate nonsecret release inputs before Compose starts."""
import os
import re
from pathlib import Path
from roles import OWNER, CANONICAL, RUNTIME
import json

IDENTITY = ("smarton-oidc-policy.json","smarton-oidc-client-secret","smarton-oidc-cookie-key","smarton-session-view-key")

def validate(environ):
    raw=environ.get("SMARTON_SECRET_DIR","")
    p=Path(raw)
    if p.is_symlink():
        raise ValueError("secret directory symlink denied")
    if not raw or not p.is_absolute() or not p.is_dir() or any(x==".git" for x in p.parts):
        raise ValueError("external secret directory required")
    # Reject placement inside this application checkout (including resolved aliases).
    p=p.resolve(strict=True)
    checkout=Path(__file__).resolve().parents[2]
    if p == checkout or checkout in p.parents:
        raise ValueError("secret directory within checkout")
    if not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[0-9a-f]{64}",environ.get("SMARTON_PROXY_IMAGE","")):
        raise ValueError("reviewed proxy image digest required")
    profile=environ.get("SMARTON_RUNTIME_PROFILE","production")
    bind=environ.get("SMARTON_BIND_ADDRESS","127.0.0.1")
    if profile not in ("production","local") or (profile=="local" and bind!="127.0.0.1") or bind not in ("127.0.0.1","0.0.0.0"):
        raise ValueError("explicit bind choice required")
    enable=environ.get("SMARTON_OIDC_ENABLE")
    if enable not in ("0","1"):
        raise ValueError("explicit identity activation choice required")
    files=[p/f for f in ("db-admin-password","db-server-key","db-server-cert","smarton-db-ca.pem","web-cert","web-key")]
    files += [p/"bootstrap"/n for n in (OWNER,*CANONICAL)]
    files += [p/"customer"/n for n in RUNTIME] + [p/"migrate"/OWNER]
    files += [p/"identity"/n for n in IDENTITY]
    if any(not f.is_file() or f.is_symlink() for f in files):
        raise ValueError("required secret files missing or symlinked")
    for dirname, allowed in (("bootstrap", (OWNER,*CANONICAL)), ("migrate",(OWNER,)),
                              ("customer",RUNTIME),("identity",IDENTITY)):
        folder=p/dirname
        if folder.is_symlink() or set(x.name for x in folder.iterdir())!=set(allowed):
            raise ValueError("unexpected role credentials in mounted directory")
    if enable=="1":
        keys=[(p/"identity"/n).read_bytes() for n in IDENTITY[-2:]]
        if any(len(k)!=32 for k in keys) or keys[0]==keys[1]:
            raise ValueError("invalid identity key files")
        policy=json.loads((p/"identity"/IDENTITY[0]).read_bytes())
        if not isinstance(policy,dict) or set(policy)!={"issuer","authorization_endpoint","token_endpoint","jwks_endpoint","client_id","provider_ref","keys","bindings","mfa_acr"}:
            raise ValueError("invalid identity policy")
        if not (p/"identity"/IDENTITY[1]).stat().st_size:
            raise ValueError("empty client secret")
    mode=environ.get("SMARTON_PROVIDER_MODE","local_chatgpt")
    delivery=environ.get("SMARTON_DELIVERY_AUTHORIZED","0")
    if mode=="customer_api_key":
        version=environ.get("SMARTON_VAULT_KEY_VERSION","")
        if profile!="production" or delivery!="1" or enable!="1" or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}",version):
            raise ValueError("bad delivery authorization")
        master=p/"delivery"/("vault-master-"+version)
        writer=p/"delivery"/"vault-writer-password"
        import stat
        if any(f.is_symlink() or not f.is_file() or f.stat().st_uid!=0 or stat.S_IMODE(f.stat().st_mode) not in (0o400,0o440) for f in (master,writer)) or master.stat().st_size!=32:
            raise ValueError("bad delivery private mounts")
    elif mode!="local_chatgpt" or delivery!="0" or environ.get("SMARTON_VAULT_KEY_VERSION") is not None:
        raise ValueError("delivery is disabled")
    return True

if __name__ == "__main__":
    try:
        validate(os.environ)
        print("SMARTon deployment prerequisites present; external identity and release still separate")
    except Exception:
        raise SystemExit("SMARTon deployment prerequisite check failed") from None
