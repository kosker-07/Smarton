"""Fixture-only root supervisor materialization of the two distinct mount inventories.

Never a deployment entrypoint. No raw provider credential, real customer or
live filesystem is accepted by this proof. The actual nonroot images are
unchanged; a separate independently approved supervisor is still needed.
"""
import base64
import json
import os
import re
import stat

GATE="SMARTON_KEY_MOUNT_MATERIALIZATION_REVIEW"
FIXTURE="synthetic-fixture-only"
UID=GID=65534
ADDRESS="172.30.199.17"
TENANT="mount-fixture-tenant"
SUBJECT="mount-fixture-subject"
VERSION="mount-fixture-v1"
PASSWORD_PREFIX=b"review-fixture-"
HEX=re.compile(r"[0-9a-f]{64}",re.ASCII)
LIMIT=1048576
INVENTORY={
    "gateway":{
        "route.json":1024,"gateway.pem":65536,"gateway.key":65536,"server-ca.pem":65536,
    },
    "enrollment":{
        "scope.json":4096,"db-password":256,"master.key":32,"view.key":32,
        "db-client.pem":65536,"db-client.key":65536,"db-ca.pem":65536,
        "gateway-ca.pem":65536,"server.pem":65536,"server.key":65536,
    },
}
TARGET={"gateway":"/run/smarton-key-gateway","enrollment":"/run/secrets/smarton-key-enrollment"}

class ReviewDenied(ValueError):
    pass

def need(ok):
    if not ok:
        raise ReviewDenied("isolated customer mount review denied")

def _unique(pairs):
    obj={}
    for k,v in pairs:
        need(k not in obj)
        obj[k]=v
    return obj

def _constant(_):
    raise ReviewDenied("isolated customer mount review denied")

def _json(raw,max_len):
    need(type(raw) is bytes and 0<len(raw)<=max_len)
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=_unique,parse_constant=_constant)
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise ReviewDenied("isolated customer mount review denied") from None

def _decode(data,maximum):
    need(type(data) is str and 0<len(data)<=4*((maximum+2)//3))
    try:
        raw=base64.b64decode(data,validate=True)
    except (ValueError,TypeError):
        raise ReviewDenied("isolated customer mount review denied") from None
    need(0<len(raw)<=maximum and base64.b64encode(raw).decode("ascii")==data)
    return raw

def parse_fixture_bundle(kind,raw):
    need(type(kind) is str and kind in INVENTORY)
    obj=_json(raw,LIMIT)
    need(type(obj) is dict and set(obj)=={"fixture","version","kind","files"}
         and obj["fixture"]==FIXTURE and type(obj["version"]) is int and obj["version"]==1
         and obj["kind"]==kind and type(obj["files"]) is dict and set(obj["files"])==set(INVENTORY[kind]))
    files={name:_decode(obj["files"][name],limit) for name,limit in INVENTORY[kind].items()}
    if kind=="gateway":
        route=_json(files["route.json"],1024)
        need(type(route) is dict and set(route)=={"privateAddress","serverCertificateSha256"}
             and route["privateAddress"]==ADDRESS and type(route["serverCertificateSha256"]) is str
             and HEX.fullmatch(route["serverCertificateSha256"]) is not None)
    else:
        scope=_json(files["scope.json"],4096)
        need(type(scope) is dict and set(scope)=={"tenant","subject","masterKeyVersion","privateBind","gatewayCertificateSha256"}
             and (scope["tenant"],scope["subject"],scope["masterKeyVersion"],scope["privateBind"])==(TENANT,SUBJECT,VERSION,ADDRESS)
             and type(scope["gatewayCertificateSha256"]) is str and HEX.fullmatch(scope["gatewayCertificateSha256"]) is not None)
        pw=files["db-password"]
        need(len(pw)==len(PASSWORD_PREFIX)+48 and pw.startswith(PASSWORD_PREFIX)
             and re.fullmatch(rb"[0-9a-f]{48}",pw[len(PASSWORD_PREFIX):]) is not None
             and len(files["master.key"])==len(files["view.key"])==32
             and files["master.key"]!=files["view.key"])
    return files

def gate():
    need((os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(0,0,0,0)
         and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get(GATE)==FIXTURE)
    need(not any(name.startswith(("PG","POSTGRES_","DATABASE_","OPENAI_","DEEPSEEK_","HIGGSFIELD_","LD_"))
                 or (name.startswith("SMARTON_") and name!=GATE)
                 for name in os.environ))

def _dir_exact(fd,owner,group,mode):
    st=os.fstat(fd)
    need(stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(owner,group,mode))

def materialize_fixture(kind,parent_fd,bundle):
    """Create exactly one never-overwritten synthetic mount below root-owned fd.

    The root parent is inaccessible to nonroot host processes. The supervisor
    mounts **one** successful directory into its corresponding container. No
    directory becomes traversable to the consumer before all files are written.
    This function cannot dispatch, bind a socket, touch production paths, or
    produce an activation receipt.
    """
    gate()
    need(type(parent_fd) is int and parent_fd>=0)
    _dir_exact(parent_fd,0,0,0o700)
    files=parse_fixture_bundle(kind,bundle)
    # One fixed child directory per kind, no caller path, no overwrite/reuse.
    if kind in os.listdir(parent_fd):
        raise ReviewDenied("isolated customer mount review denied")
    os.mkdir(kind,mode=0o700,dir_fd=parent_fd)
    fd=None
    created=[]
    try:
        fd=os.open(kind,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent_fd)
        _dir_exact(fd,0,0,0o700)
        for name in sorted(files):
            out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
            created.append(name)
            with os.fdopen(out,"wb") as f:
                f.write(files[name]);f.flush()
                os.fchown(f.fileno(),0,GID)
                os.fchmod(f.fileno(),0o440)
                os.fsync(f.fileno())
                st=os.fstat(f.fileno())
                need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and
                     (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_size)==(0,GID,0o440,len(files[name])))
        need(set(os.listdir(fd))==set(files))
        os.fchown(fd,0,GID);os.fchmod(fd,0o750)
        _dir_exact(fd,0,GID,0o750)
        os.fsync(fd);os.fsync(parent_fd)
    except BaseException:
        if fd is not None:
            try:
                os.fchmod(fd,0o700);os.fchown(fd,0,0)
                for name in created:
                    os.unlink(name,dir_fd=fd)
            finally:
                os.close(fd);fd=None
        os.rmdir(kind,dir_fd=parent_fd)
        raise
    finally:
        if fd is not None:
            os.close(fd)
    return {"fixture":True,"kind":kind,"files":len(files),"activationAuthorized":False}
