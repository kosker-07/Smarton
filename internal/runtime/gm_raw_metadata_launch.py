"""Default-off one-shot GM raw-purpose metadata process entry.

A trusted supervisor must supply immutable root-owned *inherited descriptors*
for the exact scope, role-only TLS DSN, CA and existing kernel peer binding.
The connected socket is an already accepted AF_UNIX SOCK_SEQPACKET peer.
No raw source/store, external provider or credential resolver is reachable.
"""
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
import re
import socket
import stat

from internal.runtime.gm_metadata_peer_proposal import MetadataPeer, MetadataWitness
from internal.runtime.gm_raw_sql_peer_proposal import RawScopeMetadata, SQLRawPurposePeerLock, raw_peer_fields
from internal.runtime.gm_sql_metadata_peer_proposal import MetadataLockDenied

_HOST = re.compile(r"[A-Za-z0-9.-]{1,253}\Z", re.ASCII)
_DB = re.compile(r"[A-Za-z0-9_-]{1,63}\Z", re.ASCII)
_SHA = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_ROLES = {"source":"gm_plan_projector","custody":"gm_raw_storage_witness"}

def _root_read(fd, maximum):
    if type(fd) is not int or fd<0 or fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY:
        raise ValueError("root descriptor unavailable")
    a=os.fstat(fd)
    def shape(s):return (s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns)
    if not stat.S_ISREG(a.st_mode) or a.st_uid!=0 or stat.S_IMODE(a.st_mode) not in (0o400,0o440,0o444) or a.st_nlink!=1 or not 0<a.st_size<=maximum:
        raise ValueError("root descriptor unavailable")
    raw=os.pread(fd,maximum+1,0)
    if len(raw)!=a.st_size or shape(os.fstat(fd))!=shape(a):
        raise ValueError("root descriptor changed")
    return raw

def _object(raw):
    def unique(items):
        if len(items)!=len(dict(items)):raise ValueError("duplicate")
        return dict(items)
    value=json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    if type(value) is not dict or json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")!=raw:
        raise ValueError("noncanonical")
    return value

def _config(raw):
    value=_object(raw)
    if (set(value)!={"kind","scope","database","host","port","ca_sha256"} or value["kind"]!="gm-raw-live-metadata-v1"
        or type(value["scope"]) is not dict or type(value["database"]) is not str or _DB.fullmatch(value["database"]) is None
        or type(value["host"]) is not str or _HOST.fullmatch(value["host"]) is None or value["host"].startswith(".") or ".." in value["host"]
        or type(value["port"]) is not int or not 1<=value["port"]<=65535
        or type(value["ca_sha256"]) is not str or _SHA.fullmatch(value["ca_sha256"]) is None):
        raise ValueError("scope config unavailable")
    scope=RawScopeMetadata(**value["scope"])
    # This helper validates exact hashes, UID pair and expiry type. The bound
    # MetadataPeer additionally checks actual kernel identities and clock.
    raw_peer_fields(scope,scope.enrollment_expires_at)
    return value,scope

def _dsn(raw,config,side,ca_fd):
    from psycopg.conninfo import conninfo_to_dict
    fields=conninfo_to_dict(raw.decode("utf-8"))
    allowed={"host","port","dbname","user","password","sslmode","connect_timeout"}
    if (set(fields)-allowed or fields.get("host")!=config["host"] or fields.get("port","5432")!=str(config["port"])
        or fields.get("dbname")!=config["database"] or fields.get("user")!=_ROLES[side] or fields.get("sslmode")!="verify-full"
        or type(fields.get("password")) is not str or not 32<=len(fields["password"])<=1024
        or fields.get("connect_timeout","3") not in ("2","3","4","5")):
        raise ValueError("fixed TLS identity unavailable")
    # CA is exclusively the separately inherited immutable FD, not a path
    # from DSN or ambient libpq configuration.
    return {**fields,"port":str(config["port"]),"connect_timeout":fields.get("connect_timeout","3"),
            "sslrootcert":"/proc/self/fd/"+str(ca_fd)}

def run_once(*,side,binding_fd,scope_fd,dsn_fd,ca_fd,connected,enabled=False,status_sink=None):
    """Product process entry; returns only fixed false/false metadata or None.

    The supervisor owns provisioning, actual UID isolation and accepted Unix
    socket. The process reads its own DSN ONLY after actual kernel peer
    verification, not while constructing the endpoint. A second invocation
    cannot silently re-register a consumed source binding.
    """
    status={"scope_valid":False,"kernel_lock_called":False,"credential_ready":False,"db_lock_entered":False,
            "current_calls":0,"current_ok":0,"db_finish":False,"fixed_reason":""}
    def denied_reason(exc):
        if isinstance(exc,MetadataLockDenied):
            # This project's adapter produces fixed labels, optional sqlstate
            # and exception class only, never connection details or content.
            return str(exc)
        name=type(exc).__name__
        return name if re.fullmatch(r"[A-Za-z0-9_]{1,64}",name) else "unavailable"
    try:
        if (enabled is not True or side not in _ROLES or os.geteuid()==0
            or type(connected) is not socket.socket or connected.family!=socket.AF_UNIX or connected.type!=socket.SOCK_SEQPACKET
            or len({binding_fd,scope_fd,dsn_fd,ca_fd,connected.fileno()})!=5
            or any(k.startswith(("PG","OPENAI_","SMARTON_PROVIDER","SMARTON_VAULT","DEEPSEEK_"))
                   or k in ("OPENAI_TOKEN","SMARTON_WORKER_ENABLE") for k in os.environ)):
            return None
        config_raw=_root_read(scope_fd,4096)
        config,scope=_config(config_raw)
        if os.geteuid()!=(scope.source_uid if side=="source" else scope.custody_uid):
            return None
        status["scope_valid"]=True
        @contextmanager
        def lock(binding):
            status["kernel_lock_called"]=True
            # MetadataPeer invokes this only after root FD and kernel
            # SO_PEERCRED/PID/start-tick checks. Require the static exact
            # enrolled raw scope before even reading the role credential.
            if ((binding.source_uid,binding.custody_uid)!=(scope.source_uid,scope.custody_uid)
                or any(getattr(binding,k)!=v for k,v in raw_peer_fields(scope,binding.expires_at).items())
                or _root_read(scope_fd,4096)!=config_raw):
                raise ValueError("fixed peer scope unavailable")
            try:
                secret=_root_read(dsn_fd,4096)
                ca=_root_read(ca_fd,65536)
                if sha256(ca).hexdigest()!=config["ca_sha256"]:
                    raise ValueError("fixed CA unavailable")
                cfg=_dsn(secret,config,side,ca_fd)
                status["credential_ready"]=True
                import psycopg
                def factory():
                    if (_root_read(scope_fd,4096)!=config_raw or _root_read(dsn_fd,4096)!=secret
                        or _root_read(ca_fd,65536)!=ca):
                        raise ValueError("root configuration changed")
                    db=psycopg.connect(**cfg,autocommit=False)
                    try:
                        if _root_read(ca_fd,65536)!=ca:raise ValueError("CA changed")
                        return db
                    except Exception:db.close();raise
                adapter=SQLRawPurposePeerLock(side=side,scope=scope,expected_database=config["database"],connections=factory,enabled=True)
                with adapter(binding) as current:
                    status["db_lock_entered"]=True
                    def checked():
                        status["current_calls"]+=1
                        value=current()
                        status["current_ok"]+=int(value is not None)
                        return value
                    yield checked
                status["db_finish"]=True
            except Exception as exc:
                status["fixed_reason"]=denied_reason(exc)
                raise
        result=MetadataPeer(binding_fd,side=side,lock=lock,enabled=True).exchange(connected)
        if type(result) is MetadataWitness and result.source_access_authorized is False and result.storage_read_authorized is False:
            return result
        return None
    except Exception as exc:
        status["fixed_reason"]=denied_reason(exc)
        return None
    finally:
        if type(connected) is socket.socket:connected.close()
        # Local supervisor diagnostics contain only fixed booleans/counts and
        # labels. No credential bytes, DSN, scope IDs or evidence content.
        if callable(status_sink):
            try:status_sink(dict(status))
            except Exception:pass

def main():
    # Deliberately no ambient/env or general-purpose command line to access
    # descriptors. A reviewed supervisor must call the exact entrypoint.
    print("GM raw metadata peer: HOLD",flush=True)
    return 78

if __name__=="__main__":
    raise SystemExit(main())
