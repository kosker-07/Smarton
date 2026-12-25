"""Review-only PostgreSQL-backed Higgsfield media gate.

Private trusted broker composition only. The launch binding must come from a
separately authenticated protected peer; never from HTTP/browser or model DTO.
The injected connection factory is separately provisioned, no ambient DSN or
credentials. No provider calls, credential lookup or budget approval here.
"""
from contextlib import closing
from dataclasses import dataclass
import re
from internal.connectors.higgsfield_media import (
    MediaRequest, MediaPermit, MediaResult, request_digest)
from internal.vault.higgsfield_credentials import MediaCredentialScope

@dataclass(frozen=True, slots=True, repr=False)
class MediaLeaseBinding:
    tenant: str
    subject: str
    job_id: str
    worker_actor: str
    lease_generation: int
    environment: str
    role: str
    request_sha256: str

def _args(binding, req, digest):
    if (type(binding) is not MediaLeaseBinding or type(req) is not MediaRequest
        or (req.tenant, req.subject, req.job_id, req.role, digest) !=
           (binding.tenant,binding.subject,binding.job_id,binding.role,binding.request_sha256)
        or digest!=request_digest(req)
        or binding.environment not in ("development","production")
        or type(binding.lease_generation) is not int or not 1<=binding.lease_generation<=2
        or type(binding.worker_actor) is not str
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}",binding.worker_actor)):
        return None
    return (req.tenant,req.subject,req.job_id,binding.worker_actor,binding.lease_generation,
            req.role,digest,req.idempotency_key,list(req.evidence_sha256),req.deadline,binding.environment)

_IDENTITY = """SELECT current_database(),current_user,session_user,
 current_setting('transaction_isolation'),current_setting('transaction_read_only'),
 pg_my_temp_schema()=0,nullif(current_setting('smarton.tenant',true),''),
 NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
 AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
 NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user"""

class MediaGatewayUnavailable(RuntimeError):
    pass

class _PrivateDB:
    def __init__(self, connect, database, binding, enabled=False):
        if not callable(connect) or type(database) is not str or not database or type(binding) is not MediaLeaseBinding:
            raise MediaGatewayUnavailable("media gateway unavailable")
        self._connect=connect; self._database=database; self._b=binding
        self._enabled=enabled is True
    def _run(self, fn, args):
        if not self._enabled:
            raise MediaGatewayUnavailable("media gateway disabled")
        try:
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    raise ValueError()
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    if db.execute(_IDENTITY).fetchone()!=(self._database,self._role,self._role,
                        "read committed","off",True,None,True,True):
                        raise ValueError()
                    # Function name is class-internal constant; arguments bound.
                    sql="SELECT * FROM media_v1."+fn+"("+",".join(["%s"]*len(args))+")"
                    result=db.execute(sql,args).fetchall()
            # Only after committed transaction; an exception stays ambiguous.
            return result
        except Exception:
            raise MediaGatewayUnavailable("media gateway transaction unconfirmed") from None

class PostgresMediaGateway(_PrivateDB):
    _role="media_gateway_runtime"
    def current(self, req, digest, operation, handle_id):
        if not self._enabled:return None
        args=_args(self._b,req,digest)
        if args is None or operation not in ("estimate","submit","status","cancel"):
            return None
        result=self._run("current_permit",args+(operation,handle_id))
        if result==[]:return None
        if len(result)!=1 or len(result[0])!=9:
            raise MediaGatewayUnavailable("invalid media permit")
        grant,expiry,gen,cap,fund,reserve,quote,quote_sha,quote_expiry=result[0]
        scope=MediaCredentialScope(req.tenant,req.subject,self._b.environment,gen)
        return MediaPermit(operation,digest,scope,grant,expiry,True,True,True,
                           cap,fund,reserve,quote,quote_sha,quote_expiry,handle_id)
    def consume_presend(self, req,digest,p):
        if not self._enabled:return False
        args=_args(self._b,req,digest)
        if args is None or type(p) is not MediaPermit or p.request_sha256!=digest or type(p.credential_scope) is not MediaCredentialScope:
            return False
        scope=p.credential_scope
        if (scope.tenant,scope.subject,scope.environment)!=(req.tenant,req.subject,self._b.environment):
            return False
        row=self._run("consume",args+(p.operation,p.handle_id,p.grant_id,p.grant_expires_at,
            scope.generation,p.separate_media_budget_microusd,p.funded_microusd,p.reserved_microusd,
            p.quote_microusd,p.quote_sha256,p.quote_expires_at))
        return row==[(True,)]
    def record(self, req,digest,p,result):
        if not self._enabled:return False
        args=_args(self._b,req,digest)
        if args is None or type(p) is not MediaPermit or type(result) is not MediaResult or p.request_sha256!=digest or type(p.credential_scope) is not MediaCredentialScope:
            return False
        scope=p.credential_scope
        if (scope.tenant,scope.subject,scope.environment)!=(req.tenant,req.subject,self._b.environment):
            return False
        row=self._run("record",args+(p.operation,p.grant_id,scope.generation,result.state,
             result.request_id,result.quote_microusd,result.receipt_sha256,result.output_count))
        return row==[(True,)]

class PostgresMediaReserver(_PrivateDB):
    """Independent budget role reserves exact current quoted amount, not cap."""
    _role="media_budget_reserver"
    def reserve_exact(self,req):
        if not self._enabled:return False
        digest=request_digest(req)
        args=_args(self._b,req,digest)
        return args is not None and self._run("reserve",args)==[(True,)]
