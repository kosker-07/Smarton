"""Trusted server composition for local PostgreSQL aggregate read-only broker."""
from contextlib import contextmanager, closing
from datetime import date
from time import time
from internal.contracts.service import Context
from internal.connectors.read_broker import (
    Aggregate, Grant, Decision, Result, ReviewedAdapter, ReadBroker, _METRICS, _identity
)

class RepositoryUnavailable(RuntimeError):
    """Fixed error; never propagate database/provider input."""

class PostgresReadBroker:
    """Factories are server-owned and exclusively bound to restricted roles."""
    def __init__(self, reader, audit, *, expected_database, clock=time):
        if (not callable(reader) or not callable(audit) or not callable(clock)
                or type(expected_database) is not str or not expected_database):
            raise ValueError("repository configuration")
        self._factories = {"connector_reader":reader,"connector_audit":audit}
        self._database=expected_database
        self._clock=clock

    @contextmanager
    def _transaction(self, role, context):
        try:
            with closing(self._factories[role]()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    mode="READ ONLY" if role=="connector_reader" else "READ WRITE"
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, "+mode)
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,
                       current_setting('transaction_isolation'),current_setting('transaction_read_only'),
                       pg_my_temp_schema()=0,
                       nullif(current_setting('smarton.tenant',true),''),
                       nullif(current_setting('smarton.connector_subject',true),''),
                       NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole
                         AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                       NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                       FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row!=(self._database,role,role,"read committed",
                             "on" if role=="connector_reader" else "off",True,None,None,True,True):
                        raise ValueError("connection")
                    if db.execute("SELECT set_config('smarton.tenant',%s,true)",(context.tenant,)).fetchone()!=(context.tenant,):
                        raise ValueError("tenant binding")
                    if db.execute("SELECT set_config('smarton.connector_subject',%s,true)",(context.subject,)).fetchone()!=(context.subject,):
                        raise ValueError("subject binding")
                    yield db
        except Exception:
            raise RepositoryUnavailable("connector repository unavailable") from None

    def _grant(self, context, tenant, subject, source, account):
        if (tenant,subject)!=(context.tenant,context.subject):
            return None
        with self._transaction("connector_reader",context) as db:
            row=db.execute("""SELECT g.tenant_id::text,g.subject::text,g.source,g.account,g.scope,
                    m.active,(g.active AND g.expires_at>extract(epoch FROM statement_timestamp())),
                    g.expires_at,g.generation
                FROM snapshot_v1.connector_grant g
                JOIN snapshot_v1.membership m ON m.tenant_id=g.tenant_id AND m.subject=g.subject
                WHERE g.tenant_id=%s AND g.subject=%s AND g.source=%s AND g.account=%s
                ORDER BY g.generation DESC LIMIT 1""",(tenant,subject,source,account)).fetchone()
            if row is None:return None
            t,s,src,acc,scope,member,active,expiry,generation=row
            return Grant(t,s,src,acc,frozenset({scope}),member,active,expiry,generation)

    def _aggregate(self, context, tenant, source, account, metric):
        if tenant!=context.tenant: return None
        with self._transaction("connector_reader",context) as db:
            row=db.execute("""SELECT tenant_id::text,account,source,metric,day,as_of,total
              FROM snapshot_v1.connector_aggregate WHERE tenant_id=%s AND source=%s AND account=%s AND metric=%s""",
              (tenant,source,account,metric)).fetchone()
            if row is None:return None
            t,acc,src,m,day,observed,total=row
            return Aggregate(t,acc,src,m,day.isoformat(),observed,total)

    def _audit(self,context,decision):
        # Only the exact enum is stored; request identifiers and payload are not persisted.
        if decision not in {item.value for item in Decision}:return False
        with self._transaction("connector_audit",context) as db:
            count=db.execute("""INSERT INTO snapshot_v1.connector_audit(tenant_id,subject,decision)
                               VALUES(%s,%s,%s)""",(context.tenant,context.subject,decision)).rowcount
            if count!=1:raise ValueError("audit")
        return True  # Transaction context has committed before acknowledging.

    def handle(self,context,request):
        if (type(context) is not Context or context.mfa is not True
                or not _identity(context.tenant) or not _identity(context.subject)):
            return Result(Decision.UNAUTHORIZED)
        adapters=[ReviewedAdapter(source,lambda tenant,account,metric,src=source:
                                   self._aggregate(context,tenant,src,account,metric)) for source in _METRICS]
        broker=ReadBroker(lambda *args:self._grant(context,*args),adapters,clock=self._clock,
                          audit=lambda decision:self._audit(context,decision))
        return broker.handle(context,request)
