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

    def ready(self):
        """Probe actual schema and least-privilege role ACLs without business I/O."""
        try:
            for role in ("connector_reader","connector_audit"):
                context=Context("readiness","readiness",True)
                with self._transaction(role,context) as db:
                    if db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE')
                            AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')""").fetchone()!=(True,):
                        return False
                    # Neither connector identity needs any callable routine in
                    # the canonical application schema, including auth/budget.
                    if db.execute("""SELECT NOT EXISTS(
                            SELECT 1 FROM pg_catalog.pg_proc p
                            JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                            WHERE n.nspname='snapshot_v1'
                            AND has_function_privilege(current_user,p.oid,'EXECUTE'))""").fetchone()!=(True,):
                        return False
                    rows=db.execute("""SELECT c.relname,a.attname,c.relrowsecurity,c.relforcerowsecurity,
                           row_security_active(c.oid),
                           has_column_privilege(current_user,c.oid,a.attnum,'SELECT'),
                           has_column_privilege(current_user,c.oid,a.attnum,'INSERT'),
                           has_column_privilege(current_user,c.oid,a.attnum,'UPDATE'),
                           has_column_privilege(current_user,c.oid,a.attnum,'REFERENCES'),
                           has_table_privilege(current_user,c.oid,'DELETE'),
                           has_table_privilege(current_user,c.oid,'TRUNCATE'),
                           has_table_privilege(current_user,c.oid,'TRIGGER')
                        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                        JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
                        WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f')""").fetchall()
                    selected=set();inserted=set()
                    for table,col,enabled,forced,active,read,insert,*other in rows:
                        if any(other):return False
                        if (read or insert) and (enabled,forced,active)!=(True,True,True):return False
                        if read:selected.add((table,col))
                        if insert:inserted.add((table,col))
                    expected_read={(table,col) for table,cols in {
                        "membership":("tenant_id","subject","active"),
                        "connector_grant":("tenant_id","subject","source","account","scope","generation","active","expires_at"),
                        "connector_aggregate":("tenant_id","source","account","metric","day","as_of","total")
                    }.items() for col in cols} if role=="connector_reader" else set()
                    expected_insert={("connector_audit",col) for col in ("tenant_id","subject","decision")} if role=="connector_audit" else set()
                    if selected!=expected_read or inserted!=expected_insert:return False
                    # Validate read-path relation and column resolution without rows;
                    # do not insert dummy audit data just to report health.
                    if role=="connector_reader":
                        db.execute("""SELECT g.tenant_id,g.subject,g.source,g.account,g.scope,
                             g.generation,g.active,g.expires_at,m.active,a.metric,a.day,a.as_of,a.total
                             FROM snapshot_v1.connector_grant g JOIN snapshot_v1.membership m
                             ON (m.tenant_id,m.subject)=(g.tenant_id,g.subject)
                             JOIN snapshot_v1.connector_aggregate a
                             ON (a.tenant_id,a.source,a.account)=(g.tenant_id,g.source,g.account) LIMIT 0""")
            return True
        except Exception:return False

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
