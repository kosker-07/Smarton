"""Separate, opt-in, one-shot GA4 extended report collector.

No customer HTTP route, user-supplied selector, publisher or scheduler. The
operator enrolls one exact source in protected files; independent current DB
grants and per-report approvals remain mandatory. Importing does no I/O.
"""
import json
import os
import re
import stat
from contextlib import contextmanager

from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier
from internal.connectors.ga4_extended import CATALOG, ReportClient
from internal.connectors.ga4_live import Binding, GoogleServiceAccountTokens, PostgresObservationWriter
from internal.connectors.marketing_reports import GOOGLE, MarketingBinding
from internal.connectors.postgres import PostgresReadBroker
from internal.contracts.service import Context
from internal.runtime.ga4_extended_repository import ExtendedReports

_PREFIX = "/run/secrets/"
_ROLES = {"connector_reader":"smarton-ga4-extended-reader-dsn",
          "ga4_observation_writer":"smarton-ga4-observation-dsn",
          "ga4_report_writer":"smarton-ga4-extended-writer-dsn"}


class CollectorUnavailable(RuntimeError):
    pass


def _deny():
    raise CollectorUnavailable("GA4 extended collector unavailable")


def _read(name, limit):
    # Same protected-mount contract as other private startup credentials:
    # root-owned read-only service mount or a private current-UID file.
    # An opened directory and descriptor prevent path substitution/symlinks.
    directory=os.open(_PREFIX.rstrip("/"),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        owner=os.geteuid()
        mount=os.fstat(directory)
        if mount.st_uid not in (0,owner) or mount.st_mode&0o022:_deny()
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
        try:
            st=os.fstat(fd)
            mode=stat.S_IMODE(st.st_mode)
            permitted=((st.st_uid==0 and mode in (0o400,0o440)) or
                       (st.st_uid==owner and mode in (0o400,0o600)))
            if not stat.S_ISREG(st.st_mode) or not permitted or st.st_nlink!=1 or not 1<=st.st_size<=limit:_deny()
            chunks=[];remaining=limit+1
            while remaining:
                chunk=os.read(fd,remaining)
                if not chunk:break
                chunks.append(chunk);remaining-=len(chunk)
            value=b"".join(chunks)
            after=os.fstat(fd)
            if (len(value)!=st.st_size or not 1<=len(value)<=limit or
                (after.st_size,after.st_mtime_ns,after.st_ctime_ns,after.st_mode,after.st_uid,after.st_nlink)!=
                (st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_mode,st.st_uid,st.st_nlink)):_deny()
            return value.decode("utf-8")
        finally:os.close(fd)
    finally:os.close(directory)


def _json(raw):
    def unique(pairs):
        out=dict(pairs)
        if len(out)!=len(pairs):_deny()
        return out
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _: _deny())


def _dsn(role, dbname, parse):
    d=parse(_read(_ROLES[role],4096))
    fields={"host","port","dbname","user","password","sslmode","sslrootcert","connect_timeout"}
    if type(d) is not dict or set(d)-fields:_deny()
    host,password,port=d.get("host"),d.get("password"),d.get("port","5432")
    if (d.get("dbname")!=dbname or d.get("user")!=role or
        d.get("sslmode")!="verify-full" or
        d.get("sslrootcert") not in ("/run/secrets/smarton-db-ca.pem","/etc/ssl/certs/ca-certificates.crt") or
        type(host) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,253}",host) or ".." in host or
        type(password) is not str or not 1<=len(password)<=1024 or "\0" in password or
        type(port) is not str or not port.isascii() or not port.isdecimal() or not 1<=int(port)<=65535 or
        d.get("connect_timeout","5") not in ("2","3","4","5")):_deny()
    return d


class _StrictGrantReader(PostgresReadBroker):
    """Same canonical connector reader contract, with no audit identity."""
    @contextmanager
    def _transaction(self,role,context):
        if role!="connector_reader":_deny()
        with super()._transaction(role,context) as db:
            if db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE')
                AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
                AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(current_user,p.oid,'EXECUTE'))""").fetchone()!=(True,):_deny()
            rows=db.execute("""SELECT n.nspname,c.relname,a.attname,c.relrowsecurity,c.relforcerowsecurity,row_security_active(c.oid),
                has_column_privilege(current_user,c.oid,a.attnum,'SELECT'),has_column_privilege(current_user,c.oid,a.attnum,'INSERT'),
                has_column_privilege(current_user,c.oid,a.attnum,'UPDATE'),has_column_privilege(current_user,c.oid,a.attnum,'REFERENCES'),
                has_table_privilege(current_user,c.oid,'DELETE'),has_table_privilege(current_user,c.oid,'TRUNCATE'),has_table_privilege(current_user,c.oid,'TRIGGER')
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
                WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')""").fetchall()
            selected=set()
            for schema,table,col,rls,forced,active,read,*write in rows:
                if any(write):_deny()
                if read:
                    if schema!="snapshot_v1" or (rls,forced,active)!=(True,True,True):_deny()
                    selected.add((table,col))
            expected={(table,col) for table,cols in {
                "membership":("tenant_id","subject","active"),
                "connector_grant":("tenant_id","subject","source","account","scope","generation","active","expires_at"),
                "connector_aggregate":("tenant_id","source","account","metric","day","as_of","total")
            }.items() for col in cols}
            if selected!=expected:_deny()
            yield db


class Collector:
    def __init__(self, reports, context):
        self._reports=reports;self._context=context
    def collect(self,kind):
        if kind not in CATALOG:return None
        return self._reports.collect(self._context,kind)
    def run(self):
        # Never retry. Fixed report catalog, each independently DB-approved.
        return tuple(self.collect(kind) for kind in CATALOG)


def create_collector():
    """The separate operator program composition, not the customer process."""
    try:
        enabled=os.environ.get("SMARTON_GA4_EXTENDED_COLLECT_ENABLE","0")
        authorized=os.environ.get("SMARTON_GA4_EXTENDED_COLLECT_AUTHORIZED","0")
        if enabled not in ("0","1") or authorized!=enabled:_deny()
        if enabled=="0":return None
        # No implicit libpq service or environment override.
        if any(k.startswith("PG") or k.startswith("SMARTON_DB_") for k in os.environ):_deny()
        import psycopg
        from psycopg.conninfo import conninfo_to_dict
        dbname=os.environ["SMARTON_DATABASE"]
        if not re.fullmatch(r"[A-Za-z0-9_]{1,63}",dbname):_deny()
        cfg=_json(_read("smarton-ga4-binding.json",16384))
        if (type(cfg) is not dict or set(cfg)!={"subject","inventory","credentialRef","credentialGeneration"} or
            type(cfg["credentialGeneration"]) is not int or not 1<=cfg["credentialGeneration"]<=2**53-1 or
            cfg["credentialRef"]!="ga4-mvp-viewer" or type(cfg["inventory"]) is not dict or
            set(cfg["inventory"])!=set(MarketingBinding.__dataclass_fields__)): _deny()
        b=MarketingBinding(**cfg["inventory"])
        if b.source!=GOOGLE or type(cfg["subject"]) is not str or not cfg["subject"]:_deny()
        binding=Binding(b,cfg["subject"],cfg["credentialRef"],cfg["credentialGeneration"])
        # Trusted fixed server scope, not a minted browser session. Every use still
        # requires existing active membership, source and per-report DB approvals.
        context=Context(b.tenant,binding.subject,True,True)
        dsns={r:_dsn(r,dbname,conninfo_to_dict) for r in _ROLES}
        if len({d["password"] for d in dsns.values()})!=len(dsns) or len({(d["host"],d.get("port","5432")) for d in dsns.values()})!=1:_deny()
        def factory(role):
            return lambda:psycopg.connect(**dsns[role],autocommit=False,application_name="smarton-ga4-extended-"+role)
        # No connector-audit credential required for this fixed internal reader.
        broker=_StrictGrantReader(factory("connector_reader"),_deny,expected_database=dbname)
        authority=PostgresObservationWriter(factory("ga4_observation_writer"),expected_database=dbname)
        def scope(ctx):
            if ctx!=context:_deny()
            grant=broker._grant(ctx,b.tenant,binding.subject,GOOGLE,b.account)
            if authority.authorize(ctx,binding,grant) is not True:_deny()
            return binding,grant
        def credential(ref):
            if ref!=binding.credential_ref:_deny()
            # A fresh grant/source/credential check before opening the mounted key,
            # including the second token exchange immediately before Data calls.
            scope(context)
            return _json(_read("smarton-ga4-service-account.json",16384))
        tokens=GoogleServiceAccountTokens(credential)
        reports=ExtendedReports(factory("ga4_report_writer"),expected_database=dbname,
            current_scope=scope,client=ReportClient(tokens,enabled=True),
            setup_verifier=GA4AdminStreamVerifier(tokens,authority.authorize,enabled=True),strict_definition=True)
        return Collector(reports,context)
    except Exception:_deny()


def main():
    try:
        collector=create_collector()
        if collector is None:return 0
        return 0 if all(collector.run()) else 1
    except CollectorUnavailable:return 1


if __name__=="__main__":
    raise SystemExit(main())
