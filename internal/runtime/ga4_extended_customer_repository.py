"""Read-only exact approved extended report via dedicated least-role connection."""
from contextlib import contextmanager,closing
from datetime import date,timedelta
import re,time
from internal.contracts.service import Response
from internal.connectors.ga4_extended_contract import CATALOG,CHANNELS,MAX
ROLE='ga4_report_reader'
SIGNATURE='snapshot_v1.read_customer_ga4_report(bytea,text)'

def project_report(kind,body,now=None):
    now=int(time.time()) if now is None else now
    keys={'schemaVersion','report','current','previous','quality','asOf','currentStart','currentEnd','previousStart','previousEnd','receiptSha'}
    if kind not in CATALOG or type(body) is not dict or set(body)!=keys or type(body['schemaVersion']) is not int or body['schemaVersion']!=1 or body['report']!=kind or body['quality']!='observed_not_final' or type(body['receiptSha']) is not str or not re.fullmatch(r'[a-f0-9]{64}',body['receiptSha']):return None
    if type(body['asOf']) is not int or not 1<=body['asOf']<=253402300799 or not now-172800<=body['asOf']<=now:return None
    try:
        ds={k:date.fromisoformat(body[k]) for k in ('currentStart','currentEnd','previousStart','previousEnd')}
        if any(ds[k].isoformat()!=body[k] for k in ds) or ds['currentEnd']-ds['currentStart']!=timedelta(days=6) or ds['previousEnd']-ds['previousStart']!=timedelta(days=6) or ds['currentStart']-ds['previousEnd']!=timedelta(days=1):return None
    except (TypeError,ValueError):return None
    for section in ('current','previous'):
        rows=body[section];seen=set();metrics=('sessions','engagedSessions','activeUsers','keyEventsMicros')
        if type(rows) is not list or not 1<=len(rows)<=32 or (kind=='overview' and len(rows)!=1) or (kind=='daily' and len(rows)!=7):return None
        for row in rows:
            if type(row) is not dict or set(row)!=set(metrics)|{'group'} or type(row['group']) is not str or row['group'] in seen:return None
            group=row['group'];seen.add(group)
            if kind=='overview' and group!='all' or kind=='channels' and group not in CHANNELS:return None
            if kind=='daily' and group not in {(ds[section+'Start']+timedelta(days=i)).isoformat() for i in range(7)}:return None
            if any(type(row[k]) is not int or not 0<=row[k]<=MAX for k in metrics) or row['engagedSessions']>row['sessions'] or 0<row['sessions']<20 or 0<row['activeUsers']<20 or row['sessions']==0 and any(row[k] for k in metrics):return None
    return body
class CustomerGA4ExtendedRepository:
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database) is not str or not 1<=len(expected_database)<=63:raise ValueError('GA4 extended configuration')
        self._connections=connections;self._db=expected_database
    @contextmanager
    def _transaction(self):
        with closing(self._connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.ga4_ext_session',true),''),
                nullif(current_setting('smarton.ga4_ext_subject',true),''),
                rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if row!=(self._db,ROLE,ROLE,True,None,None,None,True,True):raise ValueError()
                yield db
    def ready(self):
        try:
            with self._transaction() as db:
                row=db.execute("""SELECT has_function_privilege(current_user,p.oid,'EXECUTE'),p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',
                 p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                 has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
                 FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(SIGNATURE,)).fetchone()
                if row!=(True,)*5:return False
                return db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                 WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>to_regprocedure(%s)::oid AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                 NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
                  AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT') OR has_any_column_privilege(current_user,c.oid,'INSERT')
                   OR has_any_column_privilege(current_user,c.oid,'UPDATE') OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
                   OR has_table_privilege(current_user,c.oid,'DELETE') OR has_table_privilege(current_user,c.oid,'TRUNCATE') OR has_table_privilege(current_user,c.oid,'TRIGGER')))""",(SIGNATURE,)).fetchone()==(True,True)
        except Exception:return False
    def latest(self,session_digest,kind):
        if kind not in CATALOG:return Response(404)
        if type(session_digest) is not bytes or len(session_digest)!=32:return Response(401)
        try:
            with self._transaction() as db:
                rows=db.execute('SELECT * FROM snapshot_v1.read_customer_ga4_report(%s,%s)',(session_digest,kind)).fetchall()
                if len(rows)!=1:raise ValueError()
                status,body=rows[0]
                if status==200:
                    projection=project_report(kind,body)
                    if projection is None:raise ValueError()
                    return Response(200,projection)
                if type(status) is not int or status not in (401,404) or body!={}:raise ValueError()
                return Response(status,{})
        except Exception:return Response(503)
