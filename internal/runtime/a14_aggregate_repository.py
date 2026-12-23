"""Restricted approved aggregate materialization. No transport or model callback."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import date
from hashlib import sha256
import json
import re

ROLE='a14_aggregate_reader'
SIGNATURE='snapshot_v1.a14_aggregate_read(text,text,text,text)'
HASH=re.compile(r'[a-f0-9]{64}')
FIELDS=frozenset(('schemaVersion','kind','metric','total','propertyLocalDate','observedAtEpoch',
                  'sourceReceiptSHA256','sourceArtifactSHA256','independentVerdictSHA256','verifiedTestSHA256'))

@dataclass(frozen=True)
class DerivedAggregate:
    digest: str
    content: bytes

def checked(digest,content):
    if type(digest) is not str or not HASH.fullmatch(digest) or type(content) is not bytes or not 1<=len(content)<=2048 or sha256(content).hexdigest()!=digest:
        return None
    try:
        def pairs(items):
            result={}
            for k,v in items:
                if k in result:raise ValueError('duplicate')
                result[k]=v
            return result
        p=json.loads(content.decode('utf-8'),object_pairs_hook=pairs)
        if type(p) is not dict or set(p)!=FIELDS or type(p['schemaVersion']) is not int or p['schemaVersion']!=1 or p['kind']!='A13_validated_aggregates' or p['metric']!='sessions':return None
        if type(p['total']) is not int or not 0<=p['total']<=9007199254740991 or type(p['observedAtEpoch']) is not int or not 1<=p['observedAtEpoch']<=253402300799:return None
        if date.fromisoformat(p['propertyLocalDate']).isoformat()!=p['propertyLocalDate']:return None
        hashes=[p[k] for k in FIELDS if k.endswith('SHA256')]
        if any(type(x)is not str or not HASH.fullmatch(x) for x in hashes) or digest in hashes or len(set(hashes))!=len(hashes):return None
    except (UnicodeError,ValueError,TypeError,KeyError):return None
    return DerivedAggregate(digest,content)

class A14AggregateRepository:
    def __init__(self,connections,*,expected_database):
        if not callable(connections) or type(expected_database)is not str or not 1<=len(expected_database)<=63:raise ValueError('aggregate reader configuration')
        self.connections=connections;self.database=expected_database
    @contextmanager
    def _transaction(self):
        with closing(self.connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                 nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.aggregate_subject',true),''),
                 rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                 FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if row!=(self.database,ROLE,ROLE,True,None,None,True,True):raise ValueError()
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
    def read(self,tenant,subject,target,worker):
        """Only trusted worker plan; caller must not accept customer-provided values."""
        if any(type(x)is not str or not 1<=len(x)<=96 for x in (tenant,subject,target,worker)):return None
        if not self.ready():return None
        try:
            with self._transaction() as db:
                rows=db.execute('SELECT * FROM snapshot_v1.a14_aggregate_read(%s,%s,%s,%s)',(tenant,subject,target,worker)).fetchall()
                if len(rows)!=1:return None
                digest,content=rows[0]
                return checked(digest,bytes(content)) if isinstance(content,(bytes,memoryview)) else None
        except Exception:return None
