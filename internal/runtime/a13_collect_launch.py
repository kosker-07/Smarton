"""Explicit no-provider re-collection of one already committed private draft.

This entrypoint cannot claim a job, contact a provider, change the queue or
select a digest. The 021 writer derives exact committed lineage from the DB.
"""
import json,os,re,stat,time
from pathlib import Path
from internal.skills.role_execution import ExecutionKey,_key_ok
from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector

_ROOT=Path('/run/secrets')
_DRAFT=Path('/var/lib/smarton/private-drafts')
_FILES={'smarton-db-ca.pem','smarton-a13-projection-writer-dsn','smarton-a13-collection-plan.json'}
_DB=re.compile(r'[A-Za-z0-9_]{1,63}',re.ASCII)
_SAFE=re.compile(r'[A-Za-z0-9_-]{1,64}',re.ASCII)

def _fail():raise ValueError('A13 re-collection unavailable')
def _read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=65534 or stat.S_IMODE(st.st_mode)!=0o440 or not 0<st.st_size<=limit:_fail()
        data=os.read(fd,limit+1)
        if len(data)!=st.st_size:_fail()
        return data
    finally:os.close(fd)
def _unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):_fail()
    return result
def parse_plan(raw,now):
    if type(raw) is not bytes or not 0<len(raw)<=4096 or type(now) is not int:_fail()
    value=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda _:_fail())
    if type(value) is not dict or set(value)!={'database','tenant','subject','job','worker','generation','expiresAt'}:_fail()
    if type(value['database']) is not str or not _DB.fullmatch(value['database']):_fail()
    if not all(type(value[k]) is str and _SAFE.fullmatch(value[k]) for k in ('subject','job','worker')):_fail()
    if type(value['generation']) is not int or value['generation'] not in (1,2) or type(value['expiresAt']) is not int or not now<value['expiresAt']<=now+3600:_fail()
    key=ExecutionKey(value['tenant'],value['subject'],value['job'],value['worker'],value['generation'])
    if not _key_ok(key):_fail()
    return value['database'],key,value['expiresAt']

def dsn_config(value,database):
    if (type(value) is not dict or set(value)-{'host','port','dbname','user','password','sslmode','sslrootcert','connect_timeout'}
        or value.get('user')!='a13_projection_writer' or value.get('dbname')!=database or value.get('sslmode')!='verify-full'
        or value.get('sslrootcert')!='/run/secrets/smarton-db-ca.pem' or not value.get('password')
        or type(value.get('host')) is not str or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}',value['host'])
        or value.get('connect_timeout','3') not in ('2','3','4','5')
        or not re.fullmatch(r'[0-9]{1,5}',value.get('port','5432')) or not 1<=int(value.get('port','5432'))<=65535):
        _fail()
    return {**value,'connect_timeout':value.get('connect_timeout','3')}

def recollect_exact(collector,key):
    # Explicit one-shot only; the exact immutable DB-derived artifact digest
    # and its current lineage are checked within collector.collect().
    if type(collector) is not PrivateA13ProjectionCollector or not _key_ok(key):return False
    return collector.ready() is True and collector.collect(key) is True

def main():
    try:
        if os.environ.get('SMARTON_A13_RECOLLECT_ENABLE')!='authorized' or os.environ.get('SMARTON_A13_SOURCE_ENABLE')!='1' or any(k.startswith(('PG','SMARTON_DB_','SMARTON_VAULT','SMARTON_WORKER','SMARTON_PROVIDER','OPENAI_')) for k in os.environ):_fail()
        if {p.name for p in _ROOT.iterdir()}!=_FILES:_fail()
        raw=_read(_ROOT/'smarton-a13-collection-plan.json',4096);database,key,expires=parse_plan(raw,int(time.time()))
        import psycopg
        from psycopg.conninfo import conninfo_to_dict
        config=dsn_config(conninfo_to_dict(_read(_ROOT/'smarton-a13-projection-writer-dsn',4096).decode('utf-8')),database)
        collector=PrivateA13ProjectionCollector(lambda:psycopg.connect(**config,autocommit=False),expected_database=database,private_directory=_DRAFT,require_source_lineage=True)
        if _read(_ROOT/'smarton-a13-collection-plan.json',4096)!=raw or time.time()>=expires:_fail()
        if not recollect_exact(collector,key):_fail()
        print('A13 re-collection verified',flush=True);return 0
    except Exception:
        print('A13 re-collection HOLD',flush=True);return 78
if __name__=='__main__':raise SystemExit(main())
