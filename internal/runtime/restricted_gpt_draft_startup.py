"""Default-off one-shot broker-side restricted GPT startup diagnosis.

This executable deliberately never opens a model socket, loads vault keys,
claims work, makes a reservation, audits PRESEND or supplies a dispatch permit.
The actual managed A13 authority currently only permits reviewed DeepSeek
metadata; it must never be relabeled GPT or sent by a legacy worker.
"""
from contextlib import closing
from hashlib import sha256
import fcntl
import json
import os
import re
import resource
import stat
import sys
import time

ENABLE='SMARTON_RESTRICTED_GPT_PREFLIGHT'
PLAN_FD,DSN_FD,CA_FD=3,4,5
ROLE='role_attempt_runtime'
SIG='snapshot_v1.inspect_restricted_gpt_a13(text,text,text,text,text,bigint,text,text,text,text,text,bigint,text,text,text,bigint,text)'
PIN='fc3e127d6aadc799a42c1633aad1f781a6478c5115af3829ceffd162d84256e0'
CAP=100_000_000 # USD100 in microdollars; not an authorization to spend.
CODES=frozenset({'HOLD_SCOPE','HOLD_CATALOG','HOLD_UNBOUND_CUSTOMER_REQUEST',
    'HOLD_CURRENT_AUTHORITY','HOLD_BUDGET','HOLD_GPT_PROVIDER_REQUIRED',
    'HOLD_BROKER_EXECUTION_UNREVIEWED'})
FIELDS=('tenant','subject','request_key','job','actor','generation','plan_sha256',
        'request_sha256','payload_sha256','source_receipt_sha256','scope_id',
        'scope_generation','job_sha256','configuration_sha256','credential_ref',
        'cap_microusd','wanted_model')
META={'purpose','database','host','port','broker_uid','broker_gid','expires_at','ca_sha256'}
_HEX=re.compile('[a-f0-9]{64}',re.ASCII)
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_HOST=re.compile('[A-Za-z0-9][A-Za-z0-9.-]{0,252}',re.ASCII)
_DB=re.compile('[A-Za-z0-9_]{1,63}',re.ASCII)
_MODEL=re.compile('gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}',re.ASCII)
_REF=re.compile('(?:ref-[A-Za-z0-9_-]{1,90}|deepseek-ref-[a-f0-9]{32})',re.ASCII)

def need(condition):
    if not condition:raise ValueError('restricted GPT startup unavailable')

def pairs(items):
    d=dict(items);need(len(d)==len(items));return d

def immutable_root_fd(fd,limit,modes):
    need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd)
    identity=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1
         and stat.S_IMODE(a.st_mode) in modes and 0<a.st_size<=limit)
    raw=os.pread(fd,limit+1,0)
    need(len(raw)==a.st_size and identity(os.fstat(fd))==identity(a))
    return raw,(a.st_dev,a.st_ino)

def parse_plan(raw):
    d=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
    need(type(d)is dict and set(d)==set(FIELDS)|META and d['purpose']=='restricted-gpt-mvp-a13-diagnosis-v1')
    matches=lambda k,p:type(d[k])is str and bool(p.fullmatch(d[k]))
    number=lambda k,lo,hi:type(d[k])is int and lo<=d[k]<=hi
    need(type(d['tenant'])is str and 1<=len(d['tenant'].encode('utf-8'))<=256 and d['tenant'].strip()==d['tenant'] and not any(ord(c)<32 for c in d['tenant']))
    need(all(matches(x,_ID) for x in ('subject','actor','job','scope_id')) and d['subject']!=d['actor'])
    need(matches('request_key',re.compile('[a-f0-9]{48}',re.ASCII)) and len(d['job'])<=64)
    need(all(matches(x,_HEX) for x in ('plan_sha256','request_sha256','payload_sha256','source_receipt_sha256','job_sha256','configuration_sha256','ca_sha256')))
    need(matches('database',_DB) and matches('host',_HOST) and '..' not in d['host'])
    need(matches('credential_ref',_REF) and matches('wanted_model',_MODEL) and not d['wanted_model'].startswith('gpt-fixture'))
    need(number('generation',1,2) and number('scope_generation',1,2**53-1) and number('cap_microusd',1,CAP))
    need(number('port',1,65535) and number('broker_uid',1,2**31-1) and number('broker_gid',1,2**31-1))
    need(number('expires_at',int(time.time())+1,int(time.time())+600))
    return d

def dsn_parameters(raw,p):
    from psycopg.conninfo import conninfo_to_dict
    d=conninfo_to_dict(raw.decode('utf-8'))
    need(set(d)=={'host','port','dbname','user','password','sslmode','sslrootcert','connect_timeout'})
    need((d['host'],d['port'],d['dbname'],d['user'])==(p['host'],str(p['port']),p['database'],ROLE))
    need(d['sslmode']=='verify-full' and d['sslrootcert']=='/proc/self/fd/5' and d['connect_timeout'] in ('2','3','4','5'))
    need(type(d['password'])is str and 32<=len(d['password'])<=1024 and chr(0) not in d['password'])
    return d

def inspect(db,p):
    need(db.autocommit is False and db.info.transaction_status.name=='IDLE' and time.time()<p['expires_at'])
    with db.transaction():
        db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
        db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
        identity=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
          nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.attempt_worker',true),''),
          rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
          NOT EXISTS(SELECT 1 FROM pg_auth_members a WHERE a.member=r.oid OR a.roleid=r.oid),
          EXISTS(SELECT 1 FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl)
          FROM pg_roles r WHERE rolname=current_user""").fetchone()
        need(identity==(p['database'],ROLE,ROLE,True,None,None,True,True,True))
        acl=db.execute("""SELECT pg_get_userbyid(x.proowner)='snapshot_owner',x.prosecdef,x.provolatile='v',
          cardinality(x.proconfig)=1 AND replace(x.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
          encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=%s,
          has_function_privilege(current_user,x.oid,'EXECUTE'),
          NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a
           WHERE a.grantee<>x.proowner AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname=current_user)
                     AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
          FROM pg_proc x WHERE x.oid=to_regprocedure(%s)""",(PIN,SIG)).fetchone()
        if acl!=(True,True,True,True,True,True,True):return 'HOLD_CATALOG'
        need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(p['tenant'],p['actor'])).fetchone()==(p['tenant'],p['actor']))
        row=db.execute("SELECT "+SIG.split('(')[0]+"("+','.join(['%s']*len(FIELDS))+")",tuple(p[x] for x in FIELDS)).fetchone()
        need(type(row)is tuple and len(row)==1 and row[0] in CODES and time.time()<p['expires_at'])
        return row[0]

class StartupHold(RuntimeError):
    def __init__(self,code):self.code=code

def checked(code,operation):
    try:return operation()
    except Exception:raise StartupHold(code) from None

def run_once():
    need(sys.argv[1:]==[] and os.environ.get(ENABLE)=='authorized_metadata_only')
    need(not any(k.startswith(('PG','OPENAI','DEEPSEEK','HIGGSFIELD','NVIDIA','LD_','SSL_','PYTHON')) or k.lower().endswith('_proxy') or (k.startswith('SMARTON_') and k!=ENABLE) for k in os.environ))
    need(os.getuid()==os.geteuid()!=0 and os.getgid()==os.getegid()!=0 and not os.getgroups())
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    pr,pi=checked('HOLD_STARTUP_DESCRIPTOR',lambda:immutable_root_fd(PLAN_FD,8192,{0o400}))
    p=checked('HOLD_STARTUP_PLAN',lambda:parse_plan(pr))
    checked('HOLD_STARTUP_IDENTITY',lambda:need((os.geteuid(),os.getegid())==(p['broker_uid'],p['broker_gid'])))
    dr,di=checked('HOLD_STARTUP_DESCRIPTOR',lambda:immutable_root_fd(DSN_FD,4096,{0o400}))
    ca,ci=checked('HOLD_STARTUP_DESCRIPTOR',lambda:immutable_root_fd(CA_FD,65536,{0o444}))
    checked('HOLD_STARTUP_DESCRIPTOR',lambda:need(len({pi,di,ci})==3 and sha256(ca).hexdigest()==p['ca_sha256']))
    params=checked('HOLD_STARTUP_DSN',lambda:dsn_parameters(dr,p))
    del dr,ca
    import psycopg
    db=checked('HOLD_STARTUP_CONNECTION',lambda:psycopg.connect(**params,autocommit=False))
    with closing(db):return checked('HOLD_STARTUP_QUERY',lambda:inspect(db,p))

def main():
    # Every verdict is HOLD, including an independently current matching plan.
    # Fixed enum only; do not print a tenant, job, credential ref, DSN or exception.
    try:code=run_once()
    except StartupHold as exc:code=exc.code
    except Exception:code='HOLD_STARTUP'
    print('restricted GPT: '+code,flush=True)
    return 78

if __name__=='__main__':raise SystemExit(main())
