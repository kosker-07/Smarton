"""Review-only exact one-shot managed strategy start or dispatch round.

Separate kernel process and login for each duty. This entry invokes only the
reviewed customer-request queue authority, never a provider, vault or worker.
"""
from contextlib import closing
from hashlib import sha256
import fcntl,json,os,re,resource,stat,sys,time
from internal.runtime.customer_strategy_dispatch import CustomerStrategyDispatch,CustomerStrategyStart
GATE='SMARTON_CUSTOMER_STRATEGY_OPERATOR_ENABLE'
HOST='smarton-customer-db.railway.internal'
DB='smarton'
ROLES={'start':'customer_strategy_starter','round':'customer_strategy_dispatcher'}
OUTCOMES=frozenset(('STARTED','ALREADY','REFUSED','UNCLEAR','NONE','CLOSED','EXPIRED','RIGHT_ENDED','STAGE_FAILED','WAITING','READY','WORKING','UNKNOWN'))
HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)
REQ=re.compile(r'[a-f0-9]{48}',re.ASCII)

def need(ok):
    if not ok:raise ValueError('strategy operator unavailable')
def unique(pairs):
    d=dict(pairs);need(len(d)==len(pairs));return d

def read_fd(fd,maximum,modes):
    need((fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_RDONLY)
    a=os.fstat(fd)
    shape=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and stat.S_IMODE(a.st_mode) in modes and 0<a.st_size<=maximum)
    value=os.pread(fd,maximum+1,0)
    need(len(value)==a.st_size and shape(os.fstat(fd))==shape(a))
    return value,(a.st_dev,a.st_ino)

def plan(raw,clock=time.time):
    x=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:need(False))
    need(type(x) is dict and x.get('mode') in ROLES)
    fields={'purpose','mode','subject','uid','gid','expires_at','db_ca_sha256','client_cert_sha256'}|({'request_key','minutes'} if x['mode']=='start' else {'tenant'})
    need(set(x)==fields and x['purpose']=='customer-strategy-operator-once-v1')
    label=lambda s:type(s) is str and 1<=len(s.encode('utf-8'))<=256 and s.strip()==s and not any(ord(c)<32 or 127<=ord(c)<=159 for c in s)
    need((x['mode']=='start' or label(x['tenant'])) and label(x['subject']) and type(x['uid']) is int and type(x['gid']) is int and min(x['uid'],x['gid'])>0)
    need(type(x['expires_at']) is int and clock()<x['expires_at']<=clock()+300)
    need(all(type(x[k]) is str and HEX.fullmatch(x[k]) for k in ('db_ca_sha256','client_cert_sha256')))
    if x['mode']=='start':need(type(x['request_key']) is str and REQ.fullmatch(x['request_key']) and (x['minutes'] is None or type(x['minutes']) is int and 6<=x['minutes']<=240))
    return x

def perform(p,factory,clock=time.time,*,expected_database=DB):
    # Only the plan's one independently provisioned role. SQL rechecks the
    # approved owner run policy/current customer request and retained state.
    need(clock()<p['expires_at'])
    if p['mode']=='start':
        # Tenant is derived solely from the independently enrolled canonical
        # START principal. No caller or plan tenant can override that binding.
        start=CustomerStrategyStart(factory,expected_database=expected_database,subject=p['subject'])
        need(start.ready() and clock()<p['expires_at'])
        outcome=start.start(p['request_key'],p['minutes'])
    else:
        dispatch=CustomerStrategyDispatch(factory,expected_database=expected_database,tenant=p['tenant'],subject=p['subject'])
        need(dispatch.ready() and clock()<p['expires_at'])
        outcome,_=dispatch.round()
    need(outcome in OUTCOMES)
    return outcome

def run_once():
    need(sys.argv[1:]==[] and os.environ.get(GATE)=='approved_once')
    need(not any(k.startswith(('PG','OPENAI','DEEPSEEK','HIGGSFIELD','LD_','SSL_','PYTHON')) or k.lower().endswith('_proxy') or k.startswith('SMARTON_') and k!=GATE for k in os.environ))
    need(os.getuid()==os.geteuid()!=0 and os.getgid()==os.getegid()!=0 and not os.getgroups())
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    pr,pi=read_fd(3,8192,{0o400});p=plan(pr);need((os.geteuid(),os.getegid())==(p['uid'],p['gid']))
    dr,di=read_fd(4,4096,{0o400});ca,ci=read_fd(5,65536,{0o440,0o444})
    cert,xi=read_fd(6,65536,{0o440,0o444});_,ki=read_fd(7,65536,{0o400,0o440})
    need(len({pi,di,ci,xi,ki})==5 and sha256(ca).hexdigest()==p['db_ca_sha256'])
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    c=x509.load_pem_x509_certificate(cert);name=c.subject.get_attributes_for_oid(NameOID.COMMON_NAME);role=ROLES[p['mode']]
    need(len(c.subject)==1 and len(name)==1 and name[0].value==role and not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and set(c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)=={ExtendedKeyUsageOID.CLIENT_AUTH} and sha256(c.public_bytes(Encoding.DER)).hexdigest()==p['client_cert_sha256'])
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    d=conninfo_to_dict(dr.decode('utf-8'))
    need(set(d)=={'host','port','dbname','user','password','sslmode','sslrootcert','sslcert','sslkey','connect_timeout'})
    need((d['host'],d['port'],d['dbname'],d['user'],d['sslmode'],d['sslrootcert'],d['sslcert'],d['sslkey'])==(HOST,'5432',DB,role,'verify-full','/proc/self/fd/5','/proc/self/fd/6','/proc/self/fd/7') and d['connect_timeout'] in ('2','3','4','5') and 32<=len(d['password'])<=256)
    def factory():
        need(time.time()<p['expires_at']);db=psycopg.connect(**d,autocommit=True)
        try:
            actual=db.execute("SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()").fetchone()
            need(actual in ((DB,role,role,True,'CN='+role,c.serial_number),(DB,role,role,True,'/CN='+role,c.serial_number)))
            db.autocommit=False;return db
        except BaseException:db.close();raise
    return perform(p,factory)

def main():
    try:outcome=run_once()
    except Exception:outcome='HOLD'
    # The subject, request ID, credential and raw exception never appear.
    print('customer strategy operator: '+outcome,flush=True)
    return 78 if outcome in ('HOLD','UNCLEAR','UNKNOWN') else 0
if __name__=='__main__':raise SystemExit(main())
