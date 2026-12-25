"""Review-only protected GM response finalizer. No provider or queue release."""
from hashlib import sha256
import hmac,os,stat,time

def _identity(fd,digest,expected):
    st=os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev,st.st_ino,st.st_size,st.st_uid)!=expected or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or not 0<st.st_size<=262144:raise ValueError('response custody')
    raw=os.pread(fd,262145,0);after=os.fstat(fd)
    if len(raw)!=st.st_size or sha256(raw).hexdigest()!=digest or (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError('response custody changed')

def finalize(db,*,scope,tenant,subject,job,generation,broker_key_hex,expected,raw_fd,normalized_fd):
    if db.autocommit or db.info.transaction_status.name!='IDLE':raise ValueError('response connection')
    key=bytes.fromhex(broker_key_hex)
    if len(key)!=32:raise ValueError('response authentication key')
    args=(tenant,subject,job,generation,scope,expected)
    with db.transaction():
        db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='20s'")
        if db.execute("""SELECT session_user,current_user,coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),NOT(rolsuper OR rolbypassrls OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname=session_user""").fetchone()!=('gm_hold_writer','gm_hold_writer',True,True):
            raise ValueError('response login')
        if not any(a.keyword==b'sslmode' and a.val==b'verify-full' for a in db.pgconn.info):raise ValueError('response TLS')
        rows=db.execute('SELECT * FROM gm_openai_actual_response_v1.finalize_metadata(%s,%s,%s,%s,%s,%s)',args).fetchall()
        if len(rows)!=1:raise ValueError('response not current')
        r=rows[0];_identity(raw_fd,r[0],tuple(r[1:5]));_identity(normalized_fd,r[5],tuple(r[6:10]))
        proof=hmac.new(key,('gm-actual-response-finalize-v1:'+scope+':'+expected).encode('ascii'),sha256).hexdigest()
        if db.execute('SELECT gm_openai_actual_response_v1.finalize(%s,%s,%s,%s,%s,%s,%s)',args+(proof,)).fetchone()!=(True,):raise ValueError('response not approved')
        _identity(raw_fd,r[0],tuple(r[1:5]));_identity(normalized_fd,r[5],tuple(r[6:10]))
        if time.time()>=r[10]:raise ValueError('response expired')
    return {'normalized_sha256':r[5],'lease_until':r[10],'terminal_state':'REVIEW_PENDING','raw_to_worker':False,'execution_authorized':False}
