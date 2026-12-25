"""Review-only actual GM protected local synthetic wire. No real key or network."""
from hashlib import sha256
import hmac,http.client,ssl,time,os,socket,threading,secrets,stat
from internal.runtime.gm_openai_payload_vault_review import ProtectedPayloadVault
from internal.skills.openai_transport import json_body_length,verified_body

def launch_local(db,*,binding,scope,tenant,subject,job,generation,broker_key_hex,expected,wire_port,wire_ca,wire_ca_sha,response_fd):
    if db.autocommit or db.info.transaction_status.name!='IDLE':raise ValueError('launch connection')
    key=bytes.fromhex(broker_key_hex)
    if len(key)!=32 or type(wire_port) is not int or not 1024<=wire_port<=65535:raise ValueError('launch authentication key')
    if sha256(open(wire_ca,'rb').read()).hexdigest()!=wire_ca_sha:raise ValueError('launch local CA')
    vault=ProtectedPayloadVault(binding['path'],binding['device'],binding['inode'],binding['uid'],scope)
    args=(tenant,subject,job,generation,scope)
    nonce=secrets.token_bytes(32);nonce_sha=sha256(nonce).hexdigest()
    def guard():
        db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
        db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='20s'")
    try:
        with db.transaction():
            guard()
            if db.execute("""SELECT session_user,current_user,coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),NOT(rolsuper OR rolbypassrls OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname=session_user""").fetchone()!=('gm_hold_writer','gm_hold_writer',True,True):
                raise ValueError('launch login')
            if not any(a.keyword==b'sslmode' and a.val==b'verify-full' for a in db.pgconn.info):raise ValueError('launch TLS')
            rows=db.execute('SELECT * FROM gm_openai_actual_launch_v1.candidate(%s,%s,%s,%s,%s)',args).fetchall()
            if len(rows)!=1 or rows[0][0]!=expected:raise ValueError('launch not current')
            digest,lease,attempt,dispatch,payload,device,inode,size,uid=rows[0]
            with vault.locked_receipt(payload) as actual:
                if actual!=(device,inode,size,uid):raise ValueError('launch custody mismatch')
                tag=hmac.new(key,('gm-actual-launch-admit-v1:'+scope+':'+digest+':'+nonce_sha).encode('ascii'),sha256).hexdigest()
                if db.execute('SELECT gm_openai_actual_launch_v1.admit(%s,%s,%s,%s,%s,%s,%s,%s)',args+(digest,nonce_sha,tag)).fetchone()!=(True,):
                    raise ValueError('launch not approved')
        # No external host, proxy, production credential or retry. Admit has
        # committed before any network attempt; only this same DB backend may
        # now begin a wire under a fresh current-source lock.
        remaining=lease-time.time()
        if remaining<=3:raise ValueError('launch expired')
        conn=http.client.HTTPSConnection('127.0.0.1',wire_port,timeout=min(8,remaining-1),context=ssl.create_default_context(cafile=wire_ca))
        raw=None;sent=False;wire_error=None;phase='network'
        try:
            conn.connect()
            with vault.locked_payload(payload) as (actual,body):
                if actual!=(device,inode,size,uid):raise ValueError('launch custody mismatch')
                with db.transaction():
                    guard()
                    proof=hmac.new(key,('gm-actual-launch-wire-v1:'+scope+':'+digest+':'+nonce.hex()).encode('ascii'),sha256).hexdigest()
                    z=db.execute('SELECT * FROM gm_openai_actual_launch_v1.begin_wire(%s,%s,%s,%s,%s,%s,%s,%s)',args+(digest,nonce.hex(),proof)).fetchall()
                    if len(z)!=1 or z[0][:9]!=(digest,lease,attempt,dispatch,payload,device,inode,size,uid):raise ValueError('wire not current')
                    # Catch all network errors inside the transaction: one-shot
                    # wire marker commits even if reply is ambiguous. No retry.
                    try:
                        if lease-time.time()<=2:raise TimeoutError()
                        left=min(5,lease-time.time()-1);conn.sock.settimeout(left)
                        def abort():
                            try:conn.sock.shutdown(socket.SHUT_RDWR)
                            except OSError:pass
                        timer=threading.Timer(left,abort);timer.daemon=True;timer.start()
                        sent=True
                        conn.request('POST','/v1/responses',body=body,headers={'Content-Type':'application/json','Authorization':'Bearer fixture-gm-local-only','Accept':'application/json','Accept-Encoding':'identity'})
                        response=conn.getresponse()
                        if response.status!=200:raise ValueError()
                        declared=json_body_length(response,262144)
                        raw=verified_body(response.read(262145),declared,262144)
                        if lease-time.time()<=0:raise TimeoutError()
                        if os.write(response_fd,raw)!=len(raw):raise OSError()
                        os.fsync(response_fd)
                        phase='observation';st=os.fstat(response_fd)
                        if not stat.S_ISREG(st.st_mode) or (st.st_uid,stat.S_IMODE(st.st_mode),st.st_nlink,st.st_size)!=(0,0o600,1,len(raw)):raise ValueError()
                        rh=sha256(raw).hexdigest();identity=(st.st_dev,st.st_ino,st.st_size,st.st_uid)
                        observation=hmac.new(key,('gm-actual-response-observe-v1:'+scope+':'+digest+':'+rh+':'+':'.join(map(str,identity))).encode('ascii'),sha256).hexdigest()
                        if db.execute('SELECT gm_openai_actual_response_v1.observe(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',args+(digest,rh,*identity,observation)).fetchone()!=(True,):raise ValueError()
                    except Exception as e:raw=None;wire_error={'phase':phase,'error':type(e).__name__,'state':getattr(e,'sqlstate',None)}
                    finally:
                        if 'timer' in locals():timer.cancel()
            return {'attempt_id':attempt,'lease_until':lease,'raw_to_worker':False,'external_provider_calls':0,'wire_started':sent,'response_sha256':None if raw is None else sha256(raw).hexdigest(),'wire_error':wire_error}
        finally:conn.close()
    finally:vault.close()
