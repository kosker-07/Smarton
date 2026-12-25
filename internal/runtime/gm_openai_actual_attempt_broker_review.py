"""Review-only isolated actual GM attempt claim. No transport or raw output."""
from hashlib import sha256
import hmac
from internal.runtime.gm_openai_payload_vault_review import ProtectedPayloadVault

def claim_attempt(db,*,binding,scope,tenant,subject,job,generation,broker_key_hex,expected):
    if db.autocommit or db.info.transaction_status.name!='IDLE':raise ValueError('attempt connection')
    key=bytes.fromhex(broker_key_hex)
    if len(key)!=32:raise ValueError('attempt authentication key')
    vault=ProtectedPayloadVault(binding['path'],binding['device'],binding['inode'],binding['uid'],scope)
    try:
        with db.transaction():
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            db.execute("SET LOCAL lock_timeout='3s'")
            db.execute("SET LOCAL statement_timeout='20s'")
            if db.execute("""SELECT session_user,current_user,coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),NOT(rolsuper OR rolbypassrls OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname=session_user""").fetchone()!=('gm_hold_writer','gm_hold_writer',True,True):
                raise ValueError('attempt login')
            if not any(a.keyword==b'sslmode' and a.val==b'verify-full' for a in db.pgconn.info):raise ValueError('attempt TLS')
            args=(tenant,subject,job,generation,scope)
            rows=db.execute('SELECT * FROM gm_openai_actual_attempt_v1.candidate(%s,%s,%s,%s,%s)',args).fetchall()
            if len(rows)!=1 or rows[0][0]!=expected:raise ValueError('attempt not current')
            digest,lease,attempt_id,request,authority,worker,skill,manifest,payload,device,inode,size,uid=rows[0]
            with vault.locked_receipt(payload) as actual:
                if actual!=(device,inode,size,uid):raise ValueError('attempt custody mismatch')
                tag=hmac.new(key,('gm-actual-attempt-claim-v1:'+scope+':'+digest).encode('ascii'),sha256).hexdigest()
                if db.execute('SELECT gm_openai_actual_attempt_v1.claim(%s,%s,%s,%s,%s,%s,%s)',args+(digest,tag)).fetchone()!=(True,):
                    raise ValueError('attempt not approved')
        return {'attempt_id':attempt_id,'lease_until':lease,'raw_to_worker':False,'provider_authorized':False}
    finally:vault.close()
