"""Isolated broker claim-only proposal; no payload output or provider route."""
from hashlib import sha256
import hmac
from internal.runtime.gm_openai_payload_vault_review import ProtectedPayloadVault

def claim_only(db,*,binding,scope,tenant,subject,job,generation,broker_key_hex):
    """Trusted owner process with already-issued scoped TLS hold-writer login.
    SQL locks exact approved current hold; file checked within same XID.
    Any failure rolls back. No worker or transport payload is returned.
    """
    if db.autocommit or db.info.transaction_status.name!='IDLE':raise ValueError('claim connection')
    key=bytes.fromhex(broker_key_hex)
    if len(key)!=32:raise ValueError('claim authentication key')
    vault=ProtectedPayloadVault(binding['path'],binding['device'],binding['inode'],binding['uid'],scope)
    try:
        with db.transaction():
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            db.execute("SET LOCAL lock_timeout='3s'")
            db.execute("SET LOCAL statement_timeout='20s'")
            if db.execute("""SELECT session_user,current_user,coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),NOT(rolsuper OR rolbypassrls OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname=session_user""").fetchone()!=('gm_hold_writer','gm_hold_writer',True,True):
                raise ValueError('claim login')
            if not any(a.keyword==b'sslmode' and a.val==b'verify-full' for a in db.pgconn.info):raise ValueError('claim TLS')
            rows=db.execute('SELECT * FROM gm_openai_claim_only_v1.open_claim(%s,%s,%s,%s,%s)',(tenant,subject,job,generation,scope)).fetchall()
            if len(rows)!=1:raise ValueError('claim not approved')
            challenge,digest,device,inode,size,uid,lease=rows[0]
            with vault.locked_receipt(digest) as actual:
                if actual!=(device,inode,size,uid):raise ValueError('claim custody mismatch')
                tag=hmac.new(key,'|'.join(map(str,(scope,challenge,digest,*actual))).encode('ascii'),sha256).hexdigest()
                result=db.execute('SELECT gm_openai_claim_only_v1.finish_claim(%s,%s,%s,%s,%s,%s,%s,%s)',(scope,challenge,digest,*actual,tag)).fetchone()
                if result!=(generation,):raise ValueError('claim not admitted')
                if db.execute('SELECT gm_openai_phase_review_v1.held_source_current(%s,%s,%s,%s,%s,%s)',(tenant,subject,job,generation,scope,'RUNNING')).fetchone()!=(True,):raise ValueError('claim phase changed')
        return {'canonical_generation':generation,'lease_until':lease,'raw_to_worker':False,'provider_authorized':False}
    finally:vault.close()
