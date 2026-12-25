"""Review-only independent per-job A02 broker metadata startup. No send/key/receipt.
Distinct role and private in-memory challenge; exact root peer binding and local
PG16 fixture. Runtime callback remains ungranted in product schema.
"""
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import os,secrets,socket,stat,sys,time
from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_binding_valid,_parse,_wire
from internal.runtime.provider_broker_startup import CA,_PIN_SQL,_root_descriptor
from internal.runtime.provider_openai_broker_canonical_admission_review import setup_tx
from internal.runtime.attempt_worker_rpc import _IDENTITY_SQL,ROLE as CANONICAL_ROLE,DSN as CANONICAL_DSN
from internal.runtime.role_process_preflight import parse_dsn,verify_connection
from internal.skills.loader import _hex

ROLE='customer_strategy_stage_transport_broker'
DSN='smarton-customer-strategy-stage-transport-broker-dsn'
ROOT=Path('/run/secrets')
DATABASE='smarton_w07_service'
PURPOSE='managed-openai-a02-stage-broker-metadata-review-v1'
REQUEST='snapshot_v1.request_stage_a02_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)'
CONSUME='snapshot_v1.consume_stage_a02_broker(text,text,text,text,bigint,bigint,bytea)'
UNKNOWN='snapshot_v1.mark_stage_a02_broker_unknown(text,text,text,bigint,text)'
CONSUME_DIGEST='31705c2f9f5da2459c7dea5da977eeb42373b92e358f62a2257836b19303cc56'
PREREQ='snapshot_v1.stage_broker_prereqs()'
PREREQ_DIGEST='dbfe0f3e709f1d4049fc0c4dc63e0dbd08e2de46f16e6befe6a36e3fe5123a13'
META_PINS=(
 ('snapshot_v1.stage_broker_disable_lock()','c4ecd4daaecb0922f3216fc325570f0f1af9865586c880725bd942172d980795',True,'v',False),
 ('snapshot_v1.stage_broker_acl()','37b74e0b0c87811fd8891e964285d40a155fc2e042f5da20e86095bb8c48c69e',False,'s',False),
 ('snapshot_v1.stage_broker_metadata_authority(text,text,text,bigint)','949abc85e4e245bce538c1a3d32df2071db344cb2613b033d72fb695456179c2',False,'v',False),
 ('snapshot_v1.request_stage_a02_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','42b4e426a709dab81de1f0c82f1c5a3c67fa6d7029beb4101abe4a1a003088e6',True,'v',True),
 ('snapshot_v1.mark_stage_a02_broker_unknown(text,text,text,bigint,text)','3a0ddc8839de27713f27450c51cfcce59047751ce98bdc5f8a2e2e497e211d9b',True,'v',True),
 ('snapshot_v1.stage_broker_catalog_fingerprint()','3b05827ec5e14be2b796c1b31637fba13e03b3f2d2507f9f56c8fec409d1e65d',False,'s',False),
 (PREREQ,PREREQ_DIGEST,False,'s',False),
)
class Blocked(RuntimeError):pass
def need(ok):
    if not ok:raise Blocked('A02 stage broker metadata unavailable')

def plan(raw,b):
    v=_parse(raw,4096)
    need(set(v)=={'purpose','database','binding_sha256','plan_sha256','source_sha256'} and v['purpose']==PURPOSE and v['database']==DATABASE
         and v['binding_sha256']==sha256(_wire(asdict(b))).hexdigest() and _hex(v['plan_sha256']) and _hex(v['source_sha256']))
    return v['plan_sha256'],v['source_sha256']

def load_databases(uid):
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(d);need(st.st_uid==0 and not st.st_mode&0o022 and set(os.listdir(d))=={CA,DSN,CANONICAL_DSN})
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and 0<a.st_size<=limit)
                if name==CA:need(stat.S_IMODE(a.st_mode)==0o444)
                else:need(a.st_gid==uid and stat.S_IMODE(a.st_mode)==0o440)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode,b.st_nlink,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
                return raw
            finally:os.close(fd)
        read(CA,65536)
        a=parse_dsn(read(DSN,4096),ROLE,DATABASE);b=parse_dsn(read(CANONICAL_DSN,4096),CANONICAL_ROLE,DATABASE)
        need(all((v.get('host'),v.get('port'),v.get('dbname'))==('127.0.0.1','55432',DATABASE) for v in (a,b)) and a['password']!=b['password'])
        return a,b
    finally:os.close(d)

class StageBrokerReview:
    def __init__(self,meta,canonical,binding,plan_sha,source_sha,current):
        need(callable(meta) and callable(canonical) and callable(current) and _binding_valid(binding,time.time))
        self.meta=meta;self.canonical=canonical;self.b=binding;self.plan=plan_sha;self.source=source_sha;self.current=current;self.used=False
    def active(self):need(self.current() and _binding_valid(self.b,time.time))
    def canonical_preflight(self,db):
        need(db.execute(_IDENTITY_SQL).fetchone()==(DATABASE,CANONICAL_ROLE,CANONICAL_ROLE,'read committed','off',True,None,None,True,True,True,True,True,'0','0'))
        need(db.execute(_PIN_SQL,(True,CONSUME)).fetchone()==(CONSUME_DIGEST,True,'v','snapshot_owner',True,True,True))
        need(db.execute(_PIN_SQL,(False,PREREQ)).fetchone()==(PREREQ_DIGEST,False,'s','snapshot_owner',True,False,True))
    def metadata_preflight(self,db):
        for sig,digest,sec,vol,grant in META_PINS:
            need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(digest,sec,vol,'snapshot_owner',True,grant,True))
    def verify_meta(self,db):
        verify_connection(db,ROLE,DATABASE,{ROLE:{'tablePrivilegeException':False,'functions':(REQUEST,UNKNOWN),'zeroParameterLogging':True}})
    def run_once(self):
        if self.used:return False
        self.used=True;b=self.b;step='active'
        try:
            self.active();step='private_acl'
            with closing(self.canonical()) as db:
                with db.transaction():setup_tx(db);self.canonical_preflight(db)
            self.active();challenge=secrets.token_bytes(32);digest=sha256(challenge).hexdigest()
            step='metadata_request'
            with closing(self.meta()) as db:
                self.verify_meta(db)
                with db.transaction():
                    setup_tx(db);self.metadata_preflight(db);self.active()
                    args=(b.tenant,b.subject,b.job_id,b.launch_epoch,b.launch_sha256,self.plan,self.source,b.request_sha256,b.payload_sha256,digest,b.expires_at)
                    q="SELECT snapshot_v1.request_stage_a02_broker(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))"
                    need(db.execute(q,args).fetchone()==(True,))
                    need(db.execute(q,args).fetchone()==(False,))
            self.active();step='canonical_consume'
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self.canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    c="SELECT snapshot_v1.consume_stage_a02_broker(%s,%s,%s,%s,%s,%s,%s)"
                    args=(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,b.launch_epoch,challenge)
                    need(db.execute(c,args[:-1]+(bytes([challenge[0]^1])+challenge[1:],)).fetchone()==(False,))
                    need(db.execute(c,args[:3]+('wrong-worker',)+args[4:]).fetchone()==(False,))
                    need(db.execute(c,args[:5]+(b.launch_epoch+1,challenge)).fetchone()==(False,))
                    self.active();need(db.execute(c,args).fetchone()==(True,))
                    need(db.execute(c,args).fetchone()==(False,))
            step='canonical_replay'
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self.canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    need(db.execute(c,args).fetchone()==(False,))
            # Metadata terminal only. Canonical attempt remains PRESEND+HELD.
            step='metadata_unknown';challenge=None;args=None
            with closing(self.meta()) as db:
                self.verify_meta(db)
                with db.transaction():
                    setup_tx(db);self.metadata_preflight(db)
                    q="SELECT snapshot_v1.mark_stage_a02_broker_unknown(%s,%s,%s,%s,%s)"
                    need(db.execute(q,(b.tenant,b.subject,b.job_id,b.launch_epoch,'0'*64)).fetchone()==(False,))
                    need(db.execute(q,(b.tenant,b.subject,b.job_id,b.launch_epoch,digest)).fetchone()==(True,))
                    need(db.execute(q,(b.tenant,b.subject,b.job_id,b.launch_epoch,digest)).fetchone()==(False,))
            return True
        except Exception as exc:
            print('REVIEW_BLOCKED '+step+' '+type(exc).__name__,flush=True);return False

def startup(binding_fd,peer,plan_fd):
    need(os.geteuid()!=0 and os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE')=='disposable_openai_a02_stage_broker_review')
    need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    b=_load_binding(binding_fd,time.time);need(b is not None)
    current=lambda:_peer(peer,b,'broker',time.time);need(current())
    plan_sha,source_sha=plan(_root_descriptor(plan_fd),b)
    a,c=load_databases(b.broker_uid);need(current())
    import psycopg
    return StageBrokerReview(lambda:psycopg.connect(**a,autocommit=False),lambda:psycopg.connect(**c,autocommit=False),b,plan_sha,source_sha,current).run_once()

def main():
    try:
        need(len(sys.argv)==1)
        with socket.socket(fileno=4) as peer:
            if startup(3,peer,5):
                print('OpenAI A02 stage broker: HOLD (metadata consumed; no wire)',flush=True);return 78
    except Exception:pass
    print('OpenAI A02 stage broker: HOLD (metadata unavailable)',flush=True);return 78
if __name__=='__main__':sys.exit(main())
