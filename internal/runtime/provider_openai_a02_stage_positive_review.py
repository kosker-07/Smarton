"""Review-only A02 private broker actual loopback; separate from A01.
No production endpoint, no live keys, no worker payload/DSN. One-shot state,
explicit owner enable and committed admission precede any synthetic network byte.
"""
from contextlib import closing
from dataclasses import asdict
from base64 import b64decode
from hashlib import sha256
from pathlib import Path
import http.client,os,secrets,socket,stat,sys,time
from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_binding_valid,_parse,_wire
from internal.runtime.provider_broker_startup import CA,_PIN_SQL,_root_descriptor
from internal.runtime.provider_openai_a02_stage_broker_review import (
 StageBrokerReview,Blocked,need,ROLE,DSN,ROOT,DATABASE,REQUEST,UNKNOWN,META_PINS,PREREQ,setup_tx,CANONICAL_ROLE,CANONICAL_DSN
)
from internal.runtime.attempt_worker_rpc import _IDENTITY_SQL
from internal.runtime.role_process_preflight import parse_dsn
from internal.skills.loader import _hex
from internal.runtime.provider_openai_loopback_review_wire import OpenAILoopbackReviewWire,redacted_correlation
from internal.vault.customer_keys import VaultCipher,EncryptedSecret
from internal.skills.openai_transport import DispatchPermit,_payload
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a02_response
from internal.runtime.provider_openai_a02_positive_packet_review import BUNDLE_FILE,MAX_BUNDLE,reconstruct,write_handoff
PURPOSE='managed-openai-a02-stage-broker-positive-review-v1'
WIRE_FILE='smarton-disposable-openai-loopback-wire'
META_PIN='e62904bd45920427a2855140daa1ddf68de9781f26fe6373f4365cb55e0310fe'
WIRE_PIN='0290e2f9030595648f4e2aa8f3a78d5b4aa1556cae92d234fe2b1d89d291c66d'
RESPONSE_PIN='4ddec9a31d7da2760c30e67c0fb42d554307a24efac67400147946d8822411b9'
A01_RESPONSE_PIN='0c07cf9aa5e217253769a8948ea3995f6d681cb798bf163b06b17720c559d70c'
ARGS='(text,text,text,text,bigint,bigint,bytea,text,text,text)'
PINS=(
 ('snapshot_v1.stage_a02_arm_dispatch'+ARGS,'dc16946583149268e0e3bd40978c917bc42c6052bfb05822cddc041c3f174f95',True,'v',True),
 ('snapshot_v1.stage_a02_admit_wire'+ARGS,'1cc3c6e3a0a6d72802905f59826d0af97022e7cd7c1d52e256db6a28f59638cc',True,'v',True),
 ('snapshot_v1.stage_a02_committed_wire_current'+ARGS,'b51a1e0a59677434a75237213491bf8eb2ef11c256d0cfcda5102d064c070a81',True,'v',True),
 ('snapshot_v1.stage_a02_finish_wire_unknown'+ARGS,'39c02b6095bd9f2c4dec1138040e7e9ebb1078ca7de068df9948232ed8d595ed',True,'v',True),
 ('snapshot_v1.broker_observe_openai_a02_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','ec4ac037c68aaf1327df9e25141dcf11e079e1c06bee2654e444b1cbace21c2f',True,'v',True),
 ('snapshot_v1.stage_a02_wire_prereqs()',WIRE_PIN,False,'s',False),
 ('snapshot_v1.managed_a02_response_prereqs()',RESPONSE_PIN,False,'s',False),
 ('snapshot_v1.managed_a01_response_prereqs()',A01_RESPONSE_PIN,False,'s',False),
 ('snapshot_v1.manifest_transport_catalog()','bf02b0164a599da351f4b7eb29aafdd5ec3d9f89a7738ae8fe4a86f499cad349',False,'s',False),
 ('snapshot_v1.manifest_a02_runtime_pins()','88950566e1b2866aa2efbdd240a8c7f5ec6fd1aa68e5bd6ce9f3688e5283debe',False,'s',False),
 ('snapshot_v1.broker_metadata_prerequisites()','f5c5681a7471c265a708e8905b45ff3ca5b859c21366a39288386a2bf4f880c7',False,'s',False),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','30794ce272db3c6c97e7608a34836dae4771ca94de1818a5cf6b1b6c06f0fd10',True,'v',True),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','43d0033b05630d536debb160067383ceccada9df62b983619f454b65cbb90fe8',True,'v',True),
 ('snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text)','08af963a9571295bc7116813619c8d5d4fb8b861390b6ef06e711fb02d769d0f',True,'v',True),
 (PREREQ,META_PIN,False,'s',False),
)
def plan(raw,b):
    v=_parse(raw,4096)
    need(set(v)=={'purpose','database','binding_sha256','plan_sha256','source_sha256'} and v['purpose']==PURPOSE and v['database']==DATABASE
         and v['binding_sha256']==sha256(_wire(asdict(b))).hexdigest() and _hex(v['plan_sha256']) and _hex(v['source_sha256']))
    return v['plan_sha256'],v['source_sha256']
def load_databases(uid):
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(d);need(st.st_uid==0 and not st.st_mode&0o022 and set(os.listdir(d))=={CA,DSN,CANONICAL_DSN,WIRE_FILE,BUNDLE_FILE})
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and 0<a.st_size<=limit)
                if name==CA:need(stat.S_IMODE(a.st_mode)==0o444)
                else:need(a.st_gid==uid and stat.S_IMODE(a.st_mode)==0o440)
                raw=os.pread(fd,limit+1,0);z=os.fstat(fd)
                need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_mtime_ns,a.st_ctime_ns,a.st_size,a.st_mode,a.st_uid,a.st_gid,a.st_nlink)==(z.st_dev,z.st_ino,z.st_mtime_ns,z.st_ctime_ns,z.st_size,z.st_mode,z.st_uid,z.st_gid,z.st_nlink))
                return raw
            finally:os.close(fd)
        read(CA,65536)
        a=parse_dsn(read(DSN,4096),ROLE,DATABASE);b=parse_dsn(read(CANONICAL_DSN,4096),CANONICAL_ROLE,DATABASE)
        need(all((v.get('host'),v.get('port'),v.get('dbname'))==('127.0.0.1','55432',DATABASE) for v in (a,b)) and a['password']!=b['password'])
        return a,b,read(WIRE_FILE,384000),read(BUNDLE_FILE,MAX_BUNDLE)
    finally:os.close(d)
class StageA02PositiveBroker(StageBrokerReview):
    def __init__(self,meta,canonical,binding,plan_sha,source_sha,current,wire,body,policy,req):
        super().__init__(meta,canonical,binding,plan_sha,source_sha,current)
        self.wire=wire;self.body=body;self.policy=policy;self.req=req;self.clock=time.time
    def canonical_preflight(self,db):
        need(db.execute(_IDENTITY_SQL).fetchone()==(DATABASE,CANONICAL_ROLE,CANONICAL_ROLE,'read committed','off',True,None,None,True,True,True,True,True,'0','0'))
        for sig,digest,sec,vol,grant in PINS:
            need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(digest,sec,vol,'snapshot_owner',True,grant,True))
        need(db.execute("SELECT NOT has_function_privilege(session_user,'snapshot_v1.consume_stage_a02_broker(text,text,text,text,bigint,bigint,bytea)','EXECUTE')").fetchone()==(True,))
    def metadata_preflight(self,db):
        for sig,digest,sec,vol,grant in META_PINS:
            need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(META_PIN if sig==PREREQ else digest,sec,vol,'snapshot_owner',True,grant,True))
    def run_once(self):
        if self.used:return False
        self.used=True;b=self.b;step='active'
        try:
            self.active()
            # Check private callback ACL before consuming the broker request.
            # Default product ACL denies this, leaving no request/consume.
            step='preflight'
            with closing(self.canonical()) as db:
                with db.transaction():setup_tx(db);self.canonical_preflight(db)
            self.active()
            step='metadata_request';challenge=secrets.token_bytes(32);h=sha256(challenge).hexdigest()
            with closing(self.meta()) as db:
                self.verify_meta(db)
                with db.transaction():
                    setup_tx(db);self.metadata_preflight(db);self.active()
                    meta_args=(b.tenant,b.subject,b.job_id,b.launch_epoch,b.launch_sha256,self.plan,self.source,b.request_sha256,b.payload_sha256,h,b.expires_at)
                    meta_sql="SELECT snapshot_v1.request_stage_a02_broker(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))"
                    need(db.execute(meta_sql,meta_args).fetchone()==(True,))
                    need(db.execute(meta_sql,meta_args).fetchone()==(False,))
            self.active()
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self.canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    self.active()
                    step='arm_dispatch';args=(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,b.request_sha256,b.payload_sha256,'gpt-approved-test')
                    consume_sql="SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)"
                    verify_sql="SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)"
                    arm_sql="SELECT snapshot_v1.stage_a02_arm_dispatch(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    arm_args=(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,b.launch_epoch,challenge,b.request_sha256,b.payload_sha256,'gpt-approved-test')
                    need(db.execute(consume_sql,args).fetchall()==[])
                    wrong=arm_args[:6]+(bytes([challenge[0]^1])+challenge[1:],)+arm_args[7:]
                    need(db.execute(arm_sql,wrong).fetchone()==(False,))
                    # The stage-specific private arm consumes the challenge itself
                    # in this same transaction; prior committed consume cannot arm.
                    need(db.execute(arm_sql,arm_args).fetchone()==(True,))
                    need(db.execute(arm_sql,arm_args).fetchone()==(False,))
                    for idx in (5,6,7):
                        wrong_args=args[:idx]+(None,)+args[idx+1:]
                        need(db.execute(consume_sql,wrong_args).fetchall()==[])
                    step='canonical_dispatch';permit=db.execute(consume_sql,args).fetchall()
                    need(len(permit)==1 and len(permit[0])==7 and permit[0][2]>time.time())
                    step='reverify';need(db.execute(verify_sql,args).fetchall()==permit)
                    for idx in (5,6,7):
                        wrong_args=args[:idx]+(None,)+args[idx+1:]
                        need(db.execute(verify_sql,wrong_args).fetchall()==[])
                    key_sql="SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)"
                    key_args=args[:5]+permit[0][:2]
                    step='cipher_count';need(db.execute(key_sql,key_args).fetchone()==(1,))
                    records=db.execute("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",key_args).fetchall()
                    need(len(records)==1 and records[0][0]==permit[0][0] and records[0][2]=='fixture-v1')
                    # Only the exact synthetic fixture key may cross the loopback TLS socket.
                    credential=VaultCipher(lambda v:b'z'*32 if v=='fixture-v1' else None,'fixture-v1').decrypt(b.tenant,EncryptedSecret(*records[0]))
                    need(credential=='sk-synthetic-never-sent-a01');records=None
                    need(db.execute(consume_sql,args).fetchall()==[])
                    step='durable_wire_admission'
                    admit_sql="SELECT snapshot_v1.stage_a02_admit_wire(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    current_sql="SELECT snapshot_v1.stage_a02_committed_wire_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    finish_sql="SELECT snapshot_v1.stage_a02_finish_wire_unknown(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    need(db.execute(current_sql,arm_args).fetchone()==(False,))
                    need(db.execute(admit_sql,arm_args).fetchone()==(True,))
                    need(db.execute(admit_sql,arm_args).fetchone()==(False,))
                    need(db.execute(current_sql,arm_args).fetchone()==(False,))
                    self.active()
            step='postcommit_deny'
            # A committed metadata witness cannot be used even with the same
            # original challenge in another canonical transaction.
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self.canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    need(db.execute(verify_sql,args).fetchall()==[])
                    need(db.execute(key_sql,key_args).fetchone()==(0,))
                    need(db.execute(consume_sql,args).fetchall()==[])
                    step='postcommit_wire_witness'
                    need(db.execute(admit_sql,arm_args).fetchone()==(False,))
                    need(db.execute(current_sql,arm_args).fetchone()==(True,))
                    need(db.execute(current_sql,wrong).fetchone()==(False,))
                    need(db.execute(finish_sql,wrong).fetchone()==(False,))
            # Diagnostic locks are released before the actual TLS handshake.
            # The wire transaction acquires authority only in its post-TLS,
            # pre-byte callback and retains that authority through the send.
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self.canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    step='loopback_positive_reply';sent_gate=False;revoked_before_wire=False;response=None;raw=None
                    def presend():
                        nonlocal sent_gate,revoked_before_wire
                        self.active();need(not sent_gate and not revoked_before_wire)
                        if db.execute(current_sql,arm_args).fetchone()!=(True,):
                            revoked_before_wire=True
                            raise Blocked('fixture authority changed before wire')
                        sent_gate=True
                    try:
                        raw=self.wire(self.body,credential,min(10,b.expires_at-self.clock(),permit[0][2]-self.clock()),presend)
                        need(sent_gate and not revoked_before_wire and credential.encode('ascii') not in raw)
                        received_permit=DispatchPermit(self.req.request_sha256,b.payload_sha256,self.req.model,*permit[0])
                        response=review_managed_a02_response(self.req,self.policy,received_permit,raw)
                        need(credential.encode('ascii') not in response.normalized)
                        e,u=response.evidence,response.usage
                        fields=(e.response_id_sha256,e.response_sha256,e.reply_sha256,response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
                        observe="SELECT snapshot_v1.broker_observe_openai_a02_response("+','.join(['%s']*17)+")"
                        step='private_response_observation'
                        need(db.execute(observe,arm_args+fields).fetchone()==(True,))
                    except (Blocked,OSError,ValueError,http.client.HTTPException):
                        # Durable admission may already correspond to wire; no second call.
                        response=None;raw=None
                        step='canonical_unknown';need(db.execute(finish_sql,arm_args).fetchone()==(True,))
                    finally:credential=None
            if response is not None and raw is not None:
                # DB observation committed before protected root-only handoff.
                # No bytes go to the worker, stdout or a second model call.
                step='protected_response_handoff';write_handoff(6,raw,permit[0],response)
                challenge=None;return 'observed-response'
            # No transport follows; record terminal UNKNOWN. If unconfirmed,
            # unique request/consume remains and this process never retries.
            step='mark_unknown';challenge=None
            with closing(self.meta()) as db:
                self.verify_meta(db)
                with db.transaction():
                    setup_tx(db);self.metadata_preflight(db)
                    need(db.execute("SELECT snapshot_v1.mark_stage_a02_broker_unknown(%s,%s,%s,%s,%s)",(b.tenant,b.subject,b.job_id,b.launch_epoch,h)).fetchone()==(True,))
            return 'revoked-before-wire' if revoked_before_wire else 'lost-reply'
        except Exception as exc:
            print('REVIEW_BLOCKED '+step+' '+type(exc).__name__,flush=True)
            return False

def startup(binding_fd,peer,plan_fd):
    need(os.geteuid()!=0 and os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE')=='disposable_openai_a02_positive_stage_review')
    need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    b=_load_binding(binding_fd,time.time);need(b is not None)
    current=lambda:_peer(peer,b,'broker',time.time);need(current())
    plan_sha,source_sha=plan(_root_descriptor(plan_fd),b)
    a,c,raw,bundle=load_databases(b.broker_uid);need(current())
    policy,req=reconstruct(bundle,b,time.time)
    v=_parse(raw,384000);need(set(v)=={'port','certificate_b64','certificate_sha','payload_b64','correlation'})
    body=b64decode(v['payload_b64'],validate=True);cert=b64decode(v['certificate_b64'],validate=True)
    need(body==_payload(req) and 0<len(body)<=262144 and sha256(body).hexdigest()==b.payload_sha256 and v['correlation']==redacted_correlation(b.request_sha256))
    wire=OpenAILoopbackReviewWire(v['port'],cert,v['certificate_sha'],v['correlation'])
    import psycopg
    return StageA02PositiveBroker(lambda:psycopg.connect(**a,autocommit=False),lambda:psycopg.connect(**c,autocommit=False),b,plan_sha,source_sha,current,wire,body,policy,req).run_once()
def main():
    try:
        need(len(sys.argv)==1)
        with socket.socket(fileno=4) as conn:
            outcome=startup(3,conn,5)
            if outcome in ('observed-response','lost-reply','revoked-before-wire'):
                print('OpenAI A02 stage broker: HOLD ('+outcome+')',flush=True);return 78
    except Exception:pass
    print('OpenAI A02 stage broker: HOLD (canonical admission unavailable)',flush=True);return 78
if __name__=='__main__':sys.exit(main())
