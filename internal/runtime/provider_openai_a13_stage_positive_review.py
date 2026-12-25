"""Review-only A13 private broker actual loopback; separate from A01.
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
from internal.runtime.provider_openai_a13_stage_broker_review import (
 StageBrokerReview,Blocked,need,ROLE,DSN,ROOT,DATABASE,REQUEST,META_PINS,PREREQ,setup_tx,CANONICAL_ROLE,CANONICAL_DSN
)
from internal.runtime.attempt_worker_rpc import _IDENTITY_SQL
from internal.runtime.role_process_preflight import parse_dsn
from internal.skills.loader import _hex
from internal.runtime.provider_openai_loopback_review_wire import OpenAILoopbackReviewWire,redacted_correlation
from internal.vault.customer_keys import VaultCipher,EncryptedSecret
from internal.skills.openai_transport import DispatchPermit,_payload
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a13_response
from internal.runtime.provider_openai_a13_positive_packet_review import BUNDLE_FILE,MAX_BUNDLE,reconstruct,write_handoff
PURPOSE='managed-openai-a13-stage-broker-positive-review-v1'
WIRE_FILE='smarton-disposable-openai-loopback-wire'
META_PIN='34ffd2ef90aba9b112c754c6b1e621795aa8e997e8cc47f54ecd59a2e630af21'
WIRE_PIN='a7c8299702b22582e51ccec57d946dbf36769218f8eb300fadc2fd96d77fb366'
RESPONSE_PIN='9ad0dacc6fb07c6f9d5e255ab8ca974b25a5e01c267da94706c49ab0bde44fd4'
A01_RESPONSE_PIN='b6a7317ea465eb9fe1b39060eb5c55b2f80eb8a88df8de54fae255f0c628a27d'
ARGS='(text,text,text,text,bigint,bigint,bytea,text,text,text)'
PINS=(
 ('snapshot_v1.stage_a13_arm_dispatch'+ARGS,'b4e4af9ca67e5f4a86f97fc3fb4d86d584ff656c200bb8f169f06f13f1e6e68c',True,'v',True),
 ('snapshot_v1.stage_a13_admit_wire'+ARGS,'f791f4bc98c1ad4a644b394e13473fb27770dcac94872b98a9fc6731c5b45415',True,'v',True),
 ('snapshot_v1.stage_a13_committed_wire_current'+ARGS,'7602cf545bf3bb77d462237cf43f59a0bdd5f53c5ace8aceaf656c23cda45ea8',True,'v',True),
 ('snapshot_v1.stage_a13_finish_wire_unknown'+ARGS,'64597dcb67a443b7355619c8921c9a23208ac86180b6c40991592a5ecae2bcb9',True,'v',True),
 ('snapshot_v1.broker_observe_openai_a13_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','805937f453ac78b44a7e955fe05434185e0956410ee791d64eb486ea5adafce9',True,'v',True),
 ('snapshot_v1.stage_a13_wire_prereqs()',WIRE_PIN,False,'s',False),
 ('snapshot_v1.managed_a13_response_prereqs()',RESPONSE_PIN,False,'s',False),
 ('snapshot_v1.managed_a01_response_prereqs()',A01_RESPONSE_PIN,False,'s',False),
 ('snapshot_v1.manifest_transport_catalog()','69051a92042660880fa3f2c05a7d366dd7b9f4073b6bed03e3d35dcd102a5d58',False,'s',False),
 ('snapshot_v1.manifest_a13_runtime_pins()','ff9fb2957b469f674d0efcf82accdc9fec9527898c7d4d35c720a92885007bb9',False,'s',False),
 ('snapshot_v1.broker_metadata_prerequisites()','a7b4a6d46d75356c45661d6729bf5f6ce7613c559ab333ac87936bcd42897914',False,'s',False),
 ('snapshot_v1.consume_production_dispatch(text,text,text,text,bigint,text,text,text)','c1bc0293df1647e807dae2b2e3dfd7533f094adcbff8858f2f3f3e20210e7c02',True,'v',True),
 ('snapshot_v1.reverify_production_dispatch(text,text,text,text,bigint,text,text,text)','5622b031e7d250b4a50bb1c7e3bdb62f5509c350802ca8ee142012d964a6c8b1',True,'v',True),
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
class StageA13PositiveBroker(StageBrokerReview):
    def __init__(self,meta,canonical,binding,plan_sha,source_sha,current,wire,body,policy,req):
        super().__init__(meta,canonical,binding,plan_sha,source_sha,current)
        self.wire=wire;self.body=body;self.policy=policy;self.req=req;self.clock=time.time
    def canonical_preflight(self,db):
        need(db.execute(_IDENTITY_SQL).fetchone()==(DATABASE,CANONICAL_ROLE,CANONICAL_ROLE,'read committed','off',True,None,None,True,True,True,True,True,'0','0'))
        for sig,digest,sec,vol,grant in PINS:
            need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(digest,sec,vol,'snapshot_owner',True,grant,True))
        need(db.execute("SELECT NOT has_function_privilege(session_user,'snapshot_v1.consume_stage_a13_broker(text,text,text,text,bigint,bigint,bytea)','EXECUTE')").fetchone()==(True,))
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
                    meta_sql="SELECT snapshot_v1.request_stage_a13_broker(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))"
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
                    arm_sql="SELECT snapshot_v1.stage_a13_arm_dispatch(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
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
                    admit_sql="SELECT snapshot_v1.stage_a13_admit_wire(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    current_sql="SELECT snapshot_v1.stage_a13_committed_wire_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    finish_sql="SELECT snapshot_v1.stage_a13_finish_wire_unknown(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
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
                        response=review_managed_a13_response(self.req,self.policy,received_permit,raw)
                        need(credential.encode('ascii') not in response.normalized)
                        e,u=response.evidence,response.usage
                        fields=(e.response_id_sha256,e.response_sha256,e.reply_sha256,response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
                        observe="SELECT snapshot_v1.broker_observe_openai_a13_response("+','.join(['%s']*17)+")"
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
            # Canonical durable UNKNOWN is the A13 terminal; no separate metadata marker exists.
            challenge=None
            return 'revoked-before-wire' if revoked_before_wire else 'lost-reply'
        except Exception as exc:
            print('REVIEW_BLOCKED '+step+' '+type(exc).__name__,flush=True)
            return False

def startup(binding_fd,peer,plan_fd):
    need(os.geteuid()!=0 and os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE')=='disposable_openai_a13_positive_stage_review')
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
    return StageA13PositiveBroker(lambda:psycopg.connect(**a,autocommit=False),lambda:psycopg.connect(**c,autocommit=False),b,plan_sha,source_sha,current,wire,body,policy,req).run_once()
def main():
    try:
        need(len(sys.argv)==1)
        with socket.socket(fileno=4) as conn:
            outcome=startup(3,conn,5)
            if outcome in ('observed-response','lost-reply','revoked-before-wire'):
                print('OpenAI A13 stage broker: HOLD ('+outcome+')',flush=True);return 78
    except Exception:pass
    print('OpenAI A13 stage broker: HOLD (canonical admission unavailable)',flush=True);return 78
if __name__=='__main__':sys.exit(main())
