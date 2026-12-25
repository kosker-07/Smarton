"""Review-only broker-exclusive positive loopback, protected response observation, no production route.

The broker is the sole holder of two separately authenticated DB connections in
the disposable proof. The canonical callback is intentionally NOT granted by
product schema. Temporary grant/enforced independent runtime DB custody are
prerequisites for the isolated positive test, never a live enable instruction.
"""
from contextlib import closing
from base64 import b64decode
import http.client
from internal.runtime.provider_openai_loopback_review_wire import OpenAILoopbackReviewWire,redacted_correlation
from internal.vault.customer_keys import VaultCipher,EncryptedSecret
from internal.skills.openai_transport import DispatchPermit,_payload
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
from internal.runtime.provider_openai_broker_positive_packet_review import BUNDLE_FILE,MAX_BUNDLE,reconstruct,write_handoff
from hashlib import sha256
import os,secrets,socket,stat,sys,time
from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_binding_valid,_parse,_wire
from internal.runtime.provider_broker_startup import (
    ROLE,DSN,ROOT,CA,ATTEST,_EXPECTED_FUNCTIONS,_PINS as _BASE_PINS,_PIN_SQL,_root_descriptor,parse_plan,
)
from internal.runtime.attempt_worker_rpc import _IDENTITY_SQL, ROLE as CANONICAL_ROLE, DSN as CANONICAL_DSN
from internal.runtime.role_process_preflight import parse_dsn,verify_connection

PURPOSE='managed-openai-broker-canonical-admission-review-v1'
OBSERVE='snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)'
OBSERVE_DIGEST='13c4817e83ea68a87c7b99cb7f801a68987230bfbdad9680409be96284fcd89c'
RESPONSE_PREREQ_DIGEST='043c4973acecee7be4ab77d799cefd0a101e667bd1070d830bc5b62aae7cac32'
WIRE_FILE='smarton-disposable-openai-loopback-wire'
REVIEW_DB='smarton_w07_service'
REVIEW_HOST='127.0.0.1'
REVIEW_PORT='55432'
CONSUME='snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)'
WITNESS='snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)'
WITNESS_DIGEST='99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb'
ARM='snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)'
WIRE_ADMIT='snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)'
WIRE_CURRENT='snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)'
WIRE_FINISH='snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)'
WIRE_PINS=[['snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','ec0d0ece9bcf70ba59c4cb5e0420d49c648116231f0ac33a311679a02fe0d449'],['snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','688f1196379c29e77e2f6ef2f100e7a97d57b5b4eddd008b7b7b9322f1aad9e3'],['snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)','92374d82c0e77c15137aa1abd382aa35ccfa3c09a60d9ee4190ab79771b61f75']]
ARM_DIGEST='8b699006fe2ed743a3bec91af4aec570a334b00bff9587b956dae349d2935a8d'
CONSUME_DIGEST='9b6a683ff47a3c490d97ab735531e46b5a3380a16f999e144c3865c5ceee2357'
_PINS=tuple((sig,({"snapshot_v1.broker_metadata_prerequisites()":"294a73c6da029f129183531350c694ae6c8f68f415a95b4d04d765030a75b803","snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)":"9b6a683ff47a3c490d97ab735531e46b5a3380a16f999e144c3865c5ceee2357"}).get(sig,digest),definer,volatility,grant) for sig,digest,definer,volatility,grant in _BASE_PINS)

class Blocked(RuntimeError):pass

def need(ok):
    if not ok:raise Blocked('broker canonical admission review unavailable')

def plan(raw,binding):
    v=_parse(raw,4096)
    need(v.get('purpose')==PURPOSE)
    db,digest=parse_plan(_wire({**v,'purpose':'managed-broker-metadata-startup-v1'}),binding)
    need(db==REVIEW_DB)
    return db,digest

def validate_review_dsns(a,b):
    # This proof is intentionally incapable of contacting a production
    # address; any future product gateway must be reviewed separately.
    want=(REVIEW_HOST,REVIEW_PORT,REVIEW_DB)
    need(all((cfg.get('host'),cfg.get('port'),cfg.get('dbname'))==want for cfg in (a,b))
         and a.get('user')==ROLE and b.get('user')==CANONICAL_ROLE
         and type(a.get('password')) is str and type(b.get('password')) is str
         and a['password']!=b['password'])
    return a,b

def load_databases(database,uid):
    need(database==REVIEW_DB)
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(d)
        need(info.st_uid==0 and not info.st_mode&0o022 and set(os.listdir(d))=={CA,DSN,CANONICAL_DSN,WIRE_FILE,BUNDLE_FILE})
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd)
                need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and 0<a.st_size<=limit)
                if name==CA:need(stat.S_IMODE(a.st_mode)==0o444)
                else:need(a.st_gid==uid and stat.S_IMODE(a.st_mode)==0o440)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_mtime_ns,a.st_ctime_ns,a.st_size,a.st_mode,a.st_uid,a.st_gid,a.st_nlink)==(b.st_dev,b.st_ino,b.st_mtime_ns,b.st_ctime_ns,b.st_size,b.st_mode,b.st_uid,b.st_gid,b.st_nlink))
                return raw
            finally:os.close(fd)
        read(CA,65536)
        a=parse_dsn(read(DSN,4096),ROLE,database)
        b=parse_dsn(read(CANONICAL_DSN,4096),CANONICAL_ROLE,database)
        return (*validate_review_dsns(a,b),read(WIRE_FILE,384000),read(BUNDLE_FILE,MAX_BUNDLE))
    finally:os.close(d)

def setup_tx(db):
    need(db.autocommit is False and db.info.transaction_status.name=='INTRANS')
    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
    db.execute("SET LOCAL lock_timeout='2s'")
    db.execute("SET LOCAL statement_timeout='5s'")

class CanonicalAdmissionReview:
    """One-shot source-pinned metadata admission; result is always HOLD.

    No provider API, transport callback, output, raw key, caller challenge or
    caller-configured scope. Unconfirmed transactions do not retry.
    """
    def __init__(self,meta,canonical,database,binding,plan_sha,current,wire,body,policy,req,clock=time.time):
        need(self._catalog_allowed(database) and callable(meta) and callable(canonical) and callable(current) and _binding_valid(binding,clock))
        self.meta=meta;self.canonical=canonical;self.database=database;self.b=binding
        self.plan_sha=plan_sha;self.current=current;self.clock=clock;self.used=False;self.wire=wire;self.body=body;self.policy=policy;self.req=req

    @staticmethod
    def _catalog_allowed(database):
        # The historical entrypoint remains restricted to its exact old scratch DB.
        return database==REVIEW_DB

    def _decrypt_fixture_credential(self,tenant,record):
        return VaultCipher(lambda v:b'z'*32 if v=='fixture-v1' else None,'fixture-v1').decrypt(tenant,EncryptedSecret(*record))

    def _active(self):
        need(self.current() and _binding_valid(self.b,self.clock))

    def _response_prerequisite_pin(self):
        return RESPONSE_PREREQ_DIGEST

    def _metadata_pinset(self):
        return _PINS

    def _canonical_preflight(self,db):
        need(db.execute(_IDENTITY_SQL).fetchone()==(self.database,CANONICAL_ROLE,CANONICAL_ROLE,'read committed','off',True,None,None,True,True,True,True,True,'0','0'))
        need(db.execute(_PIN_SQL,(True,CONSUME)).fetchone()==(CONSUME_DIGEST,True,'v','snapshot_owner',True,True,True))
        need(db.execute(_PIN_SQL,(True,WITNESS)).fetchone()==(WITNESS_DIGEST,True,'v','snapshot_owner',True,True,True))
        need(db.execute(_PIN_SQL,(True,ARM)).fetchone()==(ARM_DIGEST,True,'v','snapshot_owner',True,True,True))
        need(db.execute(_PIN_SQL,(True,OBSERVE)).fetchone()==(OBSERVE_DIGEST,True,'v','snapshot_owner',True,True,True))
        need(db.execute(_PIN_SQL,(False,'snapshot_v1.managed_a01_response_prereqs()')).fetchone()==(self._response_prerequisite_pin(),False,'s','snapshot_owner',True,False,True))
        for sig,digest in WIRE_PINS:need(db.execute(_PIN_SQL,(True,sig)).fetchone()==(digest,True,'v','snapshot_owner',True,True,True))
        need(db.execute(_PIN_SQL,(False,'snapshot_v1.broker_wire_prereqs()')).fetchone()==('79fd68ab8c2189a030084c5ab84ed81e565ef6c299faeeded23e03ca48759b2d',False,'s','snapshot_owner',True,False,True))
        need(db.execute(_PIN_SQL,(False,'snapshot_v1.broker_wire_catalog_fingerprint()')).fetchone()==('fa1beebf4eb781a7741a9bda6bc300ba4c82bb0910124b069a2d6aae3867f145',False,'s','snapshot_owner',True,False,True))

    def _metadata_pins(self,db):
        for sig,digest,definer,volatility,grant in self._metadata_pinset():
            # Isolated review only: consume remains private to the canonical
            # login in this fixture. Metadata principal must NEVER acquire it.
            if sig==CONSUME:
                row=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
                    p.prosecdef,p.provolatile::text,pg_get_userbyid(p.proowner),
                    cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                    NOT has_function_privilege(session_user,p.oid,'EXECUTE'),
                    NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)),
                    has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')
                    FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()
                need(row==(digest,definer,volatility,'snapshot_owner',True,True,True,True))
            else:need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(digest,definer,volatility,'snapshot_owner',True,grant,True))

    def run_once(self):
        if self.used:return False
        self.used=True;b=self.b;step='active'
        try:
            self._active()
            # Check private callback ACL before consuming the broker request.
            # Default product ACL denies this, leaving no request/consume.
            step='preflight'
            with closing(self.canonical()) as db:
                with db.transaction():setup_tx(db);self._canonical_preflight(db)
            self._active()
            step='metadata_request';challenge=secrets.token_bytes(32);h=sha256(challenge).hexdigest()
            with closing(self.meta()) as db:
                verify_connection(db,ROLE,self.database,{ROLE:{'tablePrivilegeException':False,'functions':_EXPECTED_FUNCTIONS,'zeroParameterLogging':True}})
                with db.transaction():
                    setup_tx(db);self._metadata_pins(db);self._active()
                    need(db.execute("SELECT snapshot_v1.attest_broker_launch(%s,%s,%s,%s,%s,%s,%s,%s,to_timestamp(%s))",
                      (b.tenant,b.subject,b.job_id,b.launch_epoch,b.launch_sha256,self.plan_sha,b.request_sha256,b.payload_sha256,b.expires_at)).fetchone()==(True,))
                    # Attest and request share the *same* transaction and
                    # canonical advisory locks, avoiding identity TOCTOU.
                    self._active()
                    need(db.execute("SELECT snapshot_v1.request_broker_launch(%s,%s,%s,%s,%s,to_timestamp(%s))",
                      (b.launch_epoch,self.plan_sha,b.request_sha256,b.payload_sha256,h,b.expires_at)).fetchone()==(True,))
            self._active()
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self._canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    self._active()
                    def witness(db,cap=challenge,request=b.request_sha256,payload=b.payload_sha256,model='gpt-approved-test',epoch=b.launch_epoch):
                        return db.execute("SELECT snapshot_v1.broker_consumed_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                          (b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,epoch,cap,request,payload,model)).fetchone()
                    step='consume_metadata';need(witness(db)==(False,))
                    need(db.execute("SELECT snapshot_v1.broker_consume_launch(%s,%s,%s,%s,%s,%s,%s)",
                      (b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,b.launch_epoch,challenge)).fetchone()==(True,))
                    need(witness(db)==(True,))
                    need(witness(db,cap=bytes([challenge[0]^1])+challenge[1:])==(False,))
                    need(witness(db,request='0'*64)==(False,))
                    need(witness(db,payload='1'*64)==(False,))
                    need(witness(db,model='unapproved-test-model')==(False,))
                    need(witness(db,epoch=b.launch_epoch+1)==(False,))
                    step='arm_dispatch';args=(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,b.request_sha256,b.payload_sha256,'gpt-approved-test')
                    consume_sql="SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)"
                    verify_sql="SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)"
                    arm_sql="SELECT snapshot_v1.broker_arm_dispatch(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    arm_args=(b.tenant,b.subject,b.job_id,b.worker_actor,b.generation,b.launch_epoch,challenge,b.request_sha256,b.payload_sha256,'gpt-approved-test')
                    need(db.execute(consume_sql,args).fetchall()==[])
                    wrong=arm_args[:6]+(bytes([challenge[0]^1])+challenge[1:],)+arm_args[7:]
                    need(db.execute(arm_sql,wrong).fetchone()==(False,))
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
                    credential=self._decrypt_fixture_credential(b.tenant,records[0])
                    need(credential=='sk-synthetic-never-sent-a01');records=None
                    need(db.execute(consume_sql,args).fetchall()==[])
                    step='durable_wire_admission'
                    admit_sql="SELECT snapshot_v1.broker_admit_wire(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    current_sql="SELECT snapshot_v1.broker_committed_wire_current(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    finish_sql="SELECT snapshot_v1.broker_finish_wire_unknown(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    need(db.execute(current_sql,arm_args).fetchone()==(False,))
                    need(db.execute(admit_sql,arm_args).fetchone()==(True,))
                    need(db.execute(admit_sql,arm_args).fetchone()==(False,))
                    need(db.execute(current_sql,arm_args).fetchone()==(False,))
                    self._active()
            step='postcommit_deny'
            # A committed metadata witness cannot be used even with the same
            # original challenge in another canonical transaction.
            with closing(self.canonical()) as db:
                with db.transaction():
                    setup_tx(db);self._canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    need(witness(db)==(False,))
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
                    setup_tx(db);self._canonical_preflight(db)
                    need(db.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(b.tenant,b.worker_actor)).fetchone()==(b.tenant,b.worker_actor))
                    step='loopback_positive_reply';sent_gate=False;revoked_before_wire=False;response=None;raw=None
                    def presend():
                        nonlocal sent_gate,revoked_before_wire
                        self._active();need(not sent_gate and not revoked_before_wire)
                        if db.execute(current_sql,arm_args).fetchone()!=(True,):
                            revoked_before_wire=True
                            raise Blocked('fixture authority changed before wire')
                        sent_gate=True
                    try:
                        raw=self.wire(self.body,credential,min(10,b.expires_at-self.clock(),permit[0][2]-self.clock()),presend)
                        need(sent_gate and not revoked_before_wire and credential.encode('ascii') not in raw)
                        received_permit=DispatchPermit(self.req.request_sha256,b.payload_sha256,self.req.model,*permit[0])
                        response=review_managed_a01_response(self.req,self.policy,received_permit,raw)
                        need(credential.encode('ascii') not in response.normalized)
                        e,u=response.evidence,response.usage
                        fields=(e.response_id_sha256,e.response_sha256,e.reply_sha256,response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)
                        observe="SELECT snapshot_v1.broker_observe_openai_a01_response("+','.join(['%s']*17)+")"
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
                verify_connection(db,ROLE,self.database,{ROLE:{'tablePrivilegeException':False,'functions':_EXPECTED_FUNCTIONS,'zeroParameterLogging':True}})
                with db.transaction():
                    setup_tx(db);self._metadata_pins(db)
                    need(db.execute("SELECT snapshot_v1.broker_mark_unknown(%s,%s)",(b.launch_epoch,h)).fetchone()==(True,))
            return 'revoked-before-wire' if revoked_before_wire else 'lost-reply'
        except Exception as exc:
            print('REVIEW_BLOCKED '+step+' '+type(exc).__name__,flush=True)
            return False

def startup(binding_fd,peer,plan_fd):
    need(os.geteuid()!=0 and os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE')=='disposable_openai_positive_broker_review')
    need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    b=_load_binding(binding_fd,time.time);need(b is not None)
    current=lambda:_peer(peer,b,'broker',time.time);need(current())
    database,plan_sha=plan(_root_descriptor(plan_fd),b)
    a,c,raw,bundle=load_databases(database,b.broker_uid);need(current())
    policy,req=reconstruct(bundle,b,time.time)
    v=_parse(raw,384000);need(set(v)=={'port','certificate_b64','certificate_sha','payload_b64','correlation'})
    body=b64decode(v['payload_b64'],validate=True);cert=b64decode(v['certificate_b64'],validate=True)
    need(body==_payload(req) and 0<len(body)<=262144 and sha256(body).hexdigest()==b.payload_sha256 and v['correlation']==redacted_correlation(b.request_sha256))
    wire=OpenAILoopbackReviewWire(v['port'],cert,v['certificate_sha'],v['correlation'])
    import psycopg
    return CanonicalAdmissionReview(lambda:psycopg.connect(**a,autocommit=False),lambda:psycopg.connect(**c,autocommit=False),database,b,plan_sha,current,wire,body,policy,req).run_once()

def main():
    try:
        need(len(sys.argv)==1)
        with socket.socket(fileno=4) as conn:
            outcome=startup(3,conn,5)
            if outcome=='observed-response':
                print('OpenAI provider broker: HOLD (positive response privately observed)',flush=True);return 78
            if outcome=='lost-reply':
                print('OpenAI provider broker: HOLD (single loopback request, reply unknown)',flush=True);return 78
            if outcome=='revoked-before-wire':
                print('OpenAI provider broker: HOLD (authority revoked before bytes, admission unknown)',flush=True);return 78
    except Exception:pass
    print('OpenAI provider broker: HOLD (canonical admission unavailable)',flush=True);return 78

if __name__=='__main__':sys.exit(main())
