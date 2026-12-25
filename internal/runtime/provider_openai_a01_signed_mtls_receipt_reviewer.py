"""Distinct disposable signed-catalog A01 response reviewer, never production.

Only fresh smarton:5432 native client mTLS is admitted. A root supervisor seals
the independently scoped immutable request, raw broker response, expected
normalized digest and reviewer certificate fingerprint. No broker/worker
credentials, vault material, provider dispatch, or legacy endpoint fallback.
The existing historical reviewer and its installer pin remain untouched.
"""
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import base64,fcntl,json,os,stat,time,sys
from internal.runtime.attempt_worker_rpc import _job,_isolated_identity,_PIN_SQL
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.provider_broker_process_proposal import _parse,_wire
from internal.runtime.role_process_preflight import CA,parse_dsn,verify_connection
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key,Encoding,PublicFormat
from psycopg.conninfo import conninfo_to_dict,make_conninfo
from internal.runtime.worker_authority import _reviewed
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
from internal.skills.role_execution import (ExecutionKey,Authority,ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST,_key_ok)
from internal.skills.role_attempts import _digest
from internal.skills.openai_transport import DispatchPermit
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.skills.loader import _hex

ROLE='production_usage_reviewer'
DSN='smarton-production-usage-reviewer-dsn'
ROOT=Path('/run/smarton-signed-a01-receipt-review')
CERT=ROLE+'.crt'
KEY=ROLE+'.key'
REVIEWER_UID=61241
ENABLE='disposable_signed_a01_mtls_receipt_reviewer'
INVENTORY=frozenset({CA,DSN,CERT,KEY})
DATABASE='smarton'
PURPOSE='disposable-signed-a01-mtls-independent-receipt-v1'
CONFIRM='snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
PINS=(
 (CONFIRM,'88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f',True,'v',True),
 ('snapshot_v1.managed_openai_receipt_fence()','e57409ea151e5d43f7ce5d89b40f52fcdb5663396d81ef50bcc8c2c69a462f18',True,'v',False),
 ('snapshot_v1.managed_a01_response_prereqs()','043c4973acecee7be4ab77d799cefd0a101e667bd1070d830bc5b62aae7cac32',False,'s',False),
)

class Blocked(RuntimeError):pass
def need(ok):
    if not ok:raise Blocked('managed receipt reviewer unavailable')
def h(raw):return sha256(raw).hexdigest()
def integer(v,lo,hi):return type(v) is int and lo<=v<=hi

def identity(plan):
    need(type(plan) is dict and plan['reviewer_uid']==REVIEWER_UID
         and (os.getpid(),os.geteuid(),_start_ticks(os.getpid()))==(plan['reviewer_pid'],plan['reviewer_uid'],plan['reviewer_start'])
         and _isolated_identity(os.getpid(),plan['reviewer_uid'])
         and integer(plan['expires_at'],1,253402300799) and time.time()<plan['expires_at']<=time.time()+120)

def root_fd(fd,limit):
    need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
    a=os.fstat(fd)
    need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1
         and stat.S_IMODE(a.st_mode)==0o400 and 0<a.st_size<=limit)
    data=os.pread(fd,limit+1,0);b=os.fstat(fd)
    need(len(data)==a.st_size and
         (a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (b.st_dev,b.st_ino,b.st_mode,b.st_uid,b.st_gid,b.st_nlink,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
    return data

def scoped_review(plan_raw,raw):
    p=_parse(plan_raw,131072)
    need(set(p)=={'purpose','database','reviewer_uid','reviewer_pid','reviewer_start','expires_at',
         'authority','authority_sha','request_sha','payload_sha','response_sha','normalized_sha','reviewer_cert_sha','permit','evidence'}
         and p['purpose']==PURPOSE and p['database']==DATABASE
         and all(_hex(p[k]) for k in ('authority_sha','request_sha','payload_sha','response_sha','normalized_sha','reviewer_cert_sha')))
    identity(p);need(h(raw)==p['response_sha'])
    au=p['authority']
    need(type(au) is dict and set(au)==set(Authority.__dataclass_fields__) and type(au['key']) is dict and set(au['key'])==set(ExecutionKey.__dataclass_fields__))
    key=ExecutionKey(**au['key']);need(_key_ok(key))
    job=_job(au['role_job'],key);a=Authority(**{**au,'key':key,'role_job':job})
    need(a.role=='A01' and a.provider=='openai' and a.model=='gpt-approved-test' and a.route=='gpt-primary'
         and a.policy_version=='role-artifact-v2' and _digest(a)==p['authority_sha'])
    # Only exact two reviewed public-source inputs, never arbitrary worker files.
    need(type(p['evidence']) is list and len(p['evidence'])==len(job.inputs)==2
         and {x.kind for x in job.inputs}=={'dated_public_source_snapshot','lawful_ad_library_observations'}
         and all(x.provenance=='PUBLIC_EVIDENCE' for x in job.inputs))
    ev={}
    for doc,ref in zip(p['evidence'],job.inputs):
        need(type(doc) is dict and set(doc)=={'id','sha256','content_b64'} and
             (doc['id'],doc['sha256'])==(ref.id,ref.digest) and type(doc['content_b64']) is str)
        body=base64.b64decode(doc['content_b64'],validate=True)
        need(base64.b64encode(body).decode()==doc['content_b64'] and 0<len(body)<=16384 and h(body)==ref.digest)
        ev[ref.id]=ApprovedEvidence(key.tenant,ref.id,ref.digest,body,True,'openai',a.scope_grant_id)
    manifest,content=_reviewed()
    coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={'gpt-primary':frozenset({'gpt-approved-test'})},current=lambda _:a,
        evidence=lambda k,aid:ev.get(aid) if k==key else None,claim=lambda _:None,
        finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,
        enable_role_artifact_v2=True,provider='openai')
    coordinator._check(key,a)
    policy,request=coordinator._prepare(key,a)
    need(request.request_sha256==p['request_sha'])
    # The credential reference is unnecessary to independent receipt review,
    # excluded from the supervisor packet, and no resolver is present here.
    fields={'configuration_sha256','deadline','approved_input_tokens','input_rate_microusd_per_million',
            'output_rate_microusd_per_million','owner_cap_microusd'}
    d=p['permit'];need(type(d) is dict and set(d)==fields and _hex(d['configuration_sha256'])
         and integer(d['deadline'],1,request.deadline) and time.time()<d['deadline'])
    permit=DispatchPermit(request.request_sha256,p['payload_sha'],a.model,'ref-redacted-review',**d)
    response=review_managed_a01_response(request,policy,permit,raw)
    need(response.evidence.response_sha256==p['response_sha'] and response.evidence.payload_sha256==p['payload_sha'])
    need(response.normalized_sha256==p['normalized_sha'])
    identity(p)
    return p,key,response

def mtls_dsn(raw):
    need(type(raw) is bytes and 0<len(raw)<=4096)
    values=conninfo_to_dict(raw.decode('utf-8'))
    expected={'sslrootcert':str(ROOT/CA),'sslcert':str(ROOT/CERT),'sslkey':str(ROOT/KEY)}
    need(all(values.get(k)==v for k,v in expected.items()))
    need((values.get('host'),values.get('port'),values.get('dbname'))==('127.0.0.1','5432',DATABASE))
    public={k:v for k,v in values.items() if k not in ('sslcert','sslkey')}
    public['sslrootcert']='/run/secrets/'+CA
    return {**parse_dsn(make_conninfo(**public).encode('utf-8'),ROLE,DATABASE),**expected}

def database_config(uid,certificate_sha):
    need(uid==REVIEWER_UID and _hex(certificate_sha))
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(d);need(info.st_uid==0 and info.st_gid==uid and stat.S_IMODE(info.st_mode)==0o750 and frozenset(os.listdir(d))==INVENTORY)
        def read(name,limit,mode,gid=None):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1
                    and stat.S_IMODE(a.st_mode)==mode and 0<a.st_size<=limit and (gid is None or a.st_gid==gid))
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mode,a.st_uid,a.st_gid,a.st_nlink,a.st_mtime_ns,a.st_ctime_ns)==
                     (b.st_dev,b.st_ino,b.st_size,b.st_mode,b.st_uid,b.st_gid,b.st_nlink,b.st_mtime_ns,b.st_ctime_ns))
                return raw
            finally:os.close(fd)
        ca=x509.load_pem_x509_certificate(read(CA,65536,0o444))
        cert=x509.load_pem_x509_certificate(read(CERT,65536,0o440,uid))
        key=load_pem_private_key(read(KEY,65536,0o440,uid),password=None)
        need(cert.subject==x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,ROLE)]))
        need(cert.issuer==ca.subject and h(cert.public_bytes(Encoding.DER))==certificate_sha)
        need(cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)==key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        return mtls_dsn(read(DSN,4096,0o440,uid)),cert
    finally:os.close(d)

def native_connection(cfg,cert):
    import psycopg
    db=psycopg.connect(**cfg,autocommit=False)
    try:
        with db.transaction():
            db.execute("SET TRANSACTION READ ONLY")
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            db.execute("SET LOCAL statement_timeout='5s'")
            row=db.execute("""SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial
              FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()""").fetchone()
            need(row in ((DATABASE,ROLE,ROLE,True,'CN='+ROLE,cert.serial_number),(DATABASE,ROLE,ROLE,True,'/CN='+ROLE,cert.serial_number)))
        return db
    except Exception:
        db.close();raise

def reviewer_preflight(db):
    # Generic login/TLS/role isolation, then exact reviewer-specific sole
    # INSERT exception plus one private confirmation function grant.
    verify_connection(db,ROLE,DATABASE,{})
    with db.transaction():
        db.execute('SET TRANSACTION READ ONLY')
        db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
        db.execute("SET LOCAL statement_timeout='5s'")
        need(db.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()==('0','0'))
        funcs=db.execute("""SELECT n.nspname||'.'||p.proname||'('||replace(oidvectortypes(p.proargtypes),' ','')||')'
          FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
          AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1""").fetchall()
        need(funcs==[(CONFIRM,)])
        acl=db.execute("""SELECT n.nspname||'.'||c.relname,
          has_any_column_privilege(current_user,c.oid,'SELECT'),
          has_any_column_privilege(current_user,c.oid,'INSERT'),
          has_any_column_privilege(current_user,c.oid,'UPDATE'),
          has_any_column_privilege(current_user,c.oid,'REFERENCES'),
          has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')
          FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
          AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
               OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')) ORDER BY 1""").fetchall()
        need(acl==[('snapshot_v1.production_usage_receipt',False,True,False,False,False)])
        for sig,dig,definer,vol,grant in PINS:
            need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(dig,definer,vol,'snapshot_owner',True,grant,True))

def main():
    stage='identity'
    try:
        need(os.geteuid()!=0 and len(sys.argv)==1 and os.environ.get('SMARTON_MANAGED_RECEIPT_REVIEW')==ENABLE)
        need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy')
           or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
        stage='review';p,key,response=scoped_review(root_fd(3,131072),root_fd(4,262144))
        stage='mount';cfg,cert=database_config(p['reviewer_uid'],p['reviewer_cert_sha']);identity(p)
        def connect():
            identity(p)
            return native_connection(cfg,cert)
        stage='acl'
        with closing(connect()) as db:reviewer_preflight(db)
        identity(p);e=response.evidence;u=response.usage
        stage='confirm'
        with closing(connect()) as db:
            reviewer_preflight(db)
            with db.transaction():
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='2s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                need(db.execute("SELECT set_config('smarton.tenant',%s,true)",(key.tenant,)).fetchone()==(key.tenant,))
                identity(p)
                need(db.execute("SELECT "+CONFIRM.split('(')[0]+"("+','.join(['%s']*13)+")",
                 (key.tenant,key.subject,key.job_id,e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,
                  e.reply_sha256,response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)).fetchone()==(True,))
        # Existing canonical receipt API, separate transaction. A failed or
        # uncertain commit is HOLD and must not trigger automatic retry.
        stage='receipt';identity(p)
        reviewer=ProductionUsageReviewer(connect,key,lambda candidate:u if candidate==e else None,
                                          expected_database=DATABASE,provider_mode='openai',provider_marker=True)
        need(reviewer(e)==u)
        print(json.dumps({'status':'RECEIPT_COMMITTED','pid':os.getpid(),'uid':os.geteuid(),
            'request_sha':e.request_sha256,'payload_sha':e.payload_sha256,'response_sha':e.response_sha256,
            'reply_sha':e.reply_sha256,'normalized_sha':response.normalized_sha256,'usage':asdict(u),
            'exact_acl':True,'protected_mount':True,'native_mtls':True},sort_keys=True),flush=True)
        return 0
    except Exception as e:
        print(json.dumps({'status':'HOLD','stage':stage,'error':type(e).__name__},sort_keys=True),flush=True)
        return 78

if __name__=='__main__':sys.exit(main())
