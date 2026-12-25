"""Actual separate UID GM commitment broker over the six accepted source bytes."""
import json,os,sys,time,subprocess
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import psycopg
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from customer_run_case import _logins
from internal.runtime.gm_commitment_broker_proposal import Enrollment,SourceIdentity
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.openai_transport import _payload
from internal.skills.role_attempts import _digest

_FIXTURE=None
def fixture(store,expected_raw):
    global _FIXTURE
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_OPENAI_MATERIALIZE_ONLY')=='yes'
    _FIXTURE=(store.path,expected_raw)
def supervisor(mode,data,timeout=220):
    script=Path(__file__).with_name('gm_openai_materialize_supervisor.py')
    res=subprocess.run(['sudo','-n',sys.executable,str(script),mode],input=json.dumps(data),text=True,capture_output=True,timeout=timeout)
    if res.returncode!=0 or res.stderr:raise AssertionError('materialization supervisor failed')
    return json.loads(res.stdout) if res.stdout.strip() else None
def prepare_store(files):
    assert _FIXTURE is not None
    path,_=_FIXTURE
    out=supervisor('--prepare',dict(source_path=str(path),files=[[x[1],x[2]] for x in files]))
    assert out['actual_digest_verified'] is True and out['files']==4;return out
def run(admin,db,authority,plan,raw_scope,base_sha,custody_sha,material,raw_checks):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_OPENAI_MATERIALIZE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    assert authority.provider=='openai' and authority.max_input_tokens==10000 and authority.max_output_tokens==1000
    k=authority.key;checks=[]
    def check(n,a,b):
        assert n not in checks and a==b,(n,a,b)
        checks.append(n)
    mig=pg.ROOT/'internal/db';source='gm_plan_projector';custody='gm_openai_storage_reader';durable=os.getenv('SMARTON_GM_OPENAI_DURABLE_COMMIT_ONLY')=='yes'
    payload_binding=None
    try:
        with admin() as c:
            _logins(c,(custody,))
            for role in (source,custody):
                c.execute('ALTER ROLE '+role+' SET log_parameter_max_length=0')
                c.execute('ALTER ROLE '+role+' SET log_parameter_max_length_on_error=0')
            c.commit()
            c.execute((mig/'gm_openai_materialize_v1.proposal.sql').read_text(),prepare=False);c.commit()
            if durable:c.execute((mig/'gm_openai_commitment_record_v1.proposal.sql').read_text(),prepare=False);c.commit()
            if os.getenv('SMARTON_GM_OPENAI_PAYLOAD_CUSTODY_ONLY')=='yes':
                assert durable;payload_binding=supervisor('--prepare-payload',{})
                c.execute((mig/'gm_openai_payload_custody_v1.proposal.sql').read_text(),prepare=False);c.commit()
                c.execute('INSERT INTO gm_openai_payload_custody_v1.binding VALUES(%s,%s,%s,%s)',(raw_scope,payload_binding['device'],payload_binding['inode'],payload_binding['uid']));c.commit()
            check('actual_exact_materialize_prerequisites',c.execute('SELECT gm_openai_materialize_v1.pins()').fetchone(),(True,))
            raw=c.execute('SELECT plan_sha,base_sha,custody_sha,tenant,expiry,source_uid,storage_uid,store_device,store_inode,seal,source_tuple,authority_sha,sources FROM gm_raw_openai_purpose_v1.enrollment').fetchone()
            assert (raw[0],raw[1],raw[2],raw[3],raw[5:9])==(plan[0],base_sha,custody_sha,k.tenant,(42001,42002,material['device'],material['inode']))
            check('actual_materialize_bound_projected_authority',raw[11],_digest(authority))
            c.execute('INSERT INTO gm_openai_materialize_v1.source_marker VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(raw_scope,*raw[:9]));c.commit()
            check('source_custody_worker_ACL_independent',c.execute("""SELECT NOT has_schema_privilege('role_attempt_runtime','gm_openai_materialize_v1','USAGE'),
             NOT has_schema_privilege('gm_openai_storage_reader','profile_v1','USAGE'),
             NOT has_function_privilege('gm_plan_projector','profile_v1.gm_openai_materialize_payloads(text)','EXECUTE'),
             NOT has_function_privilege('gm_openai_storage_reader','gm_openai_materialize_v1.source_rows(text)','EXECUTE'),
             NOT has_function_privilege('gm_plan_projector','gm_openai_materialize_v1.custody_register(text)','EXECUTE')""").fetchone(),(True,True,True,True,True))
        with db(custody) as c:
            check('custody_no_source_no_registration',c.execute('SELECT gm_openai_materialize_v1.custody_register(%s)',(raw_scope,)).fetchone(),(False,))
            check('custody_no_source_no_file_authority',c.execute('SELECT gm_openai_materialize_v1.custody_file_allowed(%s,%s,%s,%s)',(raw_scope,'A01_competitor_profile','wrong.json','0'*64)).fetchone(),(False,))
        with db(source) as c:
            args=(raw_scope,base_sha,plan[0],raw[9],raw[10],raw[11],42001,42002,material['device'],material['inode'],raw[4],min(raw[4],int(time.time())+60),
              k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,authority.scope_grant_id,authority.provider,authority.model,Jsonb(raw[12]))
            stmt='SELECT gm_openai_materialize_v1.binding_exact('+','.join(['%s']*len(args))+')'
            check('actual_immutable_scope_binding',c.execute(stmt,args).fetchone(),(True,))
            check('wrong_scope_authority_digest_denied',c.execute(stmt,args[:5]+('0'*64,)+args[6:]).fetchone(),(False,))
            check('wrong_store_inode_denied',c.execute(stmt,args[:9]+(args[9]+1,)+args[10:]).fetchone(),(False,))
            wrong=json.loads(json.dumps(raw[12]));wrong[0][3]='unbound-other-job'
            check('wrong_source_identity_denied',c.execute(stmt,args[:-1]+(Jsonb(wrong),)).fetchone(),(False,))
            check('source_raw_before_actual_custody_denied',c.execute('SELECT * FROM gm_openai_materialize_v1.source_rows(%s)',(raw_scope,)).fetchall(),[])
        # Independent expected digests from actual accepted original fixture
        # sources (two real profile DB byte strings + four retained role bytes).
        _,actual=_FIXTURE; manifest,content=_reviewed()
        refs=authority.role_job.inputs
        def evidence(key,i):
            r=next(x for x in refs if x.id==i);b=actual[r.kind];assert sha256(b).hexdigest()==r.digest
            return ApprovedEvidence(k.tenant,r.id,r.digest,b,True,'openai',authority.scope_grant_id)
        def never(*a,**kw):raise AssertionError('provider/execution prohibited')
        co=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({authority.model})},current=never,evidence=evidence,claim=never,finish=never,transport=never,audit=lambda _:True,enable_gm_strategy_v2=True,provider='openai')
        _,expected=co._prepare(k,authority);expected_payload=sha256(_payload(expected)).hexdigest()
        expiry=min(raw[4],authority.lease_until) if os.getenv('SMARTON_GM_OPENAI_POSITIVE_HOLD_ONLY')=='yes' else min(raw[4],authority.lease_until,int(time.time())+160)
        assert expiry>time.time()+45
        e=Enrollment(k,authority.scope_grant_id,source,'source-'+raw_scope,'owner-'+raw_scope,'storage-'+raw_scope,'openai',authority.model,raw[9],raw[10],expiry,tuple(SourceIdentity(*x) for x in raw[12]),_digest(authority))
        ca=Path(os.environ['ROLE052_TEST_CA']).read_text()
        scope=dict(record_commitment=durable,payload_binding=payload_binding,database=pg.DB,host=pg.HOST,port=int(pg.PORT),scope_sha=raw_scope,expiry=raw[4],enrollment=asdict(e),authority=asdict(authority),store_path=material['path'],ca_sha256=sha256(ca.encode('ascii')).hexdigest(),
          metadata=dict(base_sha=base_sha,plan_sha=plan[0],source_uid=42001,custody_uid=42002,store_device=material['device'],store_inode=material['inode']),
          custody=dict(storage_approver='gm_openai_raw_storage_approver',source_approver='gm_openai_raw_source_approver',owner_approver='gm_openai_raw_owner_approver',custodian_principal=custody,store_device=material['device'],store_inode=material['inode'],store_uid=42002,expires_at=raw[4]))
        result=supervisor('--run',dict(scope=scope,source_password=pg.ROLES[source],custody_password=pg.ROLES[custody],ca=ca))
        if not result.get('exit_success'):raise AssertionError(('actual separate UID broker failure',result))
        check('actual_clean_exec_separate_UIDs',(result['actual_separate_UIDs'],result['clean_exec']), (True,True))
        by={x['side']:x for x in result['results']};s=by['source'];v=by['custody']
        check('actual_broker_two_profile_four_private_source_bytes',(s['ok'],s['source_profile_rows'],s['custody_files'],v['ok'],v['custody_files'],s['private_store_denied'],v['private_store_owner']), (True,2,4,True,4,True,True))
        check('actual_exact_canonical_GM_request_payload_commitment',s['commitment'],dict(request_sha256=expected.request_sha256,payload_sha256=expected_payload,projected_authority_sha256=_digest(authority),source_tuple_sha256=e.source_tuple,seal_sha256=e.seal,expires_at=e.expires_at,execution_authorized=False))
        check('no_raw_to_worker',(s['raw_emitted_to_worker'],v['raw_emitted_to_worker']),(False,False))
        with admin() as c:
            check('actual_durable_profile_emission_and_four_custody_receipts',c.execute("""SELECT (SELECT count(*) FROM gm_openai_materialize_v1.profile_emission),(SELECT count(*) FROM gm_openai_materialize_v1.file_receipt),(SELECT count(*) FROM gm_openai_materialize_v1.registration WHERE finished_at IS NOT NULL)""").fetchone(),(1,4,1))
            check('no_GM_hold_attempt_dispatch_usage',c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.gm_hold_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,)*6).fetchone(),(0,0,0,0,0,0))
        if durable:
            check('source_metadata_commitment_committed',s['durable_commitment'],True)
            with admin() as c:
                check('actual_exact_durable_request_payload_authority_schema',c.execute('SELECT scope_sha,authority_sha,schema_sha,request_sha,payload_sha,expiry FROM gm_openai_commitment_v1.commitment').fetchone(),
                  (raw_scope,_digest(authority),sha256(expected.schema_json).hexdigest(),expected.request_sha256,expected_payload,e.expires_at))
                check('worker_no_durable_commitment_schema',c.execute("SELECT NOT has_schema_privilege('role_attempt_runtime','gm_openai_commitment_v1','USAGE')").fetchone(),(True,))
        with db(source) as c:check('actual_new_source_transaction_replay_denied',c.execute('SELECT gm_openai_materialize_v1.source_enter(%s)',(raw_scope,)).fetchone(),(False,))
        with db(custody) as c:check('actual_registration_replay_denied',c.execute('SELECT gm_openai_materialize_v1.custody_register(%s)',(raw_scope,)).fetchone(),(False,))
        if payload_binding is not None:
            check('protected_broker_payload_committed',s['payload_custody_recorded'],True)
            probe=supervisor('--verify-payload',dict(binding=payload_binding,scope=raw_scope,digest=expected_payload))
            check('fresh_broker_uid_exact_payload_and_worker_custody_denial',(probe['custody'],probe['worker']),('denied','denied'))
            with admin() as c:
                check('actual_durable_payload_custody_receipt',c.execute('SELECT payload_sha,device,inode,size_bytes,owner_uid FROM gm_openai_payload_custody_v1.receipt WHERE scope_sha=%s',(raw_scope,)).fetchone(),(expected_payload,*probe['receipt']))
                check('worker_no_payload_receipt_schema',c.execute("SELECT NOT has_schema_privilege('role_attempt_runtime','gm_openai_payload_custody_v1','USAGE')").fetchone(),(True,))
        if os.getenv('SMARTON_GM_OPENAI_POSITIVE_HOLD_ONLY')=='yes':
            from gm_openai_commit_hold_case import run as positive_hold
            positive_hold(admin,db,authority,raw_scope,checks,payload_binding=payload_binding,ca=ca)
            return
        print(json.dumps(dict(gm_openai_materialize_pg16=True,passed=len(checks),checks=checks,prior_raw_checks=len(raw_checks),actual_source_profile_rows=2,actual_private_file_rows=4,external_provider_calls=0,gm_dispatch_rows=0,hold_authorized=False,execution_authorized=False,raw_emitted_to_worker=False)),flush=True)
    finally:
        # Only this disposable root-owned copy, original historical store preserved.
        if payload_binding is not None:supervisor('--cleanup-payload',dict(binding=payload_binding),timeout=30)
        if os.path.exists(material['path']):supervisor('--cleanup',{'path':material['path']},timeout=30)


