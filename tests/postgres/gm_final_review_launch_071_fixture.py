"""Disposable exact same-chain review launcher integration adapter (not production)."""
from pathlib import Path
from hashlib import sha256
import json,os,re,secrets,time
import w07_service_harness as pg
from role_container_supervisor_057 import command,secure_write,h
from internal.runtime.gm_final_review_launch import AUTH,CA,PHASES,dsn_name
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
PIN='5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270'
PHASE={'evidence':'GM_FINAL_EVIDENCE','review':'GM_FINAL_PASS','accept':'GM_FINAL_ACCEPT','current':'GM_FINAL_CURRENT'}
ENTRY="""import os,json
from pathlib import Path
from internal.runtime.gm_final_review_launch import run_once,persist_handoff
assert os.getenv('SMARTON_071_DISPOSABLE_ONLY')=='yes'
m=Path('/app/deploy/smarton/role-release-069.review.json').read_bytes()
crash=os.getenv('SMARTON_072_CRASH_FIXTURE','')
assert crash in ('','before_accept','after_accept')
if crash=='before_accept':
    # Fixture-only interruption exactly at DB accept call after durable intent.
    from internal.runtime.gm_final_review import GMFinalReview
    def interrupt(*args,**kwargs):raise RuntimeError('fixture interruption before DB accept')
    GMFinalReview.accept=interrupt
try:
    result=run_once(root=Path('/run/secrets'),artifact_dir=Path('/run/review-input'),manifest_raw=m,manifest_pin=%r,result_dir=Path('/run/review-result'))
    if result.handoff is not None and crash!='after_accept':persist_handoff(Path('/run/review-result'),result.handoff)
    print(json.dumps({'status':result.status,'handoff':result.handoff is not None and crash!='after_accept'}),flush=True)
except Exception as exc:
    # Sterile diagnostics, no plan/DSN or artifact contents.
    from internal.runtime.gm_review_role_boundary import StartupBlocked
    print(json.dumps({'status':'HOLD','handoff':False,'diagnostic':type(exc).__name__,'fixedReason':str(exc) if type(exc)is StartupBlocked else 'review_denied'}),flush=True)
""" % PIN
def isolated_gm_review(phase,*,key,parent,evidence,reviewer,proof,verdict,raw,source_items,expect,target=None,current=None,handoff_sink=None):
    if os.getenv('SMARTON_072_DISPOSABLE_ONLY')!='yes' or (phase=='accept' and not callable(handoff_sink)):raise AssertionError('072 fixture only')
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_071_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes'):raise AssertionError('071 fixture only')
    runner=Path(os.environ['RUNNER_TEMP']).resolve();mounts=Path(os.environ['ROLE057_MOUNTS']).resolve()
    if mounts.parent!=runner or mounts.name!='role057-mounts' or phase not in PHASE:raise AssertionError('fixture boundary')
    if sha256((pg.ROOT/'deploy/smarton/role-release-069.review.json').read_bytes()).hexdigest()!=PIN:raise AssertionError('exact 069 fixture manifest')
    label='071_GM_'+phase+('_stale' if current is False else '')
    root=mounts/('gm-review-launch-'+phase+'-'+secrets.token_hex(8));root.mkdir(mode=0o700)
    secret=root/'secrets';inp=root/'input';out=root/'output'
    for p in (secret,inp):command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(p)])
    if phase=='accept':command(['sudo','install','-d','-o','65534','-g','65534','-m','0700',str(out)])
    plan={'process':PHASE[phase],'tenant':key.tenant,'subject':key.subject,'producer':key.worker_actor,'evidenceActor':evidence,'reviewer':reviewer,'database':pg.DB,'job':key.job_id,'generation':key.lease_generation,'draftSHA256':parent,'sourceManifestSHA256':PIN,'expiresAt':int(time.time())+240}
    secure_write(secret/AUTH,json.dumps(plan,separators=(',',':')).encode(),runner);secure_write(secret/CA,Path(os.environ['ROLE057_CA']).read_bytes(),runner)
    roles=PHASES[PHASE[phase]]
    for r in roles:
        password=pg.ROLES[r]
        if len(password)<32:raise AssertionError('fixture password length')
        value=f'host=role057-pg16 port=5432 dbname={pg.DB} user={r} password={password} sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3'
        secure_write(secret/dsn_name(r),value.encode(),runner)
    expect(label+'_exact_secret_set',set(command(['sudo','ls','-A',str(secret)]).stdout.decode().splitlines()),{AUTH,CA,*map(dsn_name,roles)})
    if phase!='current':
        if h(raw)!=parent or len(source_items)!=4:raise AssertionError('exact fixture bytes')
        secure_write(inp/'artifact.json',raw,runner)
        folder=inp/'sources';command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(folder)])
        for k,d,b in source_items:
            if h(b)!=d:raise AssertionError('exact source bytes')
            secure_write(folder/(d+'.json'),b,runner)
    mounts_expected=[('/run/secrets',False,str(secret)),('/run/review-input',False,str(inp))]
    if phase=='accept':mounts_expected.append(('/run/review-result',True,str(out)))
    def once(suffix,*,negative=False,crash=None):
        cmd=['docker','create','--network','role057-internal','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','64','--memory','256m','--user','65534:65534','--env','SMARTON_071_DISPOSABLE_ONLY=yes']
        if crash is not None:cmd+=['--env','SMARTON_072_CRASH_FIXTURE='+crash]
        for dest,rw,path in mounts_expected:cmd+=['--mount',f'type=bind,source={path},target={dest}'+('' if rw else ',readonly')]
        cmd+=['--entrypoint','/usr/local/bin/python3','smarton071-review','-B','-c',ENTRY]
        cid=command(cmd).stdout.decode().strip();assert re.fullmatch('[a-f0-9]{64}',cid)
        try:
            info=json.loads(command(['docker','inspect',cid]).stdout)[0];hc=info['HostConfig']
            expect(label+suffix+'_actual_nonroot_internal_readonly',(info['Config']['User'],hc['NetworkMode'],hc['ReadonlyRootfs'],hc['CapDrop']),('65534:65534','role057-internal',True,['ALL']))
            expect(label+suffix+'_actual_no_new_privileges',any(x.startswith('no-new-privileges') for x in hc['SecurityOpt']),True)
            expect(label+suffix+'_actual_exact_mounts',sorted((m['Destination'],m['RW'],m['Source']) for m in info['Mounts']),sorted(mounts_expected))
            started=command(['docker','start','-a',cid],check=False);state=json.loads(command(['docker','inspect',cid]).stdout)[0]['State']
            if state['ExitCode']!=0:
                print(json.dumps({'fixture071_failure':label+suffix,'exit':state['ExitCode'],'stderrBytes':len(started.stderr)}),flush=True)
                raise AssertionError(label+'_failed')
            result=json.loads(started.stdout.decode().strip())
            status={'evidence':'EVIDENCE','review':'PASS','accept':'ACCEPTED_CURRENT','current':'CURRENT' if current else 'HOLD'}[phase]
            if negative:
                expect(label+suffix+'_actual_denied',(result.get('status'),result.get('handoff')),('HOLD',False))
                return None
            if crash=='after_accept':
                expect(label+suffix+'_actual_accepted_no_handoff',result,{'status':'ACCEPTED_CURRENT','handoff':False})
                return None
            if result!={'status':status,'handoff':phase=='accept'}:print(json.dumps({'fixture072_phase':label,'status':result.get('status'),'diagnostic':result.get('diagnostic'),'fixedReason':result.get('fixedReason')}),flush=True)
            expect(label+suffix+'_actual_review_phase',result,{'status':status,'handoff':phase=='accept'})
            descriptor=None
            if phase=='accept':
                descriptor=json.loads(command(['sudo','cat',str(out/'handoff.json')]).stdout)
                expected={k:plan[k] for k in ('tenant','subject','producer','reviewer','database','job','generation','draftSHA256','sourceManifestSHA256','expiresAt')}
                expected['process']='GM_CUSTOMER_DRAFT_PROJECTOR'
                expect(label+suffix+'_exact_069_handoff',descriptor,expected)
                # Existing projector parser independently validates the descriptor.
                from internal.runtime.gm_projector_launch import read_plan
                p=read_plan(json.dumps(descriptor).encode(),PIN)
                expect(label+suffix+'_producer_digest_bound',(p.key,p.digest,p.reviewer),(key,parent,reviewer))
            return descriptor
        finally:command(['docker','rm','-f',cid],check=False)
    if phase=='evidence':
        # Actual launcher negatives before any receipt can be recorded.
        secure_write(secret/AUTH,json.dumps({**plan,'expiresAt':int(time.time())-1},separators=(',',':')).encode(),runner)
        once('_expired_authorization',negative=True)
        secure_write(secret/AUTH,json.dumps(plan,separators=(',',':')).encode(),runner)
        secure_write(secret/'unexpected-dsn',b'fixture-denied',runner)
        once('_extra_secret',negative=True)
        command(['sudo','rm','-f',str(secret/'unexpected-dsn')])
        secure_write(inp/'artifact.json',raw+b' ',runner)
        once('_tampered_parent',negative=True)
        secure_write(inp/'artifact.json',raw,runner)
    def admin_state():
        with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB) as c:
            q=c.execute("SELECT state,revision,reviewer,draft_sha256 FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s",(key.tenant,key.subject,key.job_id)).fetchone()
            events=c.execute("SELECT count(*) FROM snapshot_v1.queue_event WHERE tenant_id=%s AND subject=%s AND request_key=%s",(key.tenant,key.subject,key.job_id)).fetchone()[0]
            receipts=c.execute("SELECT receipt_id,digest,actor_id,target_producer,target_sha256 FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_subject=%s AND job_key=%s AND generation=%s AND receipt_id IN (%s,%s) ORDER BY receipt_id",(key.tenant,key.subject,key.job_id,key.lease_generation,'gm-final-proof-'+parent[:24],'gm-final-verdict-'+parent[:24])).fetchall()
            return q,events,receipts
    def output_write(name,raw_bytes):
        # Deliberate disposable crash/tamper simulation, not a runtime write path.
        import tempfile
        with tempfile.NamedTemporaryFile(dir=runner,prefix='071-output-fixture-') as f:
            f.write(raw_bytes);f.flush();command(['sudo','install','-o','65534','-g','65534','-m','0600',f.name,str(out/name)])
    if phase=='accept':
        secure_write(secret/AUTH,json.dumps({**plan,'producer':'wrong-producer'},separators=(',',':')).encode(),runner)
        once('_wrong_producer',negative=True)
        secure_write(secret/AUTH,json.dumps(plan,separators=(',',':')).encode(),runner)
        before=admin_state();expect(label+'_preaccept_state',before[0][0],'REVIEW_PENDING')
        once('_crash_before_commit',negative=True,crash='before_accept')
        expect(label+'_crash_before_commit_no_mutations',admin_state(),before)
        intent_bytes=command(['sudo','cat',str(out/'accept.intent')]).stdout
        intent=json.loads(intent_bytes)
        expect(label+'_precommit_exact_intent_proof_verdict',(intent['proofSHA256'],intent['verdictSHA256']),(proof,verdict))
        expect(label+'_precommit_intent_producer_digest',(intent['descriptor']['producer'],intent['descriptor']['draftSHA256']),(key.worker_actor,parent))
        expect(label+'_precommit_no_handoff',command(['sudo','test','-e',str(out/'handoff.json')],check=False).returncode,1)
        once('_crash_after_commit',crash='after_accept')
        accepted=admin_state()
        expect(label+'_one_actual_accept_revision',(accepted[0][0],accepted[0][1],accepted[0][2],accepted[0][3],accepted[1]),('ACCEPTED',before[0][1]+1,reviewer,parent,before[1]+1))
        expect(label+'_crash_after_commit_no_handoff',command(['sudo','test','-e',str(out/'handoff.json')],check=False).returncode,1)
        expect(label+'_durable_intent_after_commit',command(['sudo','cat',str(out/'accept.intent')]).stdout,intent_bytes)
        # An accepted DB row without the exact prior producer-bound durable intent may not mint handoff.
        command(['sudo','rm','-f',str(out/'accept.intent')]);once('_accepted_missing_intent',negative=True)
        output_write('accept.intent',json.dumps({**intent,'descriptor':{**intent['descriptor'],'producer':'wrong-producer'}},separators=(',',':')).encode())
        once('_accepted_tampered_intent',negative=True)
        output_write('accept.intent',intent_bytes)
        secure_write(secret/AUTH,json.dumps({**plan,'expiresAt':int(time.time())-1},separators=(',',':')).encode(),runner)
        once('_accepted_expired_authorization',negative=True)
        secure_write(secret/AUTH,json.dumps(plan,separators=(',',':')).encode(),runner)
        expect(label+'_denials_no_handoff_or_mutation',(command(['sudo','test','-e',str(out/'handoff.json')],check=False).returncode,admin_state()),(1,accepted))
        first=once('')
        second=once('_replay')
        expect(label+'_actual_identical_handoff_replay',second,first)
        expect(label+'_actual_idempotent_no_db_mutations',admin_state(),accepted)
    else:
        first=once('')
        if phase in ('evidence','review'):once('_replay')
    # Independently read real proof/verdict metadata from canonical reviewer
    # role in disposable host; review container never got extra credentials.
    if phase!='current':
        def factory(r):return lambda:pg.connect(r,pg.ROLES[r],db=pg.DB)
        art=ArtifactAuthority(*(factory(r) for r in ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')),expected_database=pg.DB)
        j=ArtifactJob(key.subject,key.job_id,key.lease_generation);actor=ArtifactActor(key.tenant,reviewer,'A15',True)
        p=art.read(actor,j,'gm-final-proof-'+parent[:24])
        if phase=='accept':
            # Canonical A15 read after ACCEPTED is deliberately unavailable.
            # Fixture-only admin reads already-verified immutable metadata
            # for exact evidence/count; no runtime privilege is added.
            expect(label+'_canonical_A15_postaccept_read_denied',p,None)
            v=art.read(actor,j,'gm-final-verdict-'+parent[:24]);expect(label+'_canonical_A15_postaccept_verdict_denied',v,None)
            receipts=admin_state()[2]
            expected_receipts=[('gm-final-proof-'+parent[:24],proof,evidence,key.worker_actor,parent),('gm-final-verdict-'+parent[:24],verdict,reviewer,key.worker_actor,parent)]
            expect(label+'_actual_exact_receipts_no_duplicate',receipts,expected_receipts)
            expect(label+'_actual_proof_digest',receipts[0][1],proof)
            expect(label+'_actual_verdict_digest',receipts[1][1],verdict)
        else:
            expect(label+'_actual_proof_digest',p.digest if p else None,proof)
            if phase!='evidence':
                v=art.read(actor,j,'gm-final-verdict-'+parent[:24]);expect(label+'_actual_verdict_digest',v.digest if v else None,verdict)
    if phase=='accept':
        expect(label+'_handoff_after_actual_proof_verdict',type(first)is dict,True)
        handoff_sink(first)
    return {'evidence':'registered','review':'registered','accept':True,'current':current}[phase]
