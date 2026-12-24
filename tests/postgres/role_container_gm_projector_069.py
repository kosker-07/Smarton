"""Disposable actual 069 projector process; no provider, no production."""
from pathlib import Path
from hashlib import sha256
import json,os,re,secrets,time
from psycopg.errors import InsufficientPrivilege
import w07_service_harness as pg
from role_container_supervisor_057 import command,secure_write,h
from internal.runtime.gm_projector_launch import AUTH,CA,DSN,ROLE,SIG,read_plan
PIN='5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270'
OLD='snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,bytea)'
ENTRY="""import json,os
from pathlib import Path
from internal.runtime.gm_projector_launch import run_once,Hold
assert os.getenv('SMARTON_072_DISPOSABLE_ONLY')=='yes'
m=Path('/app/deploy/smarton/role-release-069.review.json').read_bytes()
try:
    ok=run_once(root=Path('/run/secrets'),artifact_dir=Path('/run/approved-draft'),manifest_raw=m,manifest_pin=%r)
    assert type(ok)is bool
    status='PROJECTED' if ok else 'REJECTED'
except Hold:
    status='HOLD'
print(json.dumps({'status':status}),flush=True)
""" % PIN

def project_accepted_069(shared,key,parent,reviewer,private_read,*,descriptor,expected=True,label='072_current'):
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_072_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes'):raise AssertionError('072 disposable only')
    runner=Path(os.environ['RUNNER_TEMP']).resolve();mounts=Path(os.environ['ROLE057_MOUNTS']).resolve()
    if mounts.parent!=runner or mounts.name!='role057-mounts' or type(expected)is not bool or not re.fullmatch(r'[A-Za-z0-9_]+',label):raise AssertionError('072 projector fixture boundary')
    if sha256((pg.ROOT/'deploy/smarton/role-release-069.review.json').read_bytes()).hexdigest()!=PIN:raise AssertionError('exact 069 manifest')
    db,admin,expect=(shared[k] for k in ('db','admin','expect'))
    expect(label+'_actual_071_descriptor',descriptor,shared['071_projection_handoff'])
    expect(label+'_actual_071_canonical_handoff_sha',h(json.dumps(descriptor,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')),shared['071_projection_handoff_sha256'])
    p=read_plan(json.dumps(descriptor,separators=(',',':')).encode(),PIN)
    expect(label+'_exact_descriptor_identity',(p.key,p.digest,p.reviewer,p.database),(key,parent,reviewer,pg.DB))
    if p.expires-time.time()<=15:raise AssertionError('072 projector requires current 071 descriptor')
    raw=private_read(key,parent);expect(label+'_exact_private_digest',type(raw)is bytes and h(raw)==parent,True)
    password=pg.ROLES[ROLE]
    if len(password)<32:raise AssertionError('072 role password length')
    def count():
        with admin() as c:return c.execute('SELECT count(*) FROM snapshot_v1.gm_customer_draft_projection WHERE tenant_id=%s AND subject=%s AND job_id=%s AND generation=%s',(key.tenant,key.subject,key.job_id,key.lease_generation)).fetchone()[0]
    with db(ROLE) as c:
        expect(label+'_actual_single_function_acl',c.execute("SELECT has_function_privilege(current_user,%s,'EXECUTE'),has_function_privilege(current_user,%s,'EXECUTE'),current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error'),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())",(SIG,OLD)).fetchone(),(True,False,'0','0',True))
    def once(plan,status,suffix):
        prefix=label+'_'+suffix; root=mounts/('gm-projector-'+secrets.token_hex(8));root.mkdir(mode=0o700)
        secret=root/'secrets';inp=root/'input'
        for q in (secret,inp):command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(q)])
        secure_write(secret/AUTH,json.dumps(plan,separators=(',',':')).encode(),runner)
        secure_write(secret/CA,Path(os.environ['ROLE057_CA']).read_bytes(),runner)
        value=f'host=role057-pg16 port=5432 dbname={pg.DB} user={ROLE} password={password} sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3'
        secure_write(secret/DSN,value.encode(),runner);secure_write(inp/'artifact.json',raw,runner)
        expect(prefix+'_exact_writer_only_secret_set',set(command(['sudo','ls','-A',str(secret)]).stdout.decode().splitlines()),{AUTH,CA,DSN})
        expect(prefix+'_exact_single_artifact_mount',set(command(['sudo','ls','-A',str(inp)]).stdout.decode().splitlines()),{'artifact.json'})
        cid=command(['docker','create','--network','role057-internal','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','64','--memory','256m','--user','65534:65534','--env','SMARTON_072_DISPOSABLE_ONLY=yes','--mount',f'type=bind,source={secret},target=/run/secrets,readonly','--mount',f'type=bind,source={inp},target=/run/approved-draft,readonly','--entrypoint','/usr/local/bin/python3','smarton069-projector','-B','-c',ENTRY]).stdout.decode().strip()
        assert re.fullmatch('[a-f0-9]{64}',cid)
        try:
            info=json.loads(command(['docker','inspect',cid]).stdout)[0];hc=info['HostConfig']
            expect(prefix+'_actual_nonroot_internal_readonly',(info['Config']['User'],hc['NetworkMode'],hc['ReadonlyRootfs'],hc['CapDrop']),('65534:65534','role057-internal',True,['ALL']))
            expect(prefix+'_actual_no_new_privileges',any(x.startswith('no-new-privileges') for x in hc['SecurityOpt']),True)
            expect(prefix+'_actual_exact_no_writable_mounts',sorted((x['Destination'],x['RW'],x['Source']) for x in info['Mounts']),sorted([('/run/secrets',False,str(secret)),('/run/approved-draft',False,str(inp))]))
            expect(prefix+'_actual_no_ambient_provider',not any(x.split('=',1)[0].startswith(('PG','OPENAI_','SMARTON_PROVIDER','SMARTON_VAULT')) for x in info['Config']['Env']),True)
            started=command(['docker','start','-a',cid],check=False);state=json.loads(command(['docker','inspect',cid]).stdout)[0]['State']
            if state['ExitCode']!=0:
                print(json.dumps({'fixture072_projector_failure':prefix,'exit':state['ExitCode'],'stderrBytes':len(started.stderr)}),flush=True);raise AssertionError(prefix+'_failed')
            expect(prefix+'_actual_result',json.loads(started.stdout.decode().strip()),{'status':status})
            return status=='PROJECTED'
        finally:command(['docker','rm','-f',cid],check=False)
    if expected:
        expect(label+'_before_projection_empty',count(),0)
        try:
            with db(ROLE) as c:c.execute('SELECT snapshot_v1.project_gm_customer_draft(%s,%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,parent,reviewer,raw))
        except InsufficientPrivilege:expect(label+'_old_direct_writer_denied',True,True)
        else:raise AssertionError('old direct writer callable')
        with db(ROLE) as c:
            expect(label+'_expired_direct_SQL_denied',c.execute('SELECT snapshot_v1.project_gm_customer_draft(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,parent,key.worker_actor,reviewer,0,raw)).fetchone(),(False,))
        wrong=dict(descriptor,producer='wrong-producer')
        if wrong['producer'] in (key.worker_actor,key.subject,reviewer):raise AssertionError('fixture actor collision')
        expect(label+'_wrong_producer_same_bytes_denied',once(wrong,'REJECTED','wrong_producer'),False)
        expect(label+'_expired_mount_denied',once(dict(descriptor,expiresAt=0),'HOLD','expired'),False)
        expect(label+'_negative_processes_leave_projection_absent',count(),0)
        expect(label+'_actual_accepted_projection',once(descriptor,'PROJECTED','accepted'),True)
        expect(label+'_one_projection_after_commit',count(),1)
        expect(label+'_independent_process_replay',once(descriptor,'PROJECTED','replay'),True)
        expect(label+'_replay_no_duplicate',count(),1)
        return True
    expect(label+'_current_descriptor_not_expired',p.expires>time.time(),True)
    expect(label+'_stale_exact_source_projection_denied',once(descriptor,'REJECTED','stale'),False)
    expect(label+'_stale_no_duplicate_projection_row',count(),1)
    return False
