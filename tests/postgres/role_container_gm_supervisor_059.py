"""Disposable-only GM review process mounts. No worker/provider authority."""
from dataclasses import asdict
from pathlib import Path
import json,os,re,secrets
import w07_service_harness as pg
from role_container_supervisor_057 import command,secure_write,h
from internal.runtime.role_process_preflight import PLAN,CA,REVIEW_MANIFEST_SHA,dsn_name
SOURCE='gm_final_source_reader';WRITER='gm_final_review_writer'
ROLES={'evidence':(SOURCE,'artifact_evidence_writer'),'review':(SOURCE,'artifact_reviewer','artifact_reader'),'accept':(WRITER,'artifact_reviewer','artifact_reader'),'current':(WRITER,)}
def isolated_gm_review(phase,*,key,parent,evidence,reviewer,proof,verdict,raw,source_items,expect,target=None,current=None):
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_059_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes'):raise AssertionError('fixture only')
    runner=Path(os.environ['RUNNER_TEMP']).resolve();mounts=Path(os.environ['ROLE057_MOUNTS']).resolve()
    if mounts.parent!=runner or mounts.name!='role057-mounts' or phase not in ROLES:raise AssertionError('fixture boundary')
    label='059_GM_'+phase+('_stale' if current is False else '')+'_container'
    root=mounts/('gm-final-'+phase+'-'+secrets.token_hex(8));root.mkdir(mode=0o700)
    secret=root/'secrets';inp=root/'input'
    for p in (secret,inp):command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(p)])
    actor=evidence if phase=='evidence' else reviewer
    plan={'process':'GM_INDEPENDENT_REVIEW','tenant':key.tenant,'subject':key.subject,'actor':actor,'database':pg.DB,
          'job':key.job_id,'generation':key.lease_generation,'scopeGrant':'fixture-gm-review','scopeGeneration':1,
          'roleJobSHA256':parent,'sourceManifestSHA256':REVIEW_MANIFEST_SHA}
    secure_write(secret/PLAN,json.dumps(plan,separators=(',',':')).encode(),runner);secure_write(secret/CA,Path(os.environ['ROLE057_CA']).read_bytes(),runner)
    roles=ROLES[phase]
    for r in roles:
        password=pg.ROLES[r]
        if len(password)<32:raise AssertionError('fixture password length')
        value=f'host=role057-pg16 port=5432 dbname={pg.DB} user={r} password={password} sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3'
        secure_write(secret/dsn_name(r),value.encode(),runner)
    expect(label+'_exact_secret_set',set(command(['sudo','ls','-A',str(secret)]).stdout.decode().splitlines()),{PLAN,CA,*map(dsn_name,roles)})
    entries=[]
    if phase!='current':
        if h(raw)!=parent or len(source_items)!=4:raise AssertionError('exact fixture bytes')
        secure_write(inp/'artifact.json',raw,runner)
        folder=inp/'sources';command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(folder)])
        for k,d,b in source_items:
            if h(b)!=d:raise AssertionError('exact source bytes')
            name=d+'.json';secure_write(folder/name,b,runner);entries.append({'key':asdict(k),'digest':d,'file':name})
    spec={'phase':phase,'producer':key.worker_actor,'evidenceActor':evidence,'reviewer':reviewer,'proof':proof,
          'verdict':verdict,'sources':entries,'target':asdict(target) if target is not None else None,'expectedCurrent':current}
    secure_write(inp/'fixture.json',json.dumps(spec,separators=(',',':')).encode(),runner)
    cid=command(['docker','create','--network','role057-internal','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
       '--pids-limit','64','--memory','256m','--user','65534:65534','--env','SMARTON_059_DISPOSABLE_ONLY=yes',
       '--mount',f'type=bind,source={secret},target=/run/secrets,readonly',
       '--mount',f'type=bind,source={inp},target=/fixture-input,readonly',
       '--entrypoint','/usr/bin/python3','role057-worker-fixture','-B','-m','fixture_gm_review_059']).stdout.decode().strip()
    if not re.fullmatch('[a-f0-9]{64}',cid):raise AssertionError('fixture container id')
    try:
        info=json.loads(command(['docker','inspect',cid]).stdout)[0];hc=info['HostConfig']
        expect(label+'_nonroot_internal_readonly',(info['Config']['User'],hc['NetworkMode'],hc['ReadonlyRootfs'],hc['CapDrop']),('65534:65534','role057-internal',True,['ALL']))
        expect(label+'_no_new_privileges',any(x.startswith('no-new-privileges') for x in hc['SecurityOpt']),True)
        expect(label+'_exact_no_writable_mounts',sorted((m['Destination'],m['RW'],m['Source']) for m in info['Mounts']),sorted([('/run/secrets',False,str(secret)),('/fixture-input',False,str(inp))]))
        started=command(['docker','start','-a',cid],check=False)
        state=json.loads(command(['docker','inspect',cid]).stdout)[0]['State']
        if state['ExitCode']!=0:
            print(json.dumps({'review_child_failed':label,'exitCode':state['ExitCode'],'diagnostic':started.stdout.decode(errors='replace').strip()[:256],'stderrBytes':len(started.stderr)}),flush=True)
            raise AssertionError(label+'_failed')
        data=json.loads(started.stdout.decode().strip())
        expect(label+'_actual_tls_roles',data['actualTlsRoles'],len(roles));expect(label+'_no_external',data['externalProviderCalls'],0)
        if phase!='current':
            expect(label+'_actual_source_proof',data['sourceProofSHA'],proof);expect(label+'_exact_verdict',data['verdictSHA'],verdict)
        return data['result']
    finally:command(['docker','rm','-f',cid],check=False)
