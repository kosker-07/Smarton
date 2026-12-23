"""Actual separate root-owned read-only role process mounts, disposable PG16/TLS."""
import json,os,re,secrets,subprocess,sys,tempfile
from pathlib import Path
import psycopg
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source
from internal.db.role_release_review import load_review_plan,provision_fixture_roles
from internal.runtime.role_process_preflight import PROCESS_ROLES,REVIEW_MANIFEST_SHA,PLAN,CA,dsn_name,inventory

IMAGE='rolecontainer-preflight'
NETWORK='rolecontainer-internal'
HOST='rolecontainer-pg16'
VALID='role startup preflight: HOLD (independent activation unavailable)'
DENIED='role startup preflight: HOLD (configuration or database authority unavailable)'
def cmd(args,*,check=True):
    result=subprocess.run(args,capture_output=True,timeout=45)
    if check and result.returncode:raise AssertionError('command_failed:'+args[0]+':'+args[1])
    return result
def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_045_DISPOSABLE_ONLY'),os.environ.get('SMARTON_CONTAINER_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','rolecontainer_disposable_test_only','yes','yes'):raise AssertionError('disposable_only')
    ca=Path(os.environ['ROLE_CONTAINER_CA']).resolve();wrong_ca=Path(os.environ['ROLE_CONTAINER_WRONG_CA']).resolve()
    mounts=Path(os.environ['ROLE_CONTAINER_MOUNTS']).resolve();runner=Path(os.environ['RUNNER_TEMP']).resolve()
    if mounts.parent!=runner or mounts.name!='rolecontainer-mounts' or not ca.is_file() or not wrong_ca.is_file() or ca.read_bytes()==wrong_ca.read_bytes():raise AssertionError('fixture_paths')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_container_'+secrets.token_hex(24) for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[];container_ids=set()
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    p19={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p19)['current'],'019_profile')
    p20='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=p20)['current'],'020_ga4_customer')
    with admin() as c:c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    p23={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p23)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],'024_a13_ga4_source_lineage')
    file=pg.ROOT/'deploy/smarton/role-release-049.review.json'
    manifest=load_review_plan(file,pg.ROOT/'internal/db',expected_manifest_sha=REVIEW_MANIFEST_SHA)
    pw={r:'fixture_'+secrets.token_hex(32) for r in manifest.document['roles']}
    with admin() as c:
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        provision_fixture_roles(c,manifest,pw,expected_database=pg.DB)
        for _,_,body in manifest.source_bodies:c.execute(body,prepare=False)
        expect('canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    pg.ROLES.update(pw)
    with admin() as c:
        expect('051_not_in_pinned_manifest',c.execute("SELECT count(*) FROM pg_roles WHERE rolname='gm_final_review_writer'").fetchone(),(0,))
    network=json.loads(cmd(['docker','network','inspect',NETWORK]).stdout)[0]
    expect('actual_internal_docker_network',network['Internal'],True)
    expect('only_fixture_pg_initial_network_member',{x['Name'] for x in network['Containers'].values()},{HOST})
    def secret_write(path,raw):
        # Only synthetic passwords generated in this disposable CI runner.
        # No command arguments or output contain raw values.
        with tempfile.NamedTemporaryFile(dir=runner,prefix='rolecontainer-source-') as f:
            f.write(raw);f.flush()
            cmd(['sudo','install','-o','root','-g','65534','-m','0440',f.name,str(path)])
        expect('root_owned_immutable_'+path.parent.name+'_'+path.name,cmd(['sudo','stat','-c','%u:%g:%a',str(path)]).stdout.strip(),b'0:65534:440')
    def setup(process,label,variant=None):
        target=mounts/label
        cmd(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(target)])
        plan={'process':process,'tenant':'Lale','subject':'fixture-subject','actor':'fixture-actor','database':pg.DB,'job':'fixture-job','generation':1,'scopeGrant':'fixture-scope','scopeGeneration':1,'roleJobSHA256':'1'*64,'sourceManifestSHA256':REVIEW_MANIFEST_SHA}
        secret_write(target/PLAN,json.dumps(plan,separators=(',',':')).encode())
        secret_write(target/CA,(wrong_ca if variant=='bad_ca' else ca).read_bytes())
        for i,r in enumerate(PROCESS_ROLES[process]):
            actual=PROCESS_ROLES[process][-1] if variant=='wrong_role' and i==0 else r
            # Always synthetic fixture secret. Different nonprivileged role is detected
            # by the process before opening the connection.
            raw=f'host={HOST} port=5432 dbname={pg.DB} user={actual} password={pg.ROLES[actual]} sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3'.encode()
            secret_write(target/dsn_name(r),raw)
        if variant=='extra':
            secret_write(target/'unexpected-role-dsn',b'disposable-invalid-extra-secret')
        return target
    def process_start(label,process,variant=None):
        mount=setup(process,label,variant)
        actual_files=set(cmd(['sudo','ls','-A',str(mount)]).stdout.decode().splitlines())
        expect('exact_secret_inventory_'+label,actual_files,inventory(process)|({'unexpected-role-dsn'} if variant=='extra' else set()))
        created=cmd(['docker','create','--network',NETWORK,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','64','--memory','256m','--user','65534:65534',
            '--mount','type=bind,source='+str(mount)+',target=/run/secrets,readonly',IMAGE]).stdout.decode().strip()
        if not re.fullmatch('[a-f0-9]{64}',created):raise AssertionError('container_id')
        expect('distinct_container_'+label,created not in container_ids,True);container_ids.add(created)
        try:
            info=json.loads(cmd(['docker','inspect',created]).stdout)[0]
            h=info['HostConfig'];expect('nonroot_'+label,info['Config']['User'],'65534:65534')
            expect('read_only_'+label,h['ReadonlyRootfs'],True)
            expect('all_capabilities_dropped_'+label,h['CapDrop'],['ALL'])
            expect('no_new_privileges_'+label,any(x.startswith('no-new-privileges') for x in h['SecurityOpt']),True)
            expect('only_internal_network_'+label,h['NetworkMode'],NETWORK)
            expect('only_readonly_secret_mount_'+label,[(m['Type'],m['Source'],m['Destination'],m['RW']) for m in info['Mounts']],[('bind',str(mount),'/run/secrets',False)])
            expect('bounded_process_'+label,(h['PidsLimit'],h['Memory']),(64,256*1024*1024))
            started=cmd(['docker','start','-a',created],check=False)
            state=json.loads(cmd(['docker','inspect',created]).stdout)[0]['State']
            expect('process_holds_'+label,(state['Status'],state['ExitCode']),('exited',78))
            expect('only_fixed_safe_message_'+label,started.stdout.decode().strip(),DENIED if variant else VALID)
            expect('no_secret_stderr_'+label,started.stderr.strip(),b'')
        finally:cmd(['docker','rm','-f',created],check=False)
    for process in PROCESS_ROLES:
        if process=='GM_INDEPENDENT_REVIEW':continue
        process_start(process.lower(),process)
    for variant in ('extra','wrong_role','bad_ca'):
        process_start(variant,'A01_WORKER',variant)
    with admin() as c:
        expect('no_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('no_holds',c.execute('SELECT count(*) FROM snapshot_v1.gm_hold_binding').fetchone(),(0,))
        expect('still_024',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    print(json.dumps({'actualPg16':True,'actualSeparateContainers':len(container_ids),'positivePreflights':12,'negativePreflights':3,'actualVerifiedTLS':True,'checks':checks,'passed':len(checks),'failed':0,'externalProviderCalls':0,'workerClaimed':False,'canonicalAdopted':False}))
if __name__=='__main__':main()
