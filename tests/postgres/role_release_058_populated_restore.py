"""Disposable 049 two-cluster populated release-candidate proof.
No canonical ledger adoption, production data, provider or deployment.
"""
import json,os,secrets,stat,subprocess,sys,tempfile
from pathlib import Path
from hashlib import sha256
import psycopg
from psycopg import sql
import w07_service_harness as pg
from internal.db.role_release_review import load_review_plan,capture_catalog,provision_fixture_roles
from internal.db.migration_authority import _catalog_fingerprint
from internal.db.profile_migration import _profile_catalog,_provision_profile_roles,_scram
from internal.db.a13_migration import _provision as provision_a13,ROLES as A13_ROLES
from internal.recovery.quarantine import RecoveryQuarantine
from internal.runtime.worker_authority import PrivateDraftStore
from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.ga4_extended_customer_repository import CustomerGA4ExtendedRepository
from internal.runtime.gm_final_review import GMFinalReview
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from internal.runtime.gm_input_repository import GMInputRepository
from internal.runtime.profile_repository import ProfileRepository
from internal.runtime.a02_a14_review import ReviewSources
from internal.skills.role_execution import ExecutionKey

PIN='ded69a84804ce875d3ae8927f3c699199de4a8b7760d9f7793de9356f780ff85'
SCHEMAS=('snapshot_v1','profile_v1')

def catalog(conn):
    conn.execute('SET LOCAL search_path=pg_catalog,snapshot_v1');conn.execute("SET LOCAL TIME ZONE 'UTC'")
    result={}
    for schema,fn in [('snapshot_v1',lambda d:_catalog_fingerprint(d,'019_profile')),('profile_v1',_profile_catalog)]:
        rows=[]
        class Capture:
            def execute(self,q):
                values=conn.execute(q).fetchall();rows.append(values)
                class Result:
                    def fetchall(self):return values
                return Result()
        result[schema]=(fn(Capture()),rows)
    return result

def data(conn):
    conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
    conn.execute("SET LOCAL TIME ZONE 'UTC'");conn.execute("SET LOCAL bytea_output='hex'")
    names=conn.execute("""SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname=ANY(%s) AND c.relkind='r' ORDER BY 1,2""",(list(SCHEMAS),)).fetchall()
    return {(schema,name):conn.execute(sql.SQL("""SELECT count(*),encode(sha256(convert_to(
      coalesce(string_agg(to_jsonb(t)::text,E'\n' ORDER BY to_jsonb(t)::text COLLATE "C"),''),'UTF8')),'hex') FROM {}.{} t""").format(sql.Identifier(schema),sql.Identifier(name))).fetchone() for schema,name in names}

def ledger(conn):return conn.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()

def exact_pins(conn,expect,label):
    pins=json.loads((pg.ROOT/'tests/postgres/role-release-058-final-prosrc.review.json').read_text())
    for sig,digest in pins.items():
        expect(label+sig,conn.execute("""SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex'),
            pg_get_userbyid(proowner) FROM pg_proc WHERE oid=to_regprocedure(%s)""",(sig,)).fetchone(),
            (digest,'profile_owner' if sig.startswith('profile_v1.') else 'snapshot_owner'))

def repair_owner_representation(conn,expected_catalog,expected_ledger):
    """Only exact source-proven owner-only default grant vs restored NULL.
    Unknown/different effective ACL, column grant, role or metadata stays HOLD.
    No business rows touched, no direct permissions granted to a service role.
    """
    if ledger(conn)!=expected_ledger:raise AssertionError('restore_ledger_drift')
    actual=catalog(conn);repairs=[]
    for schema in SCHEMAS:
        expected,observed=expected_catalog[schema][1],actual[schema][1]
        if len(expected)!=len(observed) or any(expected[i]!=observed[i] for i in range(len(expected)) if i!=1):raise AssertionError('restore_non_relation_metadata_drift')
        if len(expected[1])!=len(observed[1]):raise AssertionError('restore_relation_count_drift')
        owner='snapshot_owner' if schema=='snapshot_v1' else 'profile_owner'
        default=conn.execute("SELECT acldefault('r',%s::regrole)::text",(owner,)).fetchone()[0]
        for want,got in zip(expected[1],observed[1]):
            if want==got:continue
            if want[:5]!=got[:5] or want[1:3]!=('r',owner) or want[5]!=default or got[5] is not None:raise AssertionError('restore_non_owner_acl_drift')
            current=conn.execute("""SELECT pg_get_userbyid(x.grantor),pg_get_userbyid(x.grantee),x.privilege_type,x.is_grantable
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace,
                LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x
                WHERE n.nspname=%s AND c.relname=%s ORDER BY 1,2,3,4""",(schema,want[0])).fetchall()
            original=conn.execute("""SELECT pg_get_userbyid(grantor),pg_get_userbyid(grantee),privilege_type,is_grantable
                FROM aclexplode(%s::aclitem[]) ORDER BY 1,2,3,4""",(want[5],)).fetchall()
            if not current or current!=original or any(a!=owner or b!=owner for a,b,*_ in current):raise AssertionError('restore_owner_effective_acl_drift')
            repairs.append((schema,want[0],owner))
    for schema,table,owner in repairs:
        conn.execute(sql.SQL('SET LOCAL ROLE {}').format(sql.Identifier(owner)))
        conn.execute(sql.SQL('GRANT ALL PRIVILEGES ON TABLE {}.{} TO {}').format(sql.Identifier(schema),sql.Identifier(table),sql.Identifier(owner)))
        conn.execute('RESET ROLE')
    if catalog(conn)!=expected_catalog or ledger(conn)!=expected_ledger:raise AssertionError('restore_strict_catalog_mismatch')
    return len(repairs)

def populated_restore(shared,accepted,store,*,gm_key,gm_digest,gm_request,gm_payload,model,final_actor):
    if (pg.HOST,pg.PORT,os.environ.get('RESTORE_PGPORT'),pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_045_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','55433','smarton_ci','shared_role_union_disposable_test_only','yes'):
        raise AssertionError('049 disposable distinct endpoints only')
    expect,admin,factory,tenant,subject,d=map(shared.__getitem__,('expect','admin','factory','tenant','subject','d'))
    source,target=55432,55433
    manifest=pg.ROOT/'deploy/smarton/role-release-058.review.json'
    plan=load_review_plan(manifest,pg.ROOT/'internal/db',expected_manifest_sha=PIN)
    expect('049_pinned_manifest_sources',len(plan.source_bodies),25)
    expect('049_pinned_manifest_roles',len(plan.document['roles']),39)
    expect('049_manifest_not_release_authorized',plan.document['state'],'REVIEW_ONLY_PENDING_FINAL')
    # Persist strictly canonical A13 projection from actual worker output; not synthetic
    # table seed. No raw file access through customer or restore metadata.
    j,g,_,ad=accepted['A13_attribution_evidence'];a13key=ExecutionKey(tenant,subject,j,shared['producers']['A13_attribution_evidence'],g)
    collector=PrivateA13ProjectionCollector(factory('a13_projection_writer'),expected_database=pg.DB,private_directory=store.path,require_source_lineage=True)
    expect('049_source_canonical_collector_ready',collector.ready(),True)
    expect('049_source_actual_projection_commit',collector.collect(a13key),True)
    with admin() as c:
        exact_pins(c,expect,'049_source_prosrc_')
        proposal=capture_catalog(c,plan);expected_catalog=catalog(c);expected_ledger=ledger(c)
        expect('049_source_still_canonical024_ledger',expected_ledger[-1][0],'024_a13_ga4_source_lineage')
    with admin() as c:captured=data(c)
    for name in ('artifact_receipt','role_attempt','production_dispatch','production_usage_receipt','a13_draft_projection','a13_validated_aggregate','a01_output_source','a02_output_source','a14_output_source','gm_output_source','gm_evidence_bundle','gm_evidence_seal','gm_hold_binding','ga4_report_approval','ga4_report_receipt'):
        expect('049_populated_'+name,captured[('snapshot_v1',name)][0]>0,True)
    expect('049_five_actual_dispatches',captured[('snapshot_v1','production_dispatch')][0],5)
    expect('049_six_gm_backlinks',captured[('snapshot_v1','gm_output_source')][0],6)
    expect('053_all_three_extended_reports_populated',captured[('snapshot_v1','ga4_report_receipt')][0],3)
    expect('053_source_GM_final_accept_current',GMFinalReview(factory('gm_final_review_writer'),expected_database=pg.DB).accepted_current(gm_key,gm_digest,final_actor),True)
    # Distinct fresh target cluster, fresh unique credentials never printed.
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL,OWNER
    canonical_roles=(OWNER,*CANONICAL)
    if len(set(canonical_roles))!=len(canonical_roles):raise AssertionError("049_duplicate_canonical_role")
    target_pw={r:'restore049_'+secrets.token_hex(32) for r in (*canonical_roles,'profile_reader','profile_writer','profile_approver','ga4_customer_reader',*A13_ROLES,*plan.document['roles'])}
    def target_db(role,dbname=pg.DB,autocommit=False):
        return psycopg.connect(host='127.0.0.1',port=target,dbname=dbname,user=role,password=pg.ADMIN_PASSWORD if role==pg.ADMIN_USER else target_pw[role],autocommit=autocommit,connect_timeout=5)
    def target_factory(role):return lambda:target_db(role)
    with admin() as c:source_id=c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]
    with target_db(pg.ADMIN_USER,'postgres',True) as c:
        expect('049_distinct_pg16_target',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect('049_clusters_distinct',c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]!=source_id,True)
        expect('049_target_role_inventory_absent',c.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(target_pw)+['profile_owner'],)).fetchone(),(0,))
        expect('049_target_database_absent',c.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(pg.DB,)).fetchone(),(0,))
        for role in canonical_roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(_scram(target_pw[role]))))
        c.execute(sql.SQL('CREATE DATABASE {} OWNER snapshot_owner').format(sql.Identifier(pg.DB)))
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    with target_db(pg.ADMIN_USER) as c:
        _provision_profile_roles(c,pg.DB,{r:target_pw[r] for r in ('profile_reader','profile_writer','profile_approver')})
        c.execute(sql.SQL('CREATE ROLE ga4_customer_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Literal(_scram(target_pw['ga4_customer_reader']))))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO ga4_customer_reader').format(sql.Identifier(pg.DB)))
        provision_a13(c,pg.DB,{r:target_pw[r] for r in A13_ROLES})
        provision_fixture_roles(c,plan,{r:target_pw[r] for r in plan.document['roles']},expected_database=pg.DB)
    # Restricted private archive; no dump content or digest of customer data
    # leaves the runner. Only aggregate row/hash equality evidence.
    def cli(command,port,archive):
        # Same pinned PG16 image on both isolated fixture clusters supplies
        # its exact matching client tools. Jammy host lacks client-16.
        # Archive stays private on host; stream bytes over docker exec stdio.
        env={k:v for k,v in os.environ.items() if k in ('PATH','HOME','LANG','LC_ALL','TZ')};env['PGPASSWORD']=pg.ADMIN_PASSWORD
        container='role057-pg16' if port==source else 'release058-target' if port==target else None
        if container is None or command not in ('pg_dump','pg_restore'):raise AssertionError('053_fixture_cli_scope')
        version=subprocess.run(['docker','exec',container,command,'--version'],env=env,capture_output=True,timeout=10)
        expect('053_exact_container_client_'+command,(version.returncode,version.stdout.decode().strip().startswith(command+' (PostgreSQL) 16.16')),(0,True))
        common=['--host=127.0.0.1','--port=5432','--username='+pg.ADMIN_USER,'--dbname='+pg.DB,'--no-password']
        if command=='pg_dump':
            args=['docker','exec','--env','PGPASSWORD',container,command,*common,'--format=custom','--schema=snapshot_v1','--schema=profile_v1']
            with archive.open('wb') as out:p=subprocess.run(args,env=env,stdout=out,stderr=subprocess.PIPE,timeout=120)
        else:
            args=['docker','exec','-i','--env','PGPASSWORD',container,command,*common,'--exit-on-error','--single-transaction']
            with archive.open('rb') as inp:p=subprocess.run(args,env=env,stdin=inp,capture_output=True,timeout=120)
        if p.returncode!=0:raise AssertionError('053_'+command+'_failed')
    old_mode=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='smarton-049-private-') as folder:
            archive=Path(folder)/'fixture.dump';fd=os.open(archive,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            expect('049_private_archive_dir',stat.S_IMODE(Path(folder).stat().st_mode),0o700)
            cli('pg_dump',source,archive)
            expect('049_private_archive_file',stat.S_IMODE(archive.stat().st_mode),0o600)
            expect('049_archive_nonempty',archive.stat().st_size>0,True)
            cli('pg_restore',target,archive)
    finally:os.umask(old_mode)
    expect('049_archive_removed',not archive.exists(),True)
    with target_db(pg.ADMIN_USER) as c:expect('049_exact_all_populated_table_rows',data(c),captured)
    # Demonstrate unapproved ACL drift rejection before normalizing only exact
    # source-proven owner representation. Mutation is rolled back immediately.
    with target_db(pg.ADMIN_USER) as c:
        c.execute('SET LOCAL ROLE snapshot_owner');c.execute('GRANT SELECT ON snapshot_v1.gm_output_source TO gm_readiness_reader');c.execute('RESET ROLE')
        try:repair_owner_representation(c,expected_catalog,expected_ledger)
        except AssertionError:expect('049_extra_raw_grant_rejected',True,True)
        else:raise AssertionError('049_unapproved_acl_accepted')
        c.rollback()
    with target_db(pg.ADMIN_USER) as c:repair_count=repair_owner_representation(c,expected_catalog,expected_ledger)
    with target_db(pg.ADMIN_USER) as c:
        exact_pins(c,expect,'049_target_prosrc_')
        expect('049_restored_catalog_effective_acl_exact',capture_catalog(c,plan),proposal)
        expect('049_restored_catalog_representation_exact',catalog(c),expected_catalog)
        expect('049_restored_ledger_exact',ledger(c),expected_ledger)
    with target_db(pg.ADMIN_USER) as c:expect('049_no_row_change_by_acl_materialization',data(c),captured)
    # Quarantine before any target customer/worker operation.
    recovery=RecoveryQuarantine(target_factory('recovery_operator'),expected_database=pg.DB)
    expect('049_target_quarantined',recovery.quarantine(),True)
    expect('049_target_quarantine_idempotent',recovery.quarantine(),True)
    with target_db('recovery_auditor') as c:
        expect('049_target_state_quarantined',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('QUARANTINED',))
    for reader in (GMReadinessRepository(target_factory('gm_readiness_reader'),expected_database=pg.DB),CustomerA13ProjectionReader(target_factory('a13_customer_reader'),expected_database=pg.DB),CustomerGA4Repository(target_factory('ga4_customer_reader'),expected_database=pg.DB)):
        expect('049_old_session_denied_'+type(reader).__name__,reader.latest(d).status,401)
    target_extended=CustomerGA4ExtendedRepository(target_factory('ga4_report_reader'),expected_database=pg.DB)
    expect('053_target_extended_reader_ready',target_extended.ready(),True)
    for kind in ('overview','channels','daily'):expect('053_quarantined_extended_report_'+kind,target_extended.latest(d,kind).status,401)
    expect('058_quarantine_denies_status_reader',GMFinalStatusRepository(target_factory('gm_final_status_reader'),expected_database=pg.DB).latest(d).status,401)
    expect('053_quarantine_denies_final_GM_current',GMFinalReview(target_factory('gm_final_review_writer'),expected_database=pg.DB).accepted_current(gm_key,gm_digest,final_actor),False)
    expect('049_profile_old_session_denied',ProfileRepository(target_factory('profile_reader'),expected_database=pg.DB).latest(d,'brand').status,401)
    expect('049_gm_proof_quarantined',GMInputRepository(target_factory('gm_input_reader'),expected_database=pg.DB).proof(gm_key,'fixture-gm-grant','RUNNING'),None)
    with target_db('role_attempt_runtime') as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,gm_key.worker_actor))
        args=(tenant,subject,gm_key.job_id,gm_key.worker_actor,gm_key.lease_generation,gm_request.request_sha256,gm_payload,model)
        expect('049_old_gm_permit_cannot_reverify',c.execute('SELECT * FROM snapshot_v1.reverify_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)',args).fetchall(),[])
        expect('049_old_gm_permit_cannot_consume',c.execute('SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)',args).fetchall(),[])
    with tempfile.TemporaryDirectory(prefix='smarton-049-quarantined-private-') as directory:
        target_store=PrivateDraftStore(directory)
        try:
            for kind,(job,gen,receipt,digest) in accepted.items():
                key=ExecutionKey(tenant,subject,job,shared['producers'][kind],gen)
                raw=(store.path/store._name(key,digest)).read_bytes()
                expect('049_exact_private_bytes_'+kind,sha256(raw).hexdigest(),digest)
                expect('049_target_private_copy_'+kind,target_store.put(key,digest,raw),True)
            raw=(store.path/store._name(gm_key,gm_digest)).read_bytes()
            expect('049_exact_private_gm_bytes',sha256(raw).hexdigest(),gm_digest)
            expect('049_target_private_gm_copy',target_store.put(gm_key,gm_digest,raw),True)
            target_collector=PrivateA13ProjectionCollector(target_factory('a13_projection_writer'),expected_database=pg.DB,private_directory=directory,require_source_lineage=True)
            expect('049_target_collector_exact_pin_ready',target_collector.ready(),True)
            expect('049_quarantine_denies_private_recollection',target_collector.collect(a13key),False)
        finally:target_store.close()
    with target_db(pg.ADMIN_USER) as c:after=data(c)
    allowed_quarantine={('snapshot_v1','recovery_control'),('snapshot_v1','customer_session'),('snapshot_v1','oidc_challenge')}
    expect('049_immutable_rows_after_quarantine',{k:v for k,v in after.items() if k not in allowed_quarantine},{k:v for k,v in captured.items() if k not in allowed_quarantine})
    with target_db(pg.ADMIN_USER) as c:expect('049_quarantined_catalog_still_exact',capture_catalog(c,plan),proposal)
    with admin() as c:expect('049_source_remains_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
    expect('049_source_current_session_still_reads',GMReadinessRepository(factory('gm_readiness_reader'),expected_database=pg.DB).latest(d).status,200)
    for kind in ('overview','channels','daily'):expect('053_source_still_reads_extended_'+kind,CustomerGA4ExtendedRepository(factory('ga4_report_reader'),expected_database=pg.DB).latest(d,kind).status,200)
    expect('053_source_final_GM_current_after_restore',GMFinalReview(factory('gm_final_review_writer'),expected_database=pg.DB).accepted_current(gm_key,gm_digest,final_actor),True)
    expect('058_source_status_remains_accepted_current',GMFinalStatusRepository(factory('gm_final_status_reader'),expected_database=pg.DB).latest(d).body,{'kind':'GM_FINAL_STATUS','state':'ACCEPTED_CURRENT','generationAuthorized':False,'executionAuthorized':False})
    print(json.dumps({'review058_catalog_evidence':proposal,'canonicalAdopted':False,'releaseApproved':False,'distinctFixtureClusters':True,'actualPopulatedRestore':True,'quarantinedTarget':True,'ownerRepresentationRepairs':repair_count,'schemaTables':len(captured),'fixtureRows':sum(v[0] for v in captured.values()),'externalProviderCalls':0}))
