"""Actual PG16 two-disposable-cluster A13 024 populated backup/restore; synthetic data only."""
import json,os,stat,subprocess,sys,tempfile,time,secrets
from pathlib import Path
import psycopg
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reliability'))
import w07_service_harness as pg
from restore_evidence import fixture_ports,summary
from internal.db.migration_authority import migrate,_PLAN,_catalog_fingerprint
from internal.db.profile_migration import migrate_profile,verify_profile,_profile_catalog,_provision_profile_roles
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest,SessionUnavailable
from internal.runtime.profile_repository import ProfileRepository
from internal.recovery.quarantine import RecoveryQuarantine
from internal.db.a13_migration import migrate_a13,verify_a13,_provision as _provision_a13,ROLES as A13_ROLES,VERSION as VERSION023
from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source,VERSION,PIN
from internal.db.migration_authority import MigrationBlocked
from a13_populated_fixture import populate
from internal.runtime.worker_authority import PrivateDraftStore
from internal.runtime.a13_projection_repository import PrivateA13ProjectionCollector
from internal.contracts.service import Response
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader

_SCHEMAS=('snapshot_v1','profile_v1')
_ALLOWED={
 'snapshot_v1':frozenset({'artifact_receipt','budget','customer_session','oidc_challenge','outbox','reservation','schema_migrations','role_attempt','production_dispatch','ga4_live_observation','ga4_live_ok','browser_session_binding','customer_api_vault','tenant_model_allocation','a13_draft_projection','a13_ga4_lineage'}),
 'profile_v1':frozenset({'profile','approval','approval_use','revocation'})}

def main(*,ga4_proposal=True):
    assert ga4_proposal is True
    source,target=fixture_ports(pg.PORT,os.environ.get('RESTORE_PGPORT'),pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD)
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'restore_fixture_'+secrets.token_hex(24) for r in CANONICAL})
    profile={port:{r:'restore_fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')} for port in (source,target)}
    if ga4_proposal:
        from internal.db.ga4_customer_migration import migrate_ga4_customer,verify_ga4_customer
        from internal.db.profile_migration import _scram
        from internal.runtime.ga4_customer_repository import CustomerGA4Repository
        from internal.connectors.ga4_live import Binding,Observation,PostgresObservationWriter,_request
        from internal.connectors.marketing_reports import MarketingBinding,GOOGLE
        from internal.connectors.postgres import PostgresReadBroker
        from internal.contracts.service import Context
        from datetime import datetime,timezone,timedelta
        from hashlib import sha256
        for port in (source,target):profile[port]['ga4_customer_reader']='restore_fixture_'+secrets.token_hex(24)
    for port in (source,target):profile[port].update({r:'restore_fixture_'+secrets.token_hex(24) for r in A13_ROLES})
    profile_passwords=lambda port:{r:v for r,v in profile[port].items() if r not in ('ga4_customer_reader',*A13_ROLES)}
    a13_passwords=lambda port:{r:profile[port][r] for r in A13_ROLES}
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    def db(port,role,dbname=pg.DB,autocommit=False):
        password=pg.ADMIN_PASSWORD if role==pg.ADMIN_USER else profile[port][role] if role in profile[port] else pg.ROLES[role]
        return psycopg.connect(host='127.0.0.1',port=port,dbname=dbname,user=role,password=password,autocommit=autocommit,connect_timeout=5)
    def factory(port,role):return lambda:db(port,role)
    def provision(port):
        with db(port,pg.ADMIN_USER,'postgres',True) as conn:
            expect('pg16_'+str(port),conn.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
            expect('fresh_roles_'+str(port),conn.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(pg.ROLES)+['profile_owner',*profile[port]],)).fetchone(),(0,))
            expect('fresh_db_'+str(port),conn.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(pg.DB,)).fetchone(),(0,))
            cluster=conn.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]
            for role,password in pg.ROLES.items():
                conn.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(password)))
            conn.execute(sql.SQL('CREATE DATABASE {} OWNER snapshot_owner').format(sql.Identifier(pg.DB)))
            conn.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
            return cluster
    expect('distinct_fixture_clusters',provision(source)!=provision(target),True)
    with db(source,'snapshot_owner') as conn:
        expect('canonical_source_018',migrate(conn,expected_database=pg.DB)['applied'],[v for v,_,_ in _PLAN])
    pg.seed()
    with db(source,pg.ADMIN_USER) as conn:
        expect('actual_source_019',migrate_profile(conn,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=profile_passwords(source))['current'],'019_profile')
    with db(source,'snapshot_owner') as conn:
        expect('restricted_source_019',verify_profile(conn,expected_database=pg.DB)['current'],'019_profile')
    with db(target,pg.ADMIN_USER) as conn:
        with conn.transaction():
            _provision_profile_roles(conn,pg.DB,profile_passwords(target))
            if ga4_proposal:
                conn.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier('ga4_customer_reader'),sql.Literal(_scram(profile[target]['ga4_customer_reader']))))
                conn.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO ga4_customer_reader').format(sql.Identifier(pg.DB)))
            _provision_a13(conn,pg.DB,a13_passwords(target))
    if ga4_proposal:
        with db(source,pg.ADMIN_USER) as conn:
            expect('actual_source_020',migrate_ga4_customer(conn,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=profile[source]['ga4_customer_reader'])['current'],'020_ga4_customer')
        with db(source,'snapshot_owner') as conn:
            expect('restricted_source_020',verify_ga4_customer(conn,expected_database=pg.DB)['current'],'020_ga4_customer')
    with db(source,pg.ADMIN_USER) as conn:
        expect('actual_source_023',migrate_a13(conn,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=a13_passwords(source))['current'],VERSION023)
    with db(source,'snapshot_owner') as conn:
        expect('restricted_source_023',verify_a13(conn,expected_database=pg.DB)['current'],VERSION023)
        try:verify_a13_source(conn,expected_database=pg.DB)
        except MigrationBlocked:checks.append('024_verify_rejects_023')
        else:raise AssertionError('024 verifier accepted 023')
    with db(source,pg.ADMIN_USER) as conn:
        expect('source_024_adopted_once',migrate_a13_source(conn,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['applied'],[VERSION])
        expect('source_024_adoption_idempotent',migrate_a13_source(conn,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['applied'],[])
    with db(source,'snapshot_owner') as conn:
        expect('restricted_source_024',verify_a13_source(conn,expected_database=pg.DB)['current'],VERSION)
        try:verify_a13(conn,expected_database=pg.DB)
        except MigrationBlocked:checks.append('023_verifier_rejects_024')
        else:raise AssertionError('023 verifier accepted 024')
    def auth(port):return PostgresSessionAuthority(factory(port,'session_resolver'),factory(port,'session_issuer'),factory(port,'session_revoker'),expected_database=pg.DB)
    def repo(port):return ProfileRepository(factory(port,'profile_reader'),writer=factory(port,'profile_writer'),approver=factory(port,'profile_approver'),expected_database=pg.DB)
    a=auth(source);r=repo(source)
    token_a=a.issue(VerifiedIdentity('Lale','Okur',True));token_b=a.issue(VerifiedIdentity('Çam','Okur',True))
    da,dbb=map(_digest,(token_a,token_b));until=int(time.time())+3600
    def create(d,source_key,name):
        approval=secrets.token_bytes(32);payload={'name':name}
        expect('approval_'+source_key,r.approve_import(d,approval,'brand',source_key,payload,until,300),True)
        receipt=r.import_profile(d,approval,'brand',source_key,payload,until)
        expect('import_'+source_key,receipt.status,200);return receipt.body['version']
    expect('lale_first',create(da,'lale_first','Lale Brand'),1)
    expect('lale_second',create(da,'lale_second','Lale New'),2)
    expect('cam_first',create(dbb,'cam_first','Cam Brand'),1)
    revoke=secrets.token_bytes(32)
    expect('source_revoke_approval',r.approve_revoke(da,revoke,'brand',1,300),True)
    expect('source_revoke_committed',r.revoke_profile(da,revoke,'brand',1).status,200)
    pending=secrets.token_bytes(32)
    expect('source_pending_approval',r.approve_import(dbb,pending,'brand','pending',{'name':'Pending Brand'},until,300),True)
    expect('source_current_version',r.latest(da,'brand').body.get('version'),2)
    def ga4repo(port):return CustomerGA4Repository(factory(port,'ga4_customer_reader'),expected_database=pg.DB)
    if ga4_proposal:
        def write_observation(tenant,value):
            def bind(c):
                pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
            with db(source,'connector_seed') as c:
                bind(c);c.execute("""INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at)
                 VALUES(%s,'Okur','ga4_firebase','acct','property:read:sessions',1,floor(extract(epoch FROM clock_timestamp()))+3600)""",(tenant,))
            b=Binding(MarketingBinding(tenant,GOOGLE,'acct','111','com.fixture.app',None,'222','333','Android','1:111:android:af1200','UTC','EUR',1,1),'Okur','fixture')
            with db(source,'ga4_binding_approver') as c:
                bind(c);c.execute("""INSERT INTO snapshot_v1.ga4_live_binding
                 (tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at)
                 VALUES(%s,'Okur','acct',1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')""",(tenant,b.inventory.fingerprint))
            broker=PostgresReadBroker(factory(source,'connector_reader'),factory(source,'connector_audit'),expected_database=pg.DB)
            writer=PostgresObservationWriter(factory(source,'ga4_observation_writer'),expected_database=pg.DB)
            ctx=Context(tenant,'Okur',True,True);grant=broker._grant(ctx,tenant,'Okur',GOOGLE,'acct')
            now=int(time.time());day=(datetime.fromtimestamp(now,timezone.utc).date()-timedelta(days=1)).isoformat()
            obs=Observation(b.inventory.fingerprint,1,sha256(_request(b,day)).digest(),sha256(('restore:'+tenant).encode()).digest(),day,now,value)
            expect('actual_ga4_fixture_receipt_'+tenant,type(writer(ctx,b,grant,obs)) is bytes,True)
            return {'source':'ga4_firebase','metric':'sessions','day':day,'asOf':now,'sessions':value}
        expected_draft,expected_ga4_a,worker_key,worker_digest,worker_bytes=populate(db=lambda role:db(source,role),factory=lambda role:factory(source,role),admin=lambda:db(source,pg.ADMIN_USER),expect=expect,d=da)
        expected_ga4_b=write_observation('Çam',0)
        expect('source_ga4_reader_ready',ga4repo(source).ready(),True)
        expect('source_ga4_positive',ga4repo(source).latest(da).body,expected_ga4_a)
        expect('source_ga4_real_zero',ga4repo(source).latest(dbb).body,expected_ga4_b)
    a13_reader=lambda port:CustomerA13ProjectionReader(factory(port,'a13_customer_reader'),expected_database=pg.DB)
    expect('source_a13_ready',a13_reader(source).ready(),True)
    expect('source_a13_populated_draft',a13_reader(source).latest(da),Response(200,expected_draft))
    def data(port):
        with db(port,pg.ADMIN_USER) as conn:
            conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
            conn.execute("SET LOCAL TIME ZONE 'UTC'");conn.execute("SET LOCAL bytea_output='hex'")
            names=conn.execute("""SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
              WHERE n.nspname=ANY(%s) AND c.relkind='r' ORDER BY 1,2""",(list(_SCHEMAS),)).fetchall()
            return {(schema,name):conn.execute(sql.SQL("""SELECT count(*),encode(sha256(convert_to(
                  coalesce(string_agg(to_jsonb(t)::text,E'\\n' ORDER BY to_jsonb(t)::text COLLATE "C"),''),'UTF8')),'hex') FROM {}.{} t""").format(sql.Identifier(schema),sql.Identifier(name))).fetchone() for schema,name in names}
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
            fp=fn(Capture());result[schema]=(fp,rows)
        return result
    def ledger(conn):return conn.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    with db(source,pg.ADMIN_USER) as conn:
        expected_catalog=catalog(conn);expected_ledger=ledger(conn)
    captured=data(source)
    populated_a13=('queue_job','queue_event','role_attempt','artifact_receipt','production_usage_receipt','a13_draft_projection','a13_ga4_lineage','production_dispatch')
    immutable_a13=populated_a13+('reservation','budget','outbox','role_attempt_grant','production_provider_approval','customer_api_vault','tenant_model_allocation')
    for name in populated_a13:
        expect('source_populated_'+name,captured[('snapshot_v1',name)][0]>0,True)
    expect('source_projection_and_lineage_counts',[captured[('snapshot_v1',n)][0] for n in ('a13_draft_projection','a13_ga4_lineage')],[1,1])
    expect('024_ledger_exact_pin',expected_ledger[-1][:2],(VERSION,PIN))
    if ga4_proposal:
        expect('source_ga4_receipt_ok_counts',[captured[('snapshot_v1',n)][0] for n in ('ga4_live_observation','ga4_live_ok')],[2,2])
    expect('source_profile_audit_counts',[captured[('profile_v1',n)][0] for n in ('profile','approval','approval_use','revocation')],[3,5,4,1])
    def cli(command,port,archive):
        env={k:v for k,v in os.environ.items() if k in ('PATH','HOME','LANG','LC_ALL','TZ')};env['PGPASSWORD']=pg.ADMIN_PASSWORD
        common=['--host=127.0.0.1','--port='+str(port),'--username='+pg.ADMIN_USER,'--dbname='+pg.DB,'--no-password']
        args=common+(['--format=custom','--schema=snapshot_v1','--schema=profile_v1','--file='+str(archive)] if command=='pg_dump' else ['--exit-on-error','--single-transaction',str(archive)])
        started=time.monotonic();p=subprocess.run([command,*args],env=env,capture_output=True,timeout=90)
        if p.returncode!=0:raise AssertionError(command+'_failed')
        return round((time.monotonic()-started)*1000,3)
    for command in ('pg_dump','pg_restore'):
        result=subprocess.run([command,'--version'],capture_output=True,text=True,timeout=5)
        expect(command+'_16',result.returncode==0 and ' 16.' in result.stdout,True)
    old_mode=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='smarton-profile-restore-') as directory:
            archive=Path(directory)/'fixture.dump';fd=os.open(archive,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            expect('private_archive_directory',stat.S_IMODE(Path(directory).stat().st_mode),0o700)
            dump_ms=cli('pg_dump',source,archive);size=archive.stat().st_size
            expect('private_archive_file',stat.S_IMODE(archive.stat().st_mode),0o600);expect('archive_nonempty',size>0,True)
            expect('source_post_dump_import',r.import_profile(dbb,pending,'brand','pending',{'name':'Pending Brand'},until).status,200)
            expect('source_post_dump_differs',data(source)!=captured,True)
            restore_ms=cli('pg_restore',target,archive)
            expect('exact_restored_table_counts_and_digests',data(target),captured)
    finally:os.umask(old_mode)
    expect('archive_removed',not archive.exists(),True)
    def repair(conn):
        actual=catalog(conn)
        if ledger(conn)!=expected_ledger:raise ValueError('restore_ledger_mismatch')
        repair_rows=[]
        for schema in _SCHEMAS:
            expected,observed=expected_catalog[schema][1],actual[schema][1]
            if len(expected)!=len(observed) or any(expected[i]!=observed[i] for i in range(len(expected)) if i!=1):
                raise ValueError('restore_unapproved_metadata')
            if len(expected[1])!=len(observed[1]):raise ValueError('restore_unapproved_relations')
            owner='snapshot_owner' if schema=='snapshot_v1' else 'profile_owner'
            default=conn.execute("SELECT acldefault('r',%s::regrole)::text",(owner,)).fetchone()[0]
            for want,got in zip(expected[1],observed[1]):
                if want==got:continue
                if (want[:5]!=got[:5] or want[0] not in _ALLOWED[schema] or want[1:3]!=('r',owner)
                    or want[5]!=default or got[5] is not None):raise ValueError('restore_unapproved_acl')
                current=conn.execute("""SELECT pg_get_userbyid(x.grantor),pg_get_userbyid(x.grantee),x.privilege_type,x.is_grantable
                  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace,
                  LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x
                  WHERE n.nspname=%s AND c.relname=%s ORDER BY 1,2,3,4""",(schema,want[0])).fetchall()
                original=conn.execute("""SELECT pg_get_userbyid(grantor),pg_get_userbyid(grantee),privilege_type,is_grantable
                  FROM aclexplode(%s::aclitem[]) ORDER BY 1,2,3,4""",(want[5],)).fetchall()
                if not current or current!=original or any(a!=owner or b!=owner for a,b,*_ in current):
                    raise ValueError('restore_effective_acl_drift')
                repair_rows.append((schema,want[0],owner))
        for schema,name,owner in repair_rows:
            conn.execute(sql.SQL('SET LOCAL ROLE {}').format(sql.Identifier(owner)))
            conn.execute(sql.SQL('GRANT ALL PRIVILEGES ON TABLE {}.{} TO {}').format(sql.Identifier(schema),sql.Identifier(name),sql.Identifier(owner)))
            conn.execute('RESET ROLE')
        if catalog(conn)!=expected_catalog or ledger(conn)!=expected_ledger:
            raise ValueError('restore_strict_catalog_mismatch')
        return len(repair_rows)
    with db(target,pg.ADMIN_USER) as conn:
        conn.execute('SET LOCAL ROLE profile_owner')
        conn.execute('GRANT SELECT ON profile_v1.profile TO profile_reader')
        conn.execute('RESET ROLE');before=catalog(conn)
        try:repair(conn)
        except ValueError as exc:expect('unauthorized_profile_acl_rejected',str(exc),'restore_unapproved_acl')
        else:raise AssertionError('unauthorized_profile_acl_accepted')
        expect('unauthorized_drift_not_repaired',catalog(conn),before);conn.rollback()
    with db(target,pg.ADMIN_USER) as conn:repaired=repair(conn)
    with db(target,'snapshot_owner') as conn:
        if ga4_proposal:expect('restored_restricted_exact_024',verify_a13_source(conn,expected_database=pg.DB)['current'],VERSION)
        else:expect('restored_restricted_exact_019',verify_profile(conn,expected_database=pg.DB)['current'],'019_profile')
    with db(target,pg.ADMIN_USER) as conn:
        expect('strict_catalog_after_commit',catalog(conn),expected_catalog)
        expect('exact_ledger_after_commit',ledger(conn),expected_ledger)
    expect('all_tables_unchanged_after_owner_acl_materialization',data(target),captured)
    recovery=RecoveryQuarantine(factory(target,'recovery_operator'),expected_database=pg.DB)
    expect('target_quarantine_committed',recovery.quarantine(),True)
    with db(target,'recovery_auditor') as conn:
        audit=conn.execute('SELECT state,quarantined_at IS NOT NULL,revoked_sessions FROM snapshot_v1.recovery_control WHERE singleton').fetchone()
    expect('target_quarantine_audited',audit,('QUARANTINED',True,2))
    expect('target_quarantine_idempotent',recovery.quarantine(),True)
    with db(target,'recovery_auditor') as conn:
        expect('target_quarantine_audit_unchanged',conn.execute('SELECT state,quarantined_at IS NOT NULL,revoked_sessions FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),audit)
    tr=repo(target);ta=auth(target)
    expect('target_old_lale_session_denied',ta.verify(token_a),None)
    expect('target_old_cam_session_denied',ta.verify(token_b),None)
    expect('target_read_denied',tr.read(da,'brand',2).status,401)
    expect('target_latest_denied',tr.latest(dbb,'brand').status,401)
    expect('target_restored_pending_approval_cannot_replay',tr.import_profile(dbb,pending,'brand','pending',{'name':'Pending Brand'},until).status,401)
    expect('target_new_approval_denied',tr.approve_import(da,secrets.token_bytes(32),'brand','new',{'name':'New Brand'},until,300),False)
    expect('target_old_revoke_cannot_replay',tr.revoke_profile(da,revoke,'brand',1).status,401)
    try:ta.issue(VerifiedIdentity('Lale','Okur',True))
    except SessionUnavailable:checks.append('target_new_session_denied')
    else:raise AssertionError('target_new_session_accepted')
    for role,statement in [('profile_reader','SELECT * FROM profile_v1.profile'),('profile_writer','SELECT * FROM profile_v1.approval'),
        ('profile_approver','UPDATE profile_v1.approval SET tenant_id=tenant_id'),('profile_reader','SELECT * FROM snapshot_v1.customer_session'),
        ('profile_reader','SELECT * FROM snapshot_v1.resolve_profile_session(NULL::bytea)'),('profile_writer',"SELECT profile_v1.approve_revoke(NULL::bytea,NULL::bytea,'brand',1,300)")]:
        with db(target,role) as conn:
            try:conn.execute(statement)
            except psycopg.Error as exc:expect('target_direct_acl_'+str(len(checks)),exc.sqlstate,'42501');conn.rollback()
            else:raise AssertionError('target_unexpected_privilege')
    if ga4_proposal:
        gr=ga4repo(target)
        expect('restored_ga4_restricted_ready',gr.ready(),True)
        expect('restored_ga4_positive_old_session_denied',gr.latest(da).status,401)
        expect('restored_ga4_zero_old_session_denied',gr.latest(dbb).status,401)
        for statement in ['SELECT * FROM snapshot_v1.ga4_live_observation','SELECT * FROM snapshot_v1.ga4_live_ok','SELECT * FROM snapshot_v1.ga4_live_binding','UPDATE snapshot_v1.ga4_live_observation SET total=0','SELECT * FROM snapshot_v1.ga4_strategy_projection(NULL,NULL,NULL,NULL,NULL,NULL,NULL)']:
            with db(target,'ga4_customer_reader') as conn:
                try:conn.execute(statement)
                except psycopg.Error as exc:expect('restored_ga4_direct_acl_'+str(len(checks)),exc.sqlstate,'42501');conn.rollback()
                else:raise AssertionError('restored_ga4_unexpected_privilege')
    restored_a13=a13_reader(target)
    expect('restored_a13_restricted_ready',restored_a13.ready(),True)
    expect('restored_a13_old_session_denied',restored_a13.latest(da).status,401)
    expect('restored_a13_other_old_session_denied',restored_a13.latest(dbb).status,401)
    for role,statement in (
      ('a13_customer_reader','SELECT * FROM snapshot_v1.a13_draft_projection'),
      ('a13_customer_reader','SELECT * FROM snapshot_v1.a13_ga4_lineage'),
      ('a13_projection_writer','SELECT * FROM snapshot_v1.a13_ga4_lineage'),
      ('a13_promotion_writer','DELETE FROM snapshot_v1.a13_ga4_lineage'),
      ('a13_customer_reader','SELECT * FROM snapshot_v1.role_attempt'),
      ('a13_projection_writer','SELECT * FROM snapshot_v1.a13_draft_projection'),
      ('a13_promotion_writer','UPDATE snapshot_v1.queue_job SET state=state'),
      ('a13_customer_reader','SELECT snapshot_v1.claim_preapproved_a13(NULL,NULL,NULL,NULL,NULL,NULL,NULL)')):
        with db(target,role) as conn:
            try:conn.execute(statement)
            except psycopg.Error as exc:expect('restored_a13_direct_acl_'+str(len(checks)),exc.sqlstate,'42501');conn.rollback()
            else:raise AssertionError('restored_a13_unexpected_privilege')
    # The database archive contains receipts/projections, not the worker's private
    # file volume. Even independently restored exact fixture bytes cannot
    # resurrect the quarantined target's collector authority.
    with tempfile.TemporaryDirectory(prefix='smarton-restore-private-') as private:
        store=PrivateDraftStore(private)
        try:
            expect('target_exact_private_bytes_restored',store.put(worker_key,worker_digest,worker_bytes),True)
            collector=PrivateA13ProjectionCollector(factory(target,'a13_projection_writer'),expected_database=pg.DB,private_directory=private)
            expect('target_exact_collector_quarantine_denied',collector.collect(worker_key),False)
            expect('private_bytes_unchanged_after_denial',store.contains(worker_key,worker_digest),True)
        finally:store.close()
    expect('target_private_copy_removed',not Path(private).exists(),True)
    after=data(target)
    for name in immutable_a13:
        expect('restored_immutable_'+name,after[('snapshot_v1',name)],captured[('snapshot_v1',name)])

    if ga4_proposal:
        expect('restored_ga4_observation_and_audit_immutable',{k:v for k,v in after.items() if k[1] in ('ga4_live_observation','ga4_live_ok','ga4_live_binding')},
               {k:v for k,v in captured.items() if k[1] in ('ga4_live_observation','ga4_live_ok','ga4_live_binding')})
    expect('target_profile_audit_immutable_after_quarantine_and_attacks',{k:v for k,v in after.items() if k[0]=='profile_v1'},
           {k:v for k,v in captured.items() if k[0]=='profile_v1'})
    with db(target,'snapshot_owner') as conn:
        if ga4_proposal:expect('target_quarantine_024_still_exact',verify_a13_source(conn,expected_database=pg.DB)['current'],VERSION)
        else:expect('target_quarantine_catalog_still_exact',verify_profile(conn,expected_database=pg.DB)['current'],'019_profile')
    expect('source_still_authorized',r.latest(da,'brand').body.get('version'),2)
    expect('source_draft_still_visible',a13_reader(source).latest(da),Response(200,expected_draft))
    current=data(source)
    for name in immutable_a13:
        expect('source_unchanged_'+name,current[('snapshot_v1',name)],captured[('snapshot_v1',name)])
    if ga4_proposal:
        expect('source_ga4_still_positive',ga4repo(source).latest(da).body,expected_ga4_a)
        expect('source_ga4_still_zero',ga4repo(source).latest(dbb).body,expected_ga4_b)
    print(json.dumps({'ga4_proposal':ga4_proposal,'a13_canonical_fixture':True,'a13_projection_fixture_empty':False,'a13_populated_actual_worker':True,'synthetic_provider_callbacks':1,'exact_private_artifact_denied_on_target':True,'provider_calls':0,'passed':len(checks),'failed':0,'checks':checks,'postgres':16,'distinct_clusters':True,'actual_pg_dump_restore':True,
      'target_quarantined':True,'archive_removed':True,'synthetic_only':True,'owner_default_acl_materialized':repaired,
      'snapshot':summary([(s+'.'+n,count,digest) for (s,n),(count,digest) in captured.items()]),
      'dump_bytes':size,'dump_ms':dump_ms,'restore_ms':restore_ms},sort_keys=True))

if __name__=='__main__':main()
