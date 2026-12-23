"""Actual PG16 review-only migration, ledger rollback/replay, HTTPS and restore."""
import os,sys,secrets,tempfile,json,ssl,subprocess
from pathlib import Path
from dataclasses import replace
from threading import Thread
from contextlib import closing
from urllib.request import urlopen
from urllib.error import HTTPError
from wsgiref.simple_server import make_server
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import sql
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.runtime.role_process_preflight import PROCESS_ROLES,verify_connection
from internal.db.migration_authority import migrate,MigrationBlocked
from internal.db.profile_migration import migrate_profile,_provision_profile_roles,_scram
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,_provision as provision_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
from internal.db.role_release_review import load_review_plan,ReleaseBlocked,provision_fixture_roles
from internal.recovery.quarantine import RecoveryQuarantine
from role_release_058_populated_restore import catalog,data,ledger,repair_owner_representation
from role_release_065_fixture_operator import *
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.profile_repository import ProfileRepository
from internal.runtime.play_country_status_repository import PlayCountryStatusRepository
from internal.runtime.apple_customer_repository import CustomerAppleRepository
from source_receipts_065_fixture import seed_receipts
from internal.runtime.ga4_customer_repository import CustomerGA4Repository
from internal.runtime.ga4_extended_customer_repository import CustomerGA4ExtendedRepository
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from session_http_harness import TLSQuiet,pem_files

def run():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_065_DISPOSABLE_LEDGER_ONLY'))!=('127.0.0.1','55432','smarton_ci','review065_disposable_test_only','yes'):raise AssertionError('065 fixture only')
    ca=Path(os.environ['ROLE065_CA']).resolve()
    if not ca.is_file():raise AssertionError('fixture CA')
    checks=[]
    def expect(n,a,b):
        if a!=b:raise AssertionError(n)
        checks.append(n)
    def denied(n,fn,reason=None):
        try:fn()
        except (ReleaseBlocked,MigrationBlocked) as e:
            if reason is not None:expect(n,str(e),reason)
            else:checks.append(n)
        else:raise AssertionError(n+'_unexpected_success')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL,OWNER
    pg.ROLES.update({r:'fixture065_'+secrets.token_hex(24) for r in CANONICAL})
    pg.ensure_roles_and_database()
    def connect(port,role,db=pg.DB,autocommit=False,passwords=None):
        mapping=passwords if passwords is not None else pg.ROLES
        return psycopg.connect(host='127.0.0.1',port=port,dbname=db,user=role,password=pg.ADMIN_PASSWORD if role==pg.ADMIN_USER else mapping[role],
            sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5,autocommit=autocommit)
    def admin():return connect(55432,pg.ADMIN_USER)
    def db(role):return connect(55432,role)
    def factory(role):return lambda:db(role)
    with admin() as c:
        expect('actual_pg16_tls',c.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone(),(16,True))
        source_id=c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]
    with db(OWNER) as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    p19={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p19)['current'],'019_profile')
    pg.ROLES.update(p19)
    p20='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=p20)['current'],'020_ga4_customer')
    pg.ROLES['ga4_customer_reader']=p20
    with admin() as c:c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    p23={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p23)
    pg.ROLES.update(p23)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],BASE)
    plan,pins,prefix,prefix_pins=plan_load(pg.ROOT)
    passwords={r:'fixture065_'+secrets.token_hex(32) for r in plan.document['roles']}
    def state():
        with admin() as c:return (ledger(c),catalog(c),c.execute('SELECT rolname FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(list(passwords),)).fetchall())
    original=state();expect('base_roles_absent',original[2],[])
    def old():
        with db(OWNER) as c:return verify_a13_source(c,expected_database=pg.DB)['current']
    expect('base_exact_old_verifier',old(),BASE)
    def adopt(*,rollback_only,expected=None,p=plan,pin=pins):
        with admin() as c:return fixture_transition(c,p,pin,prefix,prefix_pins,passwords,database=pg.DB,admin=pg.ADMIN_USER,rollback_only=rollback_only,expected=expected)
    denied('no_commit_without_rehearsal',lambda:adopt(rollback_only=False),'065_no_commit_without_rehearsal')
    denied('tampered_body_rejected',lambda:adopt(rollback_only=True,p=replace(plan,source_bodies=plan.source_bodies[:-1]+((plan.source_bodies[-1][0],plan.source_bodies[-1][1],plan.source_bodies[-1][2]+'\n-- altered'),))),'065_compiled_source_pin')
    denied('missing_prosrc_pin_rejected',lambda:adopt(rollback_only=True,pin={k:v for i,(k,v) in enumerate(pins.items()) if i}),'065_prosrc_document_pin')
    manifest_file=pg.ROOT/'deploy/smarton/role-release-065.review.json'
    denied('production_final_approval_denied',lambda:load_review_plan(manifest_file,pg.ROOT/'internal/db',expected_manifest_sha=MANIFEST_SHA,require_final=True),'not_final_approved')
    with tempfile.TemporaryDirectory() as d:
        alt=Path(d)/'tampered.json';alt.write_bytes(manifest_file.read_bytes()+b' ')
        denied('tampered_manifest_rejected',lambda:load_review_plan(alt,pg.ROOT/'internal/db',expected_manifest_sha=MANIFEST_SHA),'manifest_pin')
    expect('negative_cases_no_state_change',state(),original)
    first=adopt(rollback_only=True);evidence=first['evidence']
    expect('actual_rollback_rehearsal',first['rolledBack'],True)
    expect('rollback_exact_base_catalog_ledger_roles',state(),original)
    expect('rollback_old_verifier_still_ready',old(),BASE)
    denied('wrong_independent_final_evidence_rolls_back',lambda:adopt(rollback_only=True,expected={**evidence,'catalogSHA256':'0'*64}),'065_final_catalog_acl_drift')
    expect('wrong_final_evidence_no_state_change',state(),original)
    second=adopt(rollback_only=True,expected=evidence)
    expect('independent_exact_second_rehearsal',second['evidence'],evidence)
    expect('second_rollback_restore_base',state(),original)
    final=adopt(rollback_only=False,expected=evidence)
    expect('actual_disposable_fixture_ledger_committed',final['applied'],[VERSION])
    pg.ROLES.update(passwords)
    with admin() as c:expect('actual_disposable_operator_verifier',verify_fixture_transition(c,plan,pins,database=pg.DB,admin=pg.ADMIN_USER,expected=evidence),evidence)
    expect('idempotent_fixture_replay',adopt(rollback_only=False,expected=evidence)['applied'],[])
    denied('old_024_verifier_refuses_advanced_fixture_ledger',old)
    with db('gm_final_source_reader') as c:
        expect('059_source_role_read_not_accept',c.execute("""SELECT has_function_privilege(current_user,'snapshot_v1.read_gm_final_sources(text,text,text,bigint,text,text)','EXECUTE'),has_function_privilege(current_user,'snapshot_v1.accept_gm_final(text,text,text,bigint,text,text)','EXECUTE')""").fetchone(),(True,False))
    # Exact final 059 four role inventories, plus accepted 055 workers/planners.
    # Never replace the production review-only launcher or mount extra roles.
    processes={k:v for k,v in PROCESS_ROLES.items() if k!='GM_INDEPENDENT_REVIEW'}
    processes.update({
      'GM_FINAL_EVIDENCE':('gm_final_source_reader','artifact_evidence_writer'),
      'GM_FINAL_PASS':('gm_final_source_reader','artifact_reviewer','artifact_reader'),
      'GM_FINAL_ACCEPT':('gm_final_review_writer','artifact_reviewer','artifact_reader'),
      'GM_FINAL_CURRENT':('gm_final_review_writer',),
    })
    processes.update({'PLAY_COLLECT':('play_country_writer',),'PLAY_APPROVE':('play_country_approver',),'PLAY_STATUS':('play_country_status_reader',),'APPLE_COLLECT':('apple_observation_writer',),'APPLE_APPROVE':('apple_binding_approver',),'APPLE_STATUS':('apple_customer_reader',)})
    expect('final_process_inventory_count',len(processes),22)
    for process,roles in processes.items():
        for role in roles:
            with closing(factory(role)()) as c:
                expect('065_final_process_tls_'+process+'_'+role,verify_connection(c,role,pg.DB,plan.document['roles']),True)
    def session(f):return PostgresSessionAuthority(f('session_resolver'),f('session_issuer'),f('session_revoker'),expected_database=pg.DB)
    authority=session(factory);token=authority.issue(VerifiedIdentity('Lale','Okur',True));expect('actual_fixture_session_issued',type(token)is str,True)
    digest_value=_digest(token);expect('before_restore_session_valid',authority.verify_digest(digest_value) is not None,True)
    expected_status=seed_receipts(db,factory,digest_value,expect)
    def startup(f,label,quarantined):
        readers={'profile_repository':ProfileRepository(f('profile_reader'),expected_database=pg.DB),'ga4_customer_repository':CustomerGA4Repository(f('ga4_customer_reader'),expected_database=pg.DB),
          'ga4_extended_repository':CustomerGA4ExtendedRepository(f('ga4_report_reader'),expected_database=pg.DB),'a13_customer_repository':CustomerA13ProjectionReader(f('a13_customer_reader'),expected_database=pg.DB),
          'gm_readiness_repository':GMReadinessRepository(f('gm_readiness_reader'),expected_database=pg.DB),'gm_final_status_repository':GMFinalStatusRepository(f('gm_final_status_reader'),expected_database=pg.DB)}
        readers.update({'play_country_status_repository':PlayCountryStatusRepository(f('play_country_status_reader'),expected_database=pg.DB),'apple_customer_repository':CustomerAppleRepository(f('apple_customer_reader'),expected_database=pg.DB)})
        from internal.runtime.source_status import status as source_status
        actual=source_status(None,readers['play_country_status_repository'],digest_value,readers['apple_customer_repository'])
        expect(label+'_source_status',actual.status,401 if quarantined else 200)
        if not quarantined:
            expect(label+'_both_observed_status',actual.body['sources'],expected_status)
        for k,r in readers.items():expect(label+'_reader_ready_'+k,r.ready(),True)
        with tempfile.TemporaryDirectory() as directory:
            cert,key=pem_files(directory);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
            app=[]
            with make_server('127.0.0.1',0,lambda e,s:app[0](e,s),handler_class=TLSQuiet) as server:
                server.socket=tls.wrap_socket(server.socket,server_side=True)
                origin='https://127.0.0.1:'+str(server.server_port)
                signing=rsa.generate_private_key(public_exponent=65537,key_size=2048)
                verifier=OIDCIdentityVerifier(issuer='https://fixture-idp.example.invalid',audience='fixture065',keys={'fixture':signing.public_key()},bindings={'fixture':SubjectBinding('Lale','Okur')},mfa_acr=frozenset({'fixture:mfa'}),redeem_nonce=lambda _:False)
                runtime=CustomerRuntime(ConnectionFactories(**{r:f(r) for r in ConnectionFactories.__dataclass_fields__}),expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:True,oidc_verifier=verifier,**readers)
                app.append(runtime)
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                try:
                    ctx=ssl.create_default_context(cafile=cert)
                    def get(path):
                        try:
                            with urlopen(origin+path,context=ctx,timeout=10) as r:return r.status
                        except HTTPError as e:return e.code
                    expect(label+'_actual_https_health',get('/health'),200)
                    expect(label+'_actual_https_customer_shell',get('/customer/'),200)
                    expect(label+'_actual_https_readiness',get('/ready'),503 if quarantined else 200)
                    expect(label+'_no_auth_job_status_denied',get('/v1/jobs/status'),401)
                finally:server.shutdown();thread.join(timeout=5)
    startup(factory,'source',False)
    with admin() as c:source_catalog=catalog(c);source_ledger=ledger(c)
    with admin() as c:source_data=data(c)
    target_pw={r:'fixture065_restore_'+secrets.token_hex(24) for r in (OWNER,*CANONICAL,'profile_reader','profile_writer','profile_approver','ga4_customer_reader',*A13_ROLES,*plan.document['roles'])}
    def tdb(role,database=pg.DB,autocommit=False):return connect(55433,role,database,autocommit,target_pw)
    def target_admin():return tdb(pg.ADMIN_USER)
    def target_factory(role):return lambda:tdb(role)
    with tdb(pg.ADMIN_USER,'postgres',True) as c:
        expect('target_actual_pg16_tls',c.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone(),(16,True))
        expect('distinct_target_cluster',c.execute('SELECT system_identifier FROM pg_control_system()').fetchone()[0]!=source_id,True)
        expect('target_roles_absent',c.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(target_pw)+['profile_owner'],)).fetchone(),(0,))
        expect('target_db_absent',c.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(pg.DB,)).fetchone(),(0,))
        for r in (OWNER,*CANONICAL):
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(r),sql.Literal(_scram(target_pw[r]))))
        c.execute(sql.SQL('CREATE DATABASE {} OWNER snapshot_owner').format(sql.Identifier(pg.DB)))
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    with target_admin() as c:
        _provision_profile_roles(c,pg.DB,{r:target_pw[r] for r in ('profile_reader','profile_writer','profile_approver')})
        c.execute(sql.SQL('CREATE ROLE ga4_customer_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Literal(_scram(target_pw['ga4_customer_reader']))))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO ga4_customer_reader').format(sql.Identifier(pg.DB)))
        provision_a13(c,pg.DB,{r:target_pw[r] for r in A13_ROLES})
        provision_fixture_roles(c,plan,{r:target_pw[r] for r in plan.document['roles']},expected_database=pg.DB)
    def cli(command,port,archive):
        env={k:v for k,v in os.environ.items() if k in ('PATH','HOME','LANG','LC_ALL','TZ')};env.update(PGPASSWORD=pg.ADMIN_PASSWORD,PGSSLMODE='verify-full',PGSSLROOTCERT=str(ca))
        args=['--host=127.0.0.1','--port='+str(port),'--username='+pg.ADMIN_USER,'--dbname='+pg.DB,'--no-password']
        args+=['--format=custom','--schema=snapshot_v1','--schema=profile_v1','--file='+str(archive)] if command=='pg_dump' else ['--exit-on-error','--single-transaction',str(archive)]
        r=subprocess.run([command,*args],env=env,capture_output=True,timeout=120)
        expect(command+'_actual_tls_fixture_exit',r.returncode,0)
    oldmode=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='role065-private-') as d:
            archive=Path(d)/'fixture.dump';fd=os.open(archive,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            cli('pg_dump',55432,archive);expect('archive_nonempty',archive.stat().st_size>0,True);cli('pg_restore',55433,archive)
    finally:os.umask(oldmode)
    with target_admin() as c:expect('restored_fixture_data_exact',data(c),source_data)
    with target_admin() as c:repair_owner_representation(c,source_catalog,source_ledger)
    with target_admin() as c:
        expect('restored_fixture_ledger_exact',ledger(c),source_ledger)
        expect('restored_fixture_catalog_exact',catalog(c),source_catalog)
    with target_admin() as c:expect('restored_fixture_operator_verifier',verify_fixture_transition(c,plan,pins,database=pg.DB,admin=pg.ADMIN_USER,expected=evidence),evidence)
    expect('restored_target_quarantine',RecoveryQuarantine(target_factory('recovery_operator'),expected_database=pg.DB).quarantine(),True)
    expect('old_session_denied_on_target',session(target_factory).verify_digest(digest_value),None)
    startup(target_factory,'target_quarantined',True)
    with target_admin() as c:after=data(c)
    allowed={('snapshot_v1','recovery_control'),('snapshot_v1','customer_session'),('snapshot_v1','oidc_challenge')}
    expect('target_quarantine_preserves_immutable_rows',{k:v for k,v in after.items() if k not in allowed},{k:v for k,v in source_data.items() if k not in allowed})
    with target_admin() as c:
        expect('target_no_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('target_no_hold',c.execute('SELECT count(*) FROM snapshot_v1.gm_hold_binding').fetchone(),(0,))
    expect('source_session_remains_valid',authority.verify_digest(digest_value) is not None,True)
    with admin() as c:
        expect('source_still_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
        expect('source_no_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
    print(json.dumps({'actualPg16':True,'actualVerifiedTLS':True,'checks':checks,'passed':len(checks),'failed':0,'candidateCatalog':evidence,'fixtureLedger':VERSION,'productionCanonicalAdopted':False,'releaseApproved':False,'externalProviderCalls':0,'actualDistinctRestore':True,'targetQuarantined':True,'sourceReadySyntheticIdentityOnly':True}))
if __name__=='__main__':run()
