"""Combined isolated installation rehearsal only. No canonical adoption or provider execution."""
import os,sys,secrets,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer

def run():
    if (pg.HOST,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)!=('127.0.0.1','smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service') or os.getenv('SMARTON_COMBINED_DISPOSABLE_ONLY')!='1' or os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('GM_CASE')!='deepseek-fresh':raise AssertionError('disposable only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_a13_'+r for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def factory(role):return lambda:db(role)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:print('STAT failed check',name,repr(actual)[:300],'wanted',repr(expected)[:300],flush=True);raise AssertionError(name) # a worker may swallow it
        checks.append(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    pg.seed()
    secrets019={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=secrets019)['current'],'019_profile')
    pg.ROLES.update(secrets019)
    secret020='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=secret020)['current'],'020_ga4_customer')
    pg.ROLES['ga4_customer_reader']=secret020
    from psycopg import sql
    from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES,VERSION
    from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
    with admin() as c:
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    passwords={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:expect('canonical023',migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=passwords)['current'],VERSION)
    pg.ROLES.update(passwords)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],'024_a13_ga4_source_lineage')
    with db('snapshot_owner') as c:expect('exact024',verify_a13_source(c,expected_database=pg.DB)['current'],'024_a13_ga4_source_lineage')
    # Preserve existing fixture data before any proposal-layer changes.
    def digest_rows():
        tables=('tenant','membership','source','read_grant','snapshot','budget','reservation','outbox','schema_migrations')
        with admin() as c:
            return {table:c.execute(sql.SQL("SELECT count(*),encode(sha256(convert_to(coalesce(string_agg(to_jsonb(x)::text,'' ORDER BY to_jsonb(x)::text),''),'UTF8')),'hex') FROM snapshot_v1.{} x").format(sql.Identifier(table))).fetchone() for table in tables}
    before=digest_rows()
    roles=('a01_derived_approver', 'a01_derived_projector', 'a01_derived_reader', 'a01_hold_writer', 'a01_plan_reader', 'a01_promotion_writer', 'a01_review_source_reader', 'a01_source_approver', 'a01_source_importer', 'a01_source_reader', 'a02_aggregate_approver', 'a02_aggregate_importer', 'a02_hold_writer', 'a02_market_approver', 'a02_market_importer', 'a02_plan_reader', 'a02_promotion_writer', 'a02_source_reader', 'a14_aggregate_approver', 'a14_aggregate_reader', 'a14_history_approver', 'a14_history_importer', 'a14_history_reader', 'a14_hold_writer', 'a14_plan_approver', 'a14_plan_reader', 'a14_promotion_writer', 'a14_worker_reader', 'gm_evidence_approver', 'gm_hold_writer', 'gm_input_reader', 'gm_readiness_reader','a02a14_review_reader','gm_promotion_writer')
    pg.ROLES.update({r:'fixture_'+secrets.token_hex(24) for r in roles})
    with admin() as c:
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        for role in roles:
            c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length=0')
        c.execute('ALTER ROLE a01_source_importer SET log_parameter_max_length_on_error=0')
        for role in ('a01_derived_projector','a02_aggregate_importer','a02_market_importer','a14_history_importer','gm_promotion_writer'):
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length=0').format(sql.Identifier(role)))
            c.execute(sql.SQL('ALTER ROLE {} SET log_parameter_max_length_on_error=0').format(sql.Identifier(role)))
        for name in ('025_gm_evidence_readiness','026_a13_validated_aggregates','027_a01_public_evidence_intake',
          '028_gm_input_binding','029_gm_evidence_hardening','030_a01_source_fenced_worker',
          '031_a01_public_derived_projection','032_gm_scoped_preclaim_proof','033_a02_typed_source_intake','034_a14_historical_evidence',
          '035_a01_atomic_hold','037_a02_source_fenced_worker','038_a14_exact_source_worker','039_gm_atomic_hold','041_a02_atomic_hold'):
            c.execute((pg.ROOT/('internal/db/'+name+'.proposal.sql')).read_text(),prepare=False)
        pins=json.loads((pg.ROOT/'tests/postgres/role_union_043_pins.json').read_text())
        def check_pins(label,values):
            for sig,digest in values.items():
                expect(label+sig,c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone(),(digest,))
        check_pins('pre_union_',pins['before'])
        c.execute((pg.ROOT/'internal/db/043_shared_role_authority_union.proposal.sql').read_text(),prepare=False)
        check_pins('post_union_',pins['after'])
        expect('canonical_helper_independent_pin',pins['after']['snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)'],'8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531')
        # Restricted holders can execute only their exact entrypoints, not shared budget_apply nor raw tables.
        holders={'a01_hold_writer':'reserve_a01_operating(text,text,text,text,bigint,text,bigint,text)',
          'a02_hold_writer':'reserve_a02_operating(text,text,text,text,bigint,text,bigint,text)',
          'a14_hold_writer':'reserve_a14_operating(text,text,text,text,bigint,text,bigint,text)',
          'gm_hold_writer':'reserve_gm_operating(text,text,text,text,bigint,text,bigint,text,text,text,text)'}
        for role,sig in holders.items():
            expect('restricted_holder_'+role,c.execute("""SELECT has_function_privilege(%s,to_regprocedure(%s),'EXECUTE'),
                 NOT has_function_privilege(%s,'snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint)','EXECUTE'),
                 NOT EXISTS(SELECT 1 FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.relkind IN ('r','p','v','m','f')
                   AND (has_any_column_privilege(%s,x.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,x.oid,'DELETE,TRUNCATE,TRIGGER'))),
                 NOT EXISTS(SELECT 1 FROM pg_proc x JOIN pg_namespace n ON n.oid=x.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND x.oid<>to_regprocedure(%s) AND has_function_privilege(%s,x.oid,'EXECUTE'))""",
                 (role,'snapshot_v1.'+sig,role,role,role,'snapshot_v1.'+sig,role)).fetchone(),(True,True,True,True))
        expect('owner_only_union_internal',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.attempt_current_row(text,text,text,text,bigint)','EXECUTE')").fetchone(),(True,))
        expect('all_role_bound_hold_triggers',c.execute("SELECT count(*) FROM pg_trigger WHERE tgrelid='snapshot_v1.role_attempt_grant'::regclass AND tgname IN ('a01_require_bound_hold','a02_require_bound_hold','a14_require_bound_hold','gm_require_bound_hold') AND tgenabled='O'").fetchone(),(4,))
        expect('all_role_bound_provider_triggers',c.execute("SELECT count(*) FROM pg_trigger WHERE tgrelid='snapshot_v1.production_provider_approval'::regclass AND tgname IN ('a01_require_bound_provider','a02_require_bound_provider','a14_require_bound_provider','gm_require_bound_provider') AND tgenabled='O'").fetchone(),(4,))
        for proposal in ('042_a02_review_sources','042_a14_review_sources','042_a02_a14_review_lineage'):
            c.execute((pg.ROOT/('internal/db/'+proposal+'.proposal.sql')).read_text(),prepare=False)
        # Recheck unchanged shared authority after loading independent source review.
        check_pins('after_review_',pins['after'])
        expect('review_only_027_030_035_no_canonical_adoption',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    # Exact existing fixture order, no role-worker or provider startup.
    from gm_union_overlay import apply_gm_union
    from customer_run_case import _logins
    from internal.runtime.customer_budget_reader import CustomerBudgetReader
    from internal.runtime.customer_strategy_request import CustomerStrategyRequest
    from internal.runtime.customer_strategy_dispatch import CustomerStrategyDispatch,CustomerStrategyStart
    from internal.contracts.service import Response
    migration=pg.ROOT/'internal/db'
    with admin() as c:apply_gm_union(c,db,expect)
    expect('union_no_seeded_data_changed',digest_rows(),before)
    def install(name):
        print('COMBINED_INSTALL '+name,flush=True)
        with admin() as c:c.execute((migration/name).read_text(),prepare=False);c.commit()
        checks.append('installed_'+str(len(checks))+'_'+name)
    with admin() as c:
        _logins(c,('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader'))
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
        for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):c.execute('ALTER ROLE gm_customer_draft_writer SET '+name+'=0')
        c.commit()
    for name in ('051_gm_final_review','054_gm_final_customer_status','059_gm_review_source_role','067_gm_customer_draft','gm_deepseek_final_review_v1','role_deepseek_final_v1'):install(name+'.proposal.sql')
    with admin() as c:_logins(c,('customer_strategy_requester','customer_strategy_limit_admin','customer_strategy_dispatcher','customer_strategy_starter','customer_strategy_manifest_gate'))
    for name in ('customer_strategy_request_v1','customer_strategy_dispatch_v1','customer_strategy_manifest_v1','customer_strategy_manifest_a01_derivation'):install(name+'.proposal.sql')
    with admin() as c:_logins(c,('ga4_report_approver','ga4_report_writer','ga4_report_reader'))
    for name in ('046_ga4_extended_reports','ga4_answer_stream_v1','ga4_setup_proof_v1','ga4_report_proof_v1'):install(name+'.proposal.sql')
    with admin() as c:_logins(c,('customer_strategy_manifest_a02_gate','customer_strategy_manifest_a13_owner','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a14_gate'))
    for stage in ('a02','a13'):install('customer_strategy_manifest_'+stage+'_derivation.proposal.sql')
    install('customer_strategy_manifest_a14_hold_bridge.proposal.sql')
    install('customer_strategy_manifest_a14_form2.proposal.sql')
    def acl_inventory(role):
        with admin() as c:
            funcs=c.execute("""SELECT n.nspname,p.proname,pg_get_function_identity_arguments(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(%s,p.oid,'EXECUTE') ORDER BY 1,2,3""",(role,)).fetchall()
            tables=c.execute("""SELECT n.nspname,p.relname,has_any_column_privilege(%s,p.oid,'SELECT'),has_any_column_privilege(%s,p.oid,'INSERT'),has_any_column_privilege(%s,p.oid,'UPDATE'),has_any_column_privilege(%s,p.oid,'REFERENCES'),has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER') FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER')) ORDER BY 1,2""",(role,)*7).fetchall()
            return (funcs,tables)
    pre_a14_acl={role:acl_inventory(role) for role in ('a14_hold_writer','role_attempt_runtime','customer_strategy_manifest_a14_gate','customer_strategy_manifest_gate')}
    install('customer_strategy_manifest_a14_derivation.proposal.sql')
    with admin() as c:_logins(c,('customer_budget_reader',))
    install('customer_budget_read_v1.proposal.sql')
    # New review-only runtime layers are optional individually. Never infer A02 inclusion
    # from A02's earlier stage/hold proposal or silently skip an explicitly requested layer.
    a02_runtime=os.getenv('SMARTON_COMBINED_A02_RUNTIME','no')
    if a02_runtime not in ('yes','no'):raise AssertionError('exact A02 flag required')
    runtime_stages=('a01','a02','a13') if a02_runtime=='yes' else ('a01','a13')
    new_order=tuple('customer_strategy_manifest_'+stage+'_runtime' for stage in runtime_stages)+(
      'customer_strategy_manifest_transport_deny','gm_commitment_enrollment_v1','gm_custody_enrollment_v1','gm_commitment_profile_parity_v1','gm_commitment_tx_witness_v1','gm_commitment_full_source_parity_v1','gm_commitment_full_proof_witness_v1','gm_commitment_form2_current_v1','gm_commitment_full_witness_current_v1','customer_strategy_manifest_launch_observation')
    broker_metadata=os.getenv('SMARTON_COMBINED_BROKER_METADATA')=='yes'
    if broker_metadata:new_order+=('customer_strategy_manifest_broker_capability',)
    raw_purpose=os.getenv('SMARTON_COMBINED_RAW_PURPOSE')=='yes'
    if raw_purpose:new_order+=('gm_raw_purpose_v1',)
    raw_live=os.getenv('SMARTON_COMBINED_RAW_LIVE')=='yes'
    if raw_live:
        assert raw_purpose
        new_order+=('gm_raw_live_witness_v1',)
    raw_live_role='gm_raw_storage_witness'
    raw_roles=('gm_raw_owner_approver','gm_raw_source_approver','gm_raw_storage_approver')
    gm_roles=('gm_plan_projector','gm_plan_owner_approver','gm_plan_source_approver')
    custody_roles=('customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader')
    display_role='gm_display_approver'
    launch_role='customer_strategy_launch_reviewer'
    broker_role='customer_strategy_transport_broker'
    authority_roles=gm_roles+custody_roles+(display_role,launch_role)+((broker_role,) if broker_metadata else ())+ (raw_roles if raw_purpose else ())+((raw_live_role,) if raw_live else ())
    with admin() as c:_logins(c,authority_roles)
    # Effective privileges for *every* existing ordinary fixture login, at individual
    # schema/function/table/column/sequence granularity, including PUBLIC inheritance.
    # New GM roles must remain independent; snapshot_owner is the new schema object owner.
    existing_acl_roles=sorted(set(pg.ROLES)-set(authority_roles)-{'snapshot_owner'})
    def all_existing_acl(roles=existing_acl_roles):
        with admin() as c:
            schemas=c.execute("""SELECT r.rolname::text,n.nspname::text,v.priv FROM pg_roles r CROSS JOIN pg_namespace n
              CROSS JOIN (VALUES('USAGE'),('CREATE')) v(priv)
              WHERE r.rolname=ANY(%s) AND n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1')
              AND has_schema_privilege(r.oid,n.oid,v.priv) ORDER BY 1,2,3""",(roles,)).fetchall()
            funcs=c.execute("""SELECT r.rolname::text,n.nspname::text,p.proname::text,pg_get_function_identity_arguments(p.oid)
              FROM pg_roles r CROSS JOIN pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
              WHERE r.rolname=ANY(%s) AND n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1')
              AND has_function_privilege(r.oid,p.oid,'EXECUTE') ORDER BY 1,2,3,4""",(roles,)).fetchall()
            relations=c.execute("""SELECT r.rolname::text,n.nspname::text,p.relname::text,v.priv
              FROM pg_roles r CROSS JOIN pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace
              CROSS JOIN (VALUES('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE'),('REFERENCES'),('TRIGGER')) v(priv)
              WHERE r.rolname=ANY(%s) AND n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1')
              AND p.relkind IN ('r','p','v','m','f') AND has_table_privilege(r.oid,p.oid,v.priv) ORDER BY 1,2,3,4""",(roles,)).fetchall()
            columns=c.execute("""SELECT r.rolname::text,n.nspname::text,p.relname::text,a.attname::text,v.priv
              FROM pg_roles r CROSS JOIN pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace
              JOIN pg_attribute a ON a.attrelid=p.oid CROSS JOIN (VALUES('SELECT'),('INSERT'),('UPDATE'),('REFERENCES')) v(priv)
              WHERE r.rolname=ANY(%s) AND n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1')
              AND p.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped
              AND has_column_privilege(r.oid,p.oid,a.attnum,v.priv) ORDER BY 1,2,3,4,5""",(roles,)).fetchall()
            sequences=c.execute("""SELECT r.rolname::text,n.nspname::text,p.relname::text,v.priv
              FROM pg_roles r CROSS JOIN pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace
              CROSS JOIN (VALUES('USAGE'),('SELECT'),('UPDATE')) v(priv)
              WHERE r.rolname=ANY(%s) AND n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1')
              AND p.relkind='S' AND has_sequence_privilege(r.oid,p.oid,v.priv) ORDER BY 1,2,3,4""",(roles,)).fetchall()
            return schemas,funcs,relations,columns,sequences
    # Display has exactly one intentional existing-reader EXECUTE swap. Preserve
    # every other role/table/column privilege and the original 009/current 067 bodies.
    from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
    def original_display_functions():
        with admin() as c:return c.execute("""SELECT p.oid::regprocedure::text,
          encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex'),
          p.proowner,p.prosecdef,p.provolatile,p.proconfig,
          CASE WHEN p.proname='artifact_admitted' THEN p.proacl::text ELSE NULL END
          FROM pg_proc p WHERE p.oid IN ('snapshot_v1.artifact_admitted(text,text,text,bigint)'::regprocedure,
            'snapshot_v1.read_gm_customer_draft(bytea)'::regprocedure) ORDER BY 1""").fetchall()
    before_display_functions=original_display_functions()
    before_display_acl=all_existing_acl()
    install('gm_accepted_display_v1.proposal.sql')
    def display_acl_exact(label):
        got=all_existing_acl()
        old=next((row for row in before_display_acl[1] if row[:3]==('gm_customer_draft_reader','snapshot_v1','read_gm_customer_draft')),None)
        new=next((row for row in got[1] if row[:3]==('gm_customer_draft_reader','snapshot_v1','read_gm_accepted_draft_v1')),None)
        expect(label+'_display_only_exact_reader_function_swap',
          old is not None and new is not None and
          set(got[1])==(set(before_display_acl[1])-{old})|{new} and
          (got[0],got[2],got[3],got[4])==(before_display_acl[0],before_display_acl[2],before_display_acl[3],before_display_acl[4]),True)
        expect(label+'_display_original_009_067_exact',original_display_functions(),before_display_functions)
    display_acl_exact('display_install')
    before_new_acl=all_existing_acl()
    # Internal owner-to-owner digest-only bridge. Both roles are NOLOGIN.
    # Ignore inherent ownership of each owner's own schema, but compare all
    # cross-owner schema/function/table/column/sequence authority exactly.
    def cross_owner_acl():
        rows=all_existing_acl(['snapshot_owner','profile_owner'])
        return tuple({row for row in part if
            (row[0]=='profile_owner' and row[1]!='profile_v1') or
            (row[0]=='snapshot_owner' and row[1]=='profile_v1')} for part in rows)
    before_owner_cross_acl=cross_owner_acl()
    def owner_cross_exact(label):
        after=cross_owner_acl()
        wanted_schema=before_owner_cross_acl[0]|{('profile_owner','gm_commitment_v1','USAGE')}
        source_rows={r for r in after[1] if r[:3]==('profile_owner','gm_commitment_v1','profile_scope')}
        digest_rows_only={r for r in after[1] if r[:3]==('snapshot_owner','profile_v1','gm_plan_profile_commitments')}
        expect(label+'_gm_profile_exact_internal_function_grants',
            (len(source_rows),len(digest_rows_only),after[1]==before_owner_cross_acl[1]|source_rows|digest_rows_only),
            (1,1,True))
        expect(label+'_gm_profile_exact_internal_schema_and_no_raw_table_grants',
            (after[0]==wanted_schema,after[2:]==before_owner_cross_acl[2:]),(True,True))
    # Full source parity has one reviewed internal body change, no ACL
    # expansion: profile_scope selects the shared exact gate when the actual
    # shared root lock is already held. The stateless down restores old body.
    def profile_scope_pin():
        with admin() as c:return c.execute("""SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex'),proowner,prosecdef,provolatile,proconfig,proacl::text
            FROM pg_proc WHERE oid=to_regprocedure('gm_commitment_v1.profile_scope()')""").fetchone()
    # pg_proc.proconfig is a list; compare the complete returned row.
    original_profile_scope=None
    def install_new_order(label):
        nonlocal original_profile_scope
        for name in new_order:
            install(name+'.proposal.sql')
            if name=='gm_commitment_profile_parity_v1':
                p=profile_scope_pin()
                if original_profile_scope is None:original_profile_scope=p
                expect(label+'_original_profile_scope_body_acl_exact',(p[0],p==original_profile_scope),('4635553ce8c2c88a66bbbcb35a30da8066f394620e073b169ddeee68316ba426',True))
            if name=='gm_commitment_full_source_parity_v1':
                p=profile_scope_pin()
                expect(label+'_full_source_only_reviewed_profile_scope_body_change',(p[0],p[1:]==original_profile_scope[1:]),('487aabfafce9821d100c6ab7c644d730a520e1fc161dae4bbce4e01331de6ccb',True))
    install_new_order('joined')
    def scope_checks(label):
        expect(label+'_budget_acl_ready',CustomerBudgetReader(factory('customer_budget_reader'),expected_database=pg.DB,enabled=True).ready(),True)
        expect(label+'_budget_not_enrolled',CustomerBudgetReader(factory('customer_budget_reader'),expected_database=pg.DB,enabled=True).latest(b'0'*32),Response(401))
        expect(label+'_request_acl_ready',CustomerStrategyRequest(factory('customer_strategy_requester'),expected_database=pg.DB).ready(),True)
        expect(label+'_dispatch_acl_ready',CustomerStrategyDispatch(factory('customer_strategy_dispatcher'),expected_database=pg.DB,tenant='Lale',subject='Okur').ready(),True)
        expect(label+'_start_acl_ready',CustomerStrategyStart(factory('customer_strategy_starter'),expected_database=pg.DB,subject='Okur').ready(),True)
        with admin() as c:
            expect(label+'_role_flags',c.execute("""SELECT count(*),bool_and(rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) FROM pg_roles r WHERE rolname=ANY(%s)""",(list(pg.ROLES),)).fetchone(),(len(pg.ROLES),True))
            expect(label+'_fences',c.execute("SELECT count(*) FROM pg_trigger WHERE tgname IN ('manifest_a01_dispatch_stopped','manifest_a01_hold_binding_fence','customer_strategy_run_guard') AND tgenabled='O'").fetchone()[0],4)
            expect(label+'_all_stage_send_and_hold_fences',c.execute("""SELECT array_agg(tgname::text ORDER BY tgname::text) FROM pg_trigger
              WHERE tgname ~ '^manifest_a(01|02|13|14)_(dispatch_stopped|hold_binding_fence)$' AND tgenabled='O'""").fetchone()[0],
              sorted('manifest_'+stage+'_'+suffix for stage in ('a01','a02','a13','a14') for suffix in ('dispatch_stopped','hold_binding_fence')))
            stage_acl={
              'customer_strategy_manifest_gate':('admit_customer_strategy_manifest_stage','prepare_manifest_a01','derive_manifest_a01'),
              'customer_strategy_manifest_a02_gate':('prepare_manifest_a02','derive_manifest_a02'),
              'customer_strategy_manifest_a13_gate':('prepare_manifest_a13','derive_manifest_a13'),
              'customer_strategy_manifest_a13_owner':('approve_manifest_a13_plan',),
              'customer_strategy_manifest_a14_gate':('prepare_manifest_a14',)}
            for role,allowed in stage_acl.items():
                expect(label+'_'+role+'_exact_acl',c.execute("""SELECT array_agg(p.proname::text ORDER BY p.proname::text)
                  FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(%s,p.oid,'EXECUTE')""",(role,)).fetchone()[0],sorted(allowed))
                expect(label+'_'+role+'_no_raw_data',c.execute("""SELECT NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER')))""",(role,role)).fetchone()[0],True)
            expect(label+'_no_public_stage_functions',c.execute("""SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
              WHERE n.nspname='snapshot_v1' AND p.proname ~ '(^manifest_a(01|02|13|14)_|^(prepare|derive|approve)_manifest_a(01|02|13|14))' AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)""").fetchone()[0],0)
            expect(label+'_owner_a02_plan_isolated',c.execute("SELECT has_function_privilege('customer_strategy_limit_admin','snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb)','EXECUTE'),NOT has_function_privilege('customer_strategy_limit_admin','snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)','EXECUTE')").fetchone(),(True,True))
            expect(label+'_a14_no_direct_derive',c.execute("SELECT to_regprocedure('snapshot_v1.derive_manifest_a14(text,text,text,text,jsonb,jsonb)') IS NULL,has_function_privilege('customer_strategy_limit_admin','snapshot_v1.approve_manifest_a14_plan(text,text,text,jsonb)','EXECUTE'),NOT has_function_privilege('customer_strategy_manifest_a14_gate','snapshot_v1.a14_sources_current(text,text,text,text,bigint,text,bigint,text)','EXECUTE'),NOT has_function_privilege('customer_strategy_manifest_a14_gate','snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','EXECUTE')").fetchone(),(True,True,True,True))
            expect(label+'_a14_form2_trigger_private',c.execute("""SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
              JOIN pg_namespace n ON n.oid=p.pronamespace WHERE t.tgname='manifest_a14_latest_ga4_fence' AND t.tgenabled='O' AND t.tgrelid='snapshot_v1.a14_hold_binding'::regclass AND n.nspname='snapshot_v1' AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proname=t.tgname AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)""").fetchone()[0],1)
            expect(label+'_a14_form2_no_metadata_privilege',c.execute("SELECT NOT has_table_privilege('customer_strategy_manifest_a14_gate','snapshot_v1.ga4_live_setup_proof','SELECT'),NOT has_table_privilege('a14_hold_writer','snapshot_v1.ga4_live_credential','SELECT'),NOT has_function_privilege('a14_hold_writer','snapshot_v1.manifest_a14_latest_ga4_fence()','EXECUTE')").fetchone(),(True,True,True))
            expect(label+'_a14_form2_exact_rls',c.execute("SELECT count(*) FROM pg_policy WHERE polname IN ('manifest_a14_exact_form2_read','manifest_a14_exact_credential_read','manifest_a14_exact_credential_lock')").fetchone()[0],4)
            expect(label+'_a14_derivation_pins_seams',c.execute("SELECT snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,True))
            expect(label+'_a14_derivation_private',c.execute("SELECT NOT has_function_privilege('a14_hold_writer','snapshot_v1.manifest_a14_derive_at_hold()','EXECUTE'),NOT has_table_privilege('a14_hold_writer','snapshot_v1.role_attempt_grant','INSERT'),NOT has_table_privilege('customer_strategy_manifest_a14_gate','snapshot_v1.production_provider_approval','INSERT'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','EXECUTE')").fetchone(),(True,True,True,True))
            for stage in runtime_stages:
                expect(label+'_'+stage+'_runtime_pins_seams',c.execute('SELECT snapshot_v1.manifest_'+stage+'_runtime_pins(),snapshot_v1.manifest_'+stage+'_runtime_seams()').fetchone(),(True,True))
                expect(label+'_'+stage+'_runtime_private',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime',%s,'EXECUTE'),NOT has_function_privilege('role_attempt_runtime',%s,'EXECUTE')",
                    ('snapshot_v1.manifest_'+stage+'_runtime_current(text,text,text,text,bigint,text)','snapshot_v1.manifest_'+stage+'_runtime_pins()')).fetchone(),(True,True))
            expect(label+'_exact_runtime_stage_fences',c.execute("""SELECT array_agg(tgname::text ORDER BY tgname::text) FROM pg_trigger
              WHERE tgname ~ '^manifest_a(01|02|13|14)_(claim_fence|attempt_fence)$' AND tgenabled='O'""").fetchone()[0],
              sorted('manifest_'+stage+'_'+suffix for stage in runtime_stages+('a14',) for suffix in ('claim_fence','attempt_fence')))
            expect(label+'_shared_two_denial_seams',c.execute("SELECT snapshot_v1.manifest_transport_catalog(),(SELECT count(*) FROM pg_trigger WHERE tgname='zz_manifest_transport_deny' AND tgenabled='O' AND tgrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass))").fetchone(),(True,2))
            expect(label+'_shared_private_functions',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_identity(text,text,text)','EXECUTE'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_catalog()','EXECUTE'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_deny()','EXECUTE')").fetchone(),(True,True,True))
            role_specs=[(gm_roles[0],['gm_commitment_v1.locked_enrollment','gm_commitment_v1.profile_parity','gm_form2_v1.current','gm_full_witness_v1.publish','gm_full_witness_v1.source_current','gm_projection_v1.source_parity','gm_witness_v1.publish_metadata'],['gm_commitment_v1','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_v1']), (gm_roles[1],['gm_commitment_v1.decide'],['gm_commitment_v1']), (gm_roles[2],['gm_commitment_v1.decide'],['gm_commitment_v1']), (custody_roles[0],['gm_custody_v1.decide'],['gm_custody_v1']), (custody_roles[1],['gm_custody_v1.locked_metadata','gm_custody_v1.witness_current','gm_full_witness_v1.observe_begin','gm_full_witness_v1.observe_current','gm_full_witness_v1.observe_finish','gm_witness_v1.observe_begin','gm_witness_v1.observe_finish'],['gm_custody_v1','gm_full_witness_v1','gm_witness_v1'])]
            if raw_live:
                source_role,allowed,own_schemas=role_specs[0]
                allowed=sorted(allowed+['gm_raw_live_v1.binding_matches','gm_raw_live_v1.observe_custody','gm_raw_live_v1.publish','gm_raw_live_v1.source_current'])
                role_specs[0]=(source_role,allowed,own_schemas+['gm_raw_live_v1'])
                role_specs.append((raw_live_role,sorted(['gm_raw_live_v1.binding_matches','gm_raw_live_v1.custody_begin','gm_raw_live_v1.custody_current','gm_raw_live_v1.custody_finish','gm_raw_live_v1.custody_ready','gm_raw_live_v1.register']),['gm_raw_live_v1']))
            for role,allowed,own_schemas in role_specs:
                expect(label+'_'+role+'_exact_metadata_only_acl',c.execute("""SELECT array_agg((n.nspname||'.'||p.proname)::text ORDER BY n.nspname,p.proname),count(*)
                    FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND has_function_privilege(%s,p.oid,'EXECUTE')""",(role,)).fetchone(),(allowed,len(allowed)))
                expect(label+'_'+role+'_no_raw_or_schema_expansion',c.execute("""SELECT
                    NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER'))),
                    NOT EXISTS(SELECT FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND NOT (n.nspname=ANY(%s)) AND (has_schema_privilege(%s,n.oid,'USAGE') OR has_schema_privilege(%s,n.oid,'CREATE'))),
                    (SELECT count(*) FROM pg_namespace n WHERE n.nspname=ANY(%s) AND has_schema_privilege(%s,n.oid,'USAGE') AND NOT has_schema_privilege(%s,n.oid,'CREATE'))=%s""",(role,role,own_schemas,role,role,own_schemas,role,role,len(own_schemas))).fetchone(),(True,True,True))
            expect(label+'_profile_parity_private_digest_only',c.execute("""SELECT
                has_function_privilege('profile_owner','gm_commitment_v1.profile_scope()','EXECUTE'),
                has_function_privilege('snapshot_owner','profile_v1.gm_plan_profile_commitments()','EXECUTE'),
                NOT has_function_privilege('snapshot_owner','profile_v1.gm_plan_locked_profile_payloads()','EXECUTE'),
                NOT has_function_privilege('gm_plan_projector','profile_v1.gm_plan_locked_profile_payloads()','EXECUTE'),
                NOT has_function_privilege('gm_plan_projector','profile_v1.gm_plan_profile_commitments()','EXECUTE'),
                NOT has_function_privilege('gm_plan_projector','gm_commitment_v1.profile_scope()','EXECUTE'),
                NOT (SELECT rolcanlogin FROM pg_roles WHERE rolname='profile_owner'),
                (SELECT NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolinherit) FROM pg_roles WHERE rolname='snapshot_owner')""").fetchone(),(True,)*8)
            expect(label+'_restricted_witness_extension_only',c.execute("""SELECT
                (SELECT count(*) FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pgrowlocks' AND n.nspname='gm_witness_ext'),
                has_function_privilege('snapshot_owner','gm_witness_ext.pgrowlocks(text)','EXECUTE'),
                NOT has_function_privilege('gm_plan_projector','gm_witness_ext.pgrowlocks(text)','EXECUTE'),
                NOT has_function_privilege('customer_strategy_gm_custody_reader','gm_witness_ext.pgrowlocks(text)','EXECUTE'),
                NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))""").fetchone(),(1,True,True,True,True))
            expect(label+'_witness_no_source_or_observation_records',c.execute("SELECT (SELECT count(*) FROM gm_witness_v1.source_row),(SELECT count(*) FROM gm_witness_v1.observation)").fetchone(),(0,0))
            expect(label+'_full_source_projection_owner_only_exact_rls',c.execute("""SELECT count(*),
                bool_and(polroles=ARRAY['snapshot_owner'::regrole::oid] AND polcmd IN ('r','w') AND
                  CASE WHEN polcmd='w' THEN pg_get_expr(polwithcheck,polrelid)='false' ELSE polwithcheck IS NULL END)
                FROM pg_policy WHERE polname IN ('gm_projection_exact_read','gm_projection_exact_lock')""").fetchone(),(41,True))
            expect(label+'_full_witness_empty_rls',c.execute("""SELECT
                (SELECT count(*) FROM gm_full_witness_v1.source_row),(SELECT count(*) FROM gm_full_witness_v1.observation),
                (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='gm_full_witness_v1' AND c.relname IN ('source_row','observation') AND c.relrowsecurity AND c.relforcerowsecurity AND c.relowner='snapshot_owner'::regrole)""").fetchone(),(0,0,2))
            expect(label+'_form2_owner_scoped_policies',c.execute("SELECT count(*),bool_and(polroles=ARRAY['snapshot_owner'::regrole::oid]) FROM pg_policy WHERE polname IN ('gm_form2_exact_read','gm_form2_exact_lock')").fetchone(),(4,True))
            expect(label+'_launch_exact_prerequisites_and_empty',c.execute("SELECT snapshot_v1.manifest_launch_prerequisites(),(SELECT count(*) FROM snapshot_v1.manifest_launch_binding),(SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_launch_revoked),(SELECT count(*) FROM snapshot_v1.manifest_launch_observed),(SELECT count(*) FROM pg_trigger WHERE tgname='zz_manifest_launch_observe_presend' AND tgenabled='O')").fetchone(),(True,0,0,0,0,1))
            expect(label+'_launch_reviewer_exact_acl',c.execute("""SELECT array_agg((n.nspname||'.'||p.proname)::text ORDER BY n.nspname,p.proname),count(*)
                FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND has_function_privilege(%s,p.oid,'EXECUTE')""",(launch_role,)).fetchone(),(['snapshot_v1.approve_manifest_launch','snapshot_v1.revoke_manifest_launch'],2))
            expect(label+'_launch_reviewer_no_raw_or_cross_schema',c.execute("""SELECT NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER'))),
                NOT EXISTS(SELECT FROM pg_namespace n WHERE n.nspname IN ('profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND (has_schema_privilege(%s,n.oid,'USAGE') OR has_schema_privilege(%s,n.oid,'CREATE'))),
                has_schema_privilege(%s,'snapshot_v1','USAGE') AND NOT has_schema_privilege(%s,'snapshot_v1','CREATE')""",(launch_role,)*6).fetchone(),(True,True,True))
            expect(label+'_full_source_and_witness_no_public_functions',c.execute("""SELECT NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname IN ('gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))""").fetchone()[0],True)
            expect(label+'_gm_no_enrollment_or_decisions',c.execute("SELECT (SELECT count(*) FROM gm_commitment_v1.enrollment),(SELECT count(*) FROM gm_commitment_v1.decision),(SELECT count(*) FROM gm_custody_v1.enrollment),(SELECT count(*) FROM gm_custody_v1.decision)").fetchone(),(0,0,0,0))
            expect(label+'_new_runtime_no_provider_presend_or_gm_authority',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.deepseek_presend),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE role='GM'),(SELECT count(*) FROM snapshot_v1.gm_hold_binding)").fetchone(),(0,0,0))
            expect(label+'_a14_no_hold_or_grants',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.a14_hold_approval),(SELECT count(*) FROM snapshot_v1.a14_hold_binding),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE role='A14')").fetchone(),(0,0,0))
            expect(label+'_stage_no_provider_outputs',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding),(SELECT count(*) FROM snapshot_v1.a13_result_consent)").fetchone(),(0,0,0))
        with admin() as c:
            expect(label+'_display_original_pins_current',c.execute("SELECT snapshot_v1.gm_shown_rules_unchanged()").fetchone()[0],True)
            expect(label+'_display_no_principal_or_decision',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.gm_display_principal),(SELECT count(*) FROM snapshot_v1.gm_accepted_display)").fetchone(),(0,0))
            expect(label+'_display_approver_exact_acl',c.execute("""SELECT array_agg((n.nspname||'.'||p.proname)::text ORDER BY n.nspname,p.proname),count(*)
              FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1')
              AND has_function_privilege(%s,p.oid,'EXECUTE')""",(display_role,)).fetchone(),(['snapshot_v1.approve_gm_display','snapshot_v1.revoke_gm_display'],2))
            expect(label+'_display_approver_no_raw_or_cross_schema',c.execute("""SELECT
              NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND p.relkind IN ('r','p','v','m','f')
                AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER'))),
              NOT EXISTS(SELECT FROM pg_namespace n WHERE n.nspname IN ('profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND (has_schema_privilege(%s,n.oid,'USAGE') OR has_schema_privilege(%s,n.oid,'CREATE'))),
              has_schema_privilege(%s,'snapshot_v1','USAGE') AND NOT has_schema_privilege(%s,'snapshot_v1','CREATE')""",(display_role,)*6).fetchone(),(True,True,True))
        accept_reader=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True)
        old_reader=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB)
        expect(label+'_display_reader_swap_ready',(accept_reader.ready(),old_reader.ready()),(True,False))
        expect(label+'_display_no_session_no_content',accept_reader.latest(b'0'*32),Response(401))
        with db(display_role) as c:
            expect(label+'_display_unbound_approve_revoke_denied',(
              c.execute("SELECT snapshot_v1.approve_gm_display('Lale','Okur','unbound',1,%s,%s,'unbound',clock_timestamp()+interval '1 minute')",('0'*64,'1'*64)).fetchone()[0],
              c.execute("SELECT snapshot_v1.revoke_gm_display('Lale','Okur','unbound',1,'unbound')").fetchone()[0]),(False,False))
        owner_cross_exact(label)
        # No direct privilege changes to pre-existing logins after all new overlays are installed.
        expect(label+'_all_existing_login_acl_exact',all_existing_acl(),before_new_acl)
        with db(gm_roles[0]) as c:
            expect(label+'_gm_unbound_metadata_denied',c.execute("SELECT * FROM gm_commitment_v1.locked_enrollment()").fetchall(),[])
            expect(label+'_gm_unbound_profile_parity_denied',c.execute('SELECT * FROM gm_commitment_v1.profile_parity()').fetchall(),[])
            expect(label+'_gm_unbound_witness_publish_denied',c.execute('SELECT * FROM gm_witness_v1.publish_metadata()').fetchall(),[])
            expect(label+'_gm_unbound_full_source_parity_denied',c.execute('SELECT * FROM gm_projection_v1.source_parity()').fetchall(),[])
            expect(label+'_gm_unbound_full_witness_publish_denied',c.execute('SELECT * FROM gm_full_witness_v1.publish()').fetchall(),[])
            expect(label+'_gm_unbound_form2_denied',c.execute('SELECT * FROM gm_form2_v1.current()').fetchall(),[])
            expect(label+'_gm_unbound_source_callback_denied',c.execute('SELECT * FROM gm_full_witness_v1.source_current()').fetchall(),[])
            if raw_live:
                for method in ('publish','source_current','observe_custody'):
                    expect(label+'_raw_live_source_unbound_'+method,c.execute('SELECT gm_raw_live_v1.'+method+'(%s)',('0'*64,)).fetchone()[0],False)
                expect(label+'_raw_live_source_unbound_binding',c.execute("SELECT gm_raw_live_v1.binding_matches(%s,%s,%s,42001,42002,1)",('0'*64,'1'*64,'2'*64)).fetchone()[0],False)
        if raw_live:
            with admin() as c:expect(label+'_raw_live_empty_no_authority',c.execute("SELECT (SELECT count(*) FROM gm_raw_live_v1.source_row),(SELECT count(*) FROM gm_raw_live_v1.registration),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0,0))
            with db(raw_live_role) as c:
                for method in ('custody_ready','register','custody_begin','custody_current','custody_finish'):
                    expect(label+'_raw_live_custody_unbound_'+method,c.execute('SELECT gm_raw_live_v1.'+method+'(%s)',('0'*64,)).fetchone()[0],False)
                expect(label+'_raw_live_custody_unbound_binding',c.execute("SELECT gm_raw_live_v1.binding_matches(%s,%s,%s,42001,42002,1)",('0'*64,'1'*64,'2'*64)).fetchone()[0],False)
        for role in gm_roles[1:]:
            with db(role) as c:
                expect(label+'_'+role+'_unbound_decide_denied',c.execute("SELECT gm_commitment_v1.decide(%s,'approve')",('0'*64,)).fetchone()[0],False)
        with db(custody_roles[0]) as c:
            expect(label+'_custody_unbound_decide_denied',c.execute("SELECT gm_custody_v1.decide(%s,%s,'approve')",('0'*64,'1'*64)).fetchone()[0],False)
        with db(custody_roles[1]) as c:
            expect(label+'_custody_unbound_metadata_denied',c.execute("SELECT * FROM gm_custody_v1.locked_metadata()").fetchall(),[])
            expect(label+'_custody_unbound_witness_denied',c.execute("SELECT gm_custody_v1.witness_current(%s,%s,'123',pg_backend_pid())",('0'*64,'1'*64)).fetchone()[0],False)
            expect(label+'_custody_unbound_observe_begin_denied',c.execute('SELECT * FROM gm_witness_v1.observe_begin()').fetchall(),[])
            expect(label+'_custody_unbound_observe_finish_denied',c.execute('SELECT * FROM gm_witness_v1.observe_finish()').fetchall(),[])
            expect(label+'_custody_unbound_full_observe_begin_denied',c.execute('SELECT * FROM gm_full_witness_v1.observe_begin()').fetchall(),[])
            expect(label+'_custody_unbound_full_observe_finish_denied',c.execute('SELECT * FROM gm_full_witness_v1.observe_finish()').fetchall(),[])
            expect(label+'_custody_unbound_current_callback_denied',c.execute('SELECT * FROM gm_full_witness_v1.observe_current()').fetchall(),[])
        if broker_metadata:
            with admin() as c:
                expect(label+'_broker_metadata_prerequisites',c.execute("SELECT snapshot_v1.broker_metadata_prerequisites() AND snapshot_v1.manifest_transport_catalog()").fetchone()[0],True)
                expect(label+'_broker_exact_function_acl',c.execute("""SELECT array_agg((n.nspname||'.'||p.proname)::text ORDER BY n.nspname,p.proname),count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                   WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND has_function_privilege(%s,p.oid,'EXECUTE')""",(broker_role,)).fetchone(),(['snapshot_v1.broker_mark_unknown','snapshot_v1.request_broker_launch'],2))
                expect(label+'_broker_no_raw_or_cross_schema_or_consumer',c.execute("""SELECT NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER'))),
                   NOT EXISTS(SELECT FROM pg_namespace n WHERE n.nspname IN ('profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND (has_schema_privilege(%s,n.oid,'USAGE') OR has_schema_privilege(%s,n.oid,'CREATE'))),
                   has_schema_privilege(%s,'snapshot_v1','USAGE') AND NOT has_schema_privilege(%s,'snapshot_v1','CREATE'),
                   NOT has_function_privilege('role_attempt_runtime','snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','EXECUTE')""",(broker_role,)*6).fetchone(),(True,True,True,True))
                expect(label+'_broker_no_binding_request_or_dispatch',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.manifest_broker_disabled),(SELECT count(*) FROM snapshot_v1.manifest_broker_request),(SELECT count(*) FROM snapshot_v1.manifest_broker_consumed),(SELECT count(*) FROM snapshot_v1.manifest_broker_unknown),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0,0,0,0,0))
            with db(broker_role) as c:
                expect(label+'_broker_unbound_request_unknown_denied',(c.execute("SELECT snapshot_v1.request_broker_launch(1,%s,%s,%s,%s,clock_timestamp()+interval '1 minute')",('0'*64,'1'*64,'2'*64,'3'*64)).fetchone()[0],c.execute("SELECT snapshot_v1.broker_mark_unknown(1,%s)",('3'*64,)).fetchone()[0]),(False,False))
        if raw_purpose:
            with admin() as c:
                expect(label+'_raw_purpose_empty_no_authority',c.execute("SELECT (SELECT count(*) FROM gm_raw_purpose_v1.enrollment),(SELECT count(*) FROM gm_raw_purpose_v1.decision),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0,0))
            for role in raw_roles:
                with admin() as c:
                    expect(label+'_'+role+'_raw_exact_metadata_acl',c.execute("""SELECT array_agg((n.nspname||'.'||p.proname)::text ORDER BY n.nspname,p.proname),count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND has_function_privilege(%s,p.oid,'EXECUTE')""",(role,)).fetchone(),(['gm_raw_purpose_v1.decide'],1))
                    expect(label+'_'+role+'_raw_no_table_or_cross_schema',c.execute("""SELECT NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(%s,p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,p.oid,'DELETE,TRUNCATE,TRIGGER'))),
                    NOT EXISTS(SELECT FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_form2_v1','gm_raw_live_v1') AND (has_schema_privilege(%s,n.oid,'USAGE') OR has_schema_privilege(%s,n.oid,'CREATE'))),
                    has_schema_privilege(%s,'gm_raw_purpose_v1','USAGE') AND NOT has_schema_privilege(%s,'gm_raw_purpose_v1','CREATE')""",(role,)*6).fetchone(),(True,True,True))
                with db(role) as c:expect(label+'_'+role+'_raw_unbound_denied',c.execute("SELECT gm_raw_purpose_v1.decide(%s,'approve')",('0'*64,)).fetchone()[0],False)
        with db(launch_role) as c:
            expect(label+'_launch_unbound_approve_revoke_denied',(c.execute("SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,clock_timestamp()+interval '1 minute')",('0'*64,'1'*64,'2'*64)).fetchone()[0],c.execute('SELECT snapshot_v1.revoke_manifest_launch()').fetchone()[0]),(False,False))
        for role,inventory in pre_a14_acl.items():expect(label+'_'+role+'_derivation_no_direct_acl_change',acl_inventory(role),inventory)
        for stage,role in (('a01','customer_strategy_manifest_gate'),('a02','customer_strategy_manifest_a02_gate'),('a13','customer_strategy_manifest_a13_gate')):
            with db(role) as c:
                expect(label+'_'+stage+'_unbound_prepare',c.execute('SELECT snapshot_v1.prepare_manifest_'+stage+'(%s,%s,%s,%s,%s::jsonb,%s::jsonb)',('Lale','Okur','unbound','unbound','{}','{}')).fetchone()[0],False)
                expect(label+'_'+stage+'_unbound_derive',c.execute('SELECT snapshot_v1.derive_manifest_'+stage+'(%s,%s,%s,%s,%s::jsonb,%s::jsonb)',('Lale','Okur','unbound','unbound','{}','{}')).fetchone()[0],False)
        with db('customer_strategy_manifest_a14_gate') as c:
            expect(label+'_a14_unbound_prepare',c.execute("SELECT snapshot_v1.prepare_manifest_a14(%s,%s,%s,%s,%s::jsonb,%s::jsonb)",('Lale','Okur','unbound','unbound','{}','{}')).fetchone()[0],False)
        with admin() as c:
            expect(label+'_no_provider_or_diagnostic',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),to_regclass('snapshot_v1.customer_strategy_a01_fixture_event') IS NULL").fetchone(),(0,True))
        expect(label+'_canonical_and_seeded_rows',digest_rows(),before)
    scope_checks('joined')
    # Existing fixture-proven empty rollback pairs only, in reverse order. Seed rows remain populated throughout.
    for name in reversed(new_order):
        install(name+'_down.proposal.sql')
        if name=='gm_commitment_full_source_parity_v1':
            # Intermediate rollback must restore the old internal profile body
            # before the older parity layer itself is removed.
            expect('full_source_down_exact_original_profile_scope_restored',profile_scope_pin(),original_profile_scope)
            with admin() as c:
                expect('full_witness_source_down_removes_only_own_schemas',c.execute("""SELECT to_regnamespace('gm_projection_v1') IS NULL,
                    to_regnamespace('gm_full_witness_v1') IS NULL,to_regnamespace('gm_witness_v1') IS NOT NULL,
                    to_regnamespace('gm_witness_ext') IS NOT NULL""").fetchone(),(True,True,True,True))
    if broker_metadata:
        with admin() as c:expect('broker_empty_rollback_removed',c.execute("SELECT to_regclass('snapshot_v1.manifest_broker_binding') IS NULL,to_regclass('snapshot_v1.manifest_broker_unknown') IS NULL,to_regprocedure('snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)') IS NULL,NOT has_schema_privilege(%s,'snapshot_v1','USAGE')",(broker_role,)).fetchone(),(True,True,True,True))
    if raw_purpose:
        with admin() as c:expect('raw_purpose_empty_rollback_schema_removed',c.execute("SELECT to_regnamespace('gm_raw_purpose_v1') IS NULL").fetchone()[0],True)
    if raw_live:
        with admin() as c:expect('raw_live_empty_rollback_schema_removed',c.execute("SELECT to_regnamespace('gm_raw_live_v1') IS NULL").fetchone()[0],True)
    # Reverse review-only removal occurs while the older proposals and seeded data remain present.
    # Compare exact privilege and data snapshots before further rollback.
    expect('new_runtime_rollback_acl_exact',all_existing_acl(),before_new_acl)
    expect('new_runtime_rollback_internal_owner_cross_acl_exact',cross_owner_acl(),before_owner_cross_acl)
    expect('new_runtime_rollback_seed_exact',digest_rows(),before)
    with admin() as c:
        expect('new_runtime_rollback_removes_only_new_objects',c.execute("""SELECT
          to_regnamespace('gm_commitment_v1') IS NULL AND to_regnamespace('gm_custody_v1') IS NULL,
          to_regnamespace('gm_witness_v1') IS NULL AND to_regnamespace('gm_witness_ext') IS NULL AND to_regnamespace('gm_projection_v1') IS NULL AND to_regnamespace('gm_full_witness_v1') IS NULL AND to_regnamespace('gm_form2_v1') IS NULL AND to_regclass('snapshot_v1.manifest_launch_binding') IS NULL AND NOT EXISTS(SELECT FROM pg_extension WHERE extname='pgrowlocks'),
          to_regprocedure('profile_v1.gm_plan_locked_profile_payloads()') IS NULL AND to_regprocedure('profile_v1.gm_plan_profile_commitments()') IS NULL,
          to_regprocedure('snapshot_v1.manifest_transport_catalog()') IS NULL,
          NOT EXISTS(SELECT FROM pg_trigger WHERE tgname='zz_manifest_transport_deny'),
          NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname=ANY(%s)),
          snapshot_v1.manifest_a14_derivation_seams()""",([f'manifest_{stage}_runtime_current' for stage in runtime_stages],)).fetchone(),(True,True,True,True,True,True,True))
        expect('new_runtime_rollback_preserves_old_stage_fences',c.execute("""SELECT count(*) FROM pg_trigger
          WHERE tgname ~ '^manifest_a(01|02|13|14)_(dispatch_stopped|hold_binding_fence)$' AND tgenabled='O'""").fetchone()[0],8)
    install('gm_accepted_display_v1_down.proposal.sql')
    expect('display_empty_rollback_acl_exact',all_existing_acl(),before_display_acl)
    expect('display_empty_rollback_old_009_067_exact',original_display_functions(),before_display_functions)
    with admin() as c:
        expect('display_empty_rollback_objects_removed',c.execute("SELECT to_regprocedure('snapshot_v1.read_gm_accepted_draft_v1(bytea)') IS NULL,to_regclass('snapshot_v1.gm_display_principal') IS NULL,to_regclass('snapshot_v1.gm_accepted_display') IS NULL,NOT has_schema_privilege(%s,'snapshot_v1','USAGE')",(display_role,)).fetchone(),(True,True,True,True))
    expect('display_empty_rollback_reader_restored',(GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB).ready(),GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True).ready()),(True,False))
    for name in ('customer_budget_read_v1','customer_strategy_manifest_a14_derivation','customer_strategy_manifest_a14_form2','customer_strategy_manifest_a14_hold_bridge','customer_strategy_manifest_a13_derivation','customer_strategy_manifest_a02_derivation','ga4_report_proof_v1','ga4_setup_proof_v1','ga4_answer_stream_v1','046_ga4_extended_reports','customer_strategy_manifest_a01_derivation','customer_strategy_manifest_v1'):
        install(name+'_down.proposal.sql')
    for name in ('customer_strategy_manifest_v1','customer_strategy_manifest_a01_derivation','046_ga4_extended_reports','ga4_answer_stream_v1','ga4_setup_proof_v1','ga4_report_proof_v1','customer_strategy_manifest_a02_derivation','customer_strategy_manifest_a13_derivation','customer_strategy_manifest_a14_hold_bridge','customer_strategy_manifest_a14_form2','customer_strategy_manifest_a14_derivation','customer_budget_read_v1'):
        install(name+'.proposal.sql')
    install('gm_accepted_display_v1.proposal.sql')
    display_acl_exact('display_reapply')
    install_new_order('reapplied')
    scope_checks('reapplied')
    if os.getenv('SMARTON_GM_RECOVERY_GATE_ONLY')=='1':
        import gm_metadata_recovery_gate_case
        gm_metadata_recovery_gate_case.run(admin,db,expect,pg)
    print(json.dumps({'combined_disposable_pg16':True,'passed':len(checks),'checks':checks,'fixture_roles':len(pg.ROLES),'ordered_proposals':True,'stage_fences':['A01','A02','A13','A14'],'runtime_stages':[stage.upper() for stage in runtime_stages+('a14',)],'shared_send_deny':True,'gm_enrollment_metadata_only':True,'gm_custody_metadata_only':True,'gm_profile_parity_digest_only':True,'gm_transaction_witness_metadata_only':True,'gm_full_source_parity_metadata_only':True,'gm_full_witness_metadata_only':True,'gm_full_source_profile_scope_restored':True,'gm_form2_current_prerequisite':True,'gm_current_callback_metadata_only':True,'independent_launch_observation_only':True,'broker_metadata_only':broker_metadata,'raw_purpose_metadata_only':raw_purpose,'raw_live_metadata_only':raw_live,'gm_internal_owner_acl_exact':True,'gm_storage_read_authorized':False,'gm_source_access_authorized':False,'existing_login_acl_unchanged':True,'accepted_display_overlay':True,'display_approver_unbound':True,'display_old009_067_unchanged':True,'a14_derivation_fenced':True,'a14_no_direct_derive':True,'a14_form2_fence':True,'canonical_unchanged':True,'existing_seed_rows_retained':True,'provider_calls':0,'canonical_adopted':False,'production_ready':False}),flush=True)

if __name__=='__main__':run()
