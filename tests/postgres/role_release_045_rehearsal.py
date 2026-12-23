"""Disposable-only operator/restore framework, deliberately not a launch script.
Final 044 and independently accepted manifest pins are required for release;
this helper captures candidate evidence, not approval.
"""
from internal.db.role_release_review import (
    need, intact, require_fixture_db, provision_fixture_roles, capture_catalog, effective_acl,
)
from internal.db.a13_source_migration import _verified, verify_a13_source
from internal.db.a13_migration import _history

def rehearse_source(db,plan,passwords,*,database,admin,commit_disposable=False):
    """Apply pinned proposal chain atomically, ledger remains exact 024.
    Default rolls back all changes. Commit option is disposable for pg_dump only.
    """
    intact(plan);require_fixture_db(db,expected_database=database,expected_admin=admin)
    # verify_a13_source requires snapshot_owner; admin verifies same canonical
    # catalog under its own transaction and existing migration advisory lock.
    with db.transaction() as tx:
        row=db.execute('SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()
        need(row==(database,admin,admin,True,True),'fixture_admin')
        prior,n=_history(db);_verified(db,prior,n)
        tracked=('role_attempt_runtime','production_grant_issuer','production_provider_approver')
        before=effective_acl(db,tracked)
        provision_fixture_roles(db,plan,passwords,expected_database=database)
        for name,pin,text in plan.source_bodies:
            db.execute(text,prepare=False);db.execute('RESET ROLE')
        after=effective_acl(db,tracked)
        # Existing provider approver rights remain unchanged. Runtime adds
        # only manifest functions, no raw tables/columns/schema rights drift.
        need(after['production_provider_approver']==before['production_provider_approver'],'provider_approver_acl_drift')
        for field in ('tables','columns','schemas'):
            need(after['role_attempt_runtime'][field]==before['role_attempt_runtime'][field],'runtime_direct_acl_drift')
        added=set(after['role_attempt_runtime']['functions'])-set(before['role_attempt_runtime']['functions'])
        need(added==set(plan.document['existingRoleAddedFunctions']['role_attempt_runtime']),'runtime_function_delta')
        need(set(before['role_attempt_runtime']['functions']).issubset(after['role_attempt_runtime']['functions']),'runtime_function_loss')
        # Only four intentional operator hold-approval inserts on new tables.
        issuer='production_grant_issuer'
        old=set(before[issuer]['tables']);new=set(after[issuer]['tables'])
        allowed={('snapshot_v1',name,'INSERT') for name in ('a01_hold_approval','a02_hold_approval','a14_hold_approval','gm_hold_approval')}
        need(new-old==allowed and old.issubset(new),'issuer_table_delta')
        for schema,table,column,priv in set(after[issuer]['columns'])-set(before[issuer]['columns']):
            need((schema,table,priv) in allowed,'issuer_column_delta')
        need(after[issuer]['functions']==before[issuer]['functions'] and after[issuer]['schemas']==before[issuer]['schemas'],'issuer_other_delta')
        result=capture_catalog(db,plan)
        observed=db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        need(observed==prior,'rehearsal_ledger_mutated')
        if not commit_disposable:
            from psycopg import Rollback
            raise Rollback(tx)
    return {'candidate':result,'ledger':prior,'committedDisposable':commit_disposable,'fixturePort':int(db.info.port),'canonicalAdopted':False}

def verify_quarantined_restore(target_admin,*,plan,database,admin,source_evidence,target_recovery_factory):
    """Called AFTER independent target-only quarantine; caller supplies no raw data.
    Existing restore harness must compare populated immutable row hashes and
    role-only owner ACL normalization separately before calling this check.
    """
    intact(plan);require_fixture_db(target_admin,expected_database=database,expected_admin=admin)
    # Strictly bind the existing RecoveryQuarantine adapter to the distinct
    # target port, never source or a service/production connection.
    port=int(target_admin.info.port)
    need(source_evidence['committedDisposable'] is True and source_evidence['fixturePort']!=port,'restore_not_distinct')
    from internal.recovery.quarantine import RecoveryQuarantine
    def guarded_target():
        db=target_recovery_factory()
        try:
            need(db.info.host=='127.0.0.1' and int(db.info.port)==port and db.info.dbname==database and db.info.user=='recovery_operator','restore_operator_target')
            return db
        except Exception:
            db.close();raise
    need(RecoveryQuarantine(guarded_target,expected_database=database).quarantine() is True,'target_quarantine_failed')
    with target_admin.transaction():
        row=target_admin.execute("SELECT state,quarantined_at IS NOT NULL FROM snapshot_v1.recovery_control WHERE singleton").fetchone()
        need(row==('QUARANTINED',True),'target_not_quarantined')
        restored=capture_catalog(target_admin,plan)
        need(restored==source_evidence['candidate'],'restore_catalog_or_acl_drift')
        ledger=target_admin.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        need(ledger==source_evidence['ledger'],'restore_ledger_drift')
    return {'quarantined':True,'catalogAndACLExact':True,'canonicalAdopted':False}
