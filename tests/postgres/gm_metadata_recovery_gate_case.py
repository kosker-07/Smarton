"""Disposable combined recovery statement gate proof, no logical backup or restore."""
from pathlib import Path
import psycopg
from internal.recovery.fenced_restore import gate_problems
from psycopg import sql

TABLES=[('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation')]
EXPECTED=sorted('.'.join(x) for x in TABLES)
def run(admin,db,expect,pg):
    assert pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'
    m=Path(__file__).resolve().parents[2]/'internal/db'
    def owner_install(name):
        with db('snapshot_owner') as c:c.execute((m/name).read_text(),prepare=False);c.commit()
    with admin() as c:
        for role in ('owner_password_runtime','recovery_operator'):
            if not c.execute('SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s)',(role,)).fetchone()[0]:
                c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role)))
        c.commit()
    owner_install('owner_password_v1.sql');owner_install('owner_recovery_gate_v1.proposal.sql')
    with db('snapshot_owner') as c:c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.write_recovery_gate() TO profile_owner');c.commit()
    with admin() as c:
        c.execute('SET SESSION AUTHORIZATION profile_owner')
        c.execute((m/'profile_recovery_gate_v1.proposal.sql').read_text(),prepare=False);c.commit()
    def before():
        with admin() as c:
            acl=c.execute("""SELECT n.nspname,c.relname,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_full_witness_v1','gm_projection_v1') AND c.relkind IN ('r','p','f') ORDER BY 1,2""").fetchall()
            old=c.execute("""SELECT n.nspname,c.relname,t.tgname,t.tgtype,t.tgfoid,t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','owner_password_v1') AND (left(t.tgname,15)='a_recovery_gate' OR t.tgname='end_owner_session_on_quarantine') ORDER BY 1,2,3""").fetchall()
            return acl,old
    def missing():
        with admin() as c:return gate_problems(c)
    baseline=before()
    expect('gm_recovery_exact_missing_eight',missing(),EXPECTED)
    owner_install('gm_metadata_recovery_gate_v1.proposal.sql')
    expect('gm_recovery_full_inventory_gated',missing(),[])
    expect('gm_recovery_existing_trigger_acl_unchanged',before(),baseline)
    down=(m/'gm_metadata_recovery_gate_v1_down.proposal.sql').read_text()
    with admin() as c:c.execute(down,prepare=False);c.commit()
    expect('gm_recovery_empty_rollback_only_new',missing(),EXPECTED)
    expect('gm_recovery_empty_rollback_preserves_old',before(),baseline)
    owner_install('gm_metadata_recovery_gate_v1.proposal.sql')
    expect('gm_recovery_reapply_full_inventory',missing(),[])
    with db('snapshot_owner') as c:
        c.execute("""INSERT INTO gm_commitment_v1.enrollment VALUES(true,'fixture','fixture','fixture','fixture',1,'fixture','deepseek','deepseek-flash',repeat('0',64),repeat('1',64),repeat('2',64),floor(extract(epoch FROM clock_timestamp()))::bigint+600,'[[],[],[],[],[],[]]'::jsonb)""")
        digest=c.execute('SELECT gm_commitment_v1.enrollment_sha(e) FROM gm_commitment_v1.enrollment e').fetchone()[0]
        c.commit()
    with db('gm_plan_owner_approver') as c:
        expect('gm_recovery_open_actual_independent_metadata_decision',c.execute("SELECT gm_commitment_v1.decide(%s,'approve')",(digest,)).fetchone()[0],True);c.commit()
    with admin() as c:
        try:c.execute(down,prepare=False)
        except psycopg.Error as e:expect('gm_recovery_populated_rollback_denied',e.diag.message_primary,'GM recovery rollback populated');c.rollback()
        else:raise AssertionError('populated down accepted')
    expect('gm_recovery_populated_gate_retained',missing(),[])
    with admin() as c:
        # Offline witness metadata provisioning only, same fixed digest as independently approved enrollment.
        c.execute('INSERT INTO gm_full_witness_v1.source_row VALUES(%s,floor(extract(epoch FROM clock_timestamp()))::bigint+300)',(digest,));c.commit()
        expect('gm_recovery_open_full_witness_metadata_provisioned',c.execute('SELECT enrollment_sha FROM gm_full_witness_v1.source_row').fetchone()[0],digest)
    with db('gm_plan_projector') as c:expect('gm_recovery_full_witness_no_actual_canonical_sources',c.execute('SELECT * FROM gm_full_witness_v1.publish()').fetchall(),[])
    def counts():
        with admin() as c:return tuple(c.execute(sql.SQL('SELECT count(*) FROM {}.{}').format(sql.Identifier(s),sql.Identifier(t))).fetchone()[0] for s,t in TABLES)
    expect('gm_recovery_metadata_only_fixture_counts',counts(),(1,1,0,0,0,0,1,0))
    with db('gm_plan_projector') as c:expect('gm_recovery_no_actual_source_authority',c.execute('SELECT * FROM gm_commitment_v1.locked_enrollment()').fetchall(),[])
    # Actual irreversible canonical quarantine on this disposable database only.
    with admin() as c:
        c.execute('SET SESSION AUTHORIZATION recovery_operator')
        expect('gm_recovery_actual_quarantine',c.execute('SELECT snapshot_v1.quarantine_restored_database()').fetchone()[0],True);c.commit()
    with admin() as c:expect('gm_recovery_actual_state',c.execute('SELECT state FROM snapshot_v1.recovery_control').fetchone()[0],'QUARANTINED')
    def denied(role,stmt,args=()):
        with db(role) as c:
            try:c.execute(stmt,args)
            except psycopg.Error as e:
                c.rollback();return e.diag.message_primary=='recovery quarantine'
            return False
    expect('gm_recovery_actual_independent_revoke_denied',denied('gm_plan_owner_approver',"SELECT gm_commitment_v1.decide(%s,'revoke')",(digest,)),True)
    for s,t in TABLES:
        with admin() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",(s+'.'+t,)).fetchone()[0]
        rel=sql.SQL('{}.{}').format(sql.Identifier(s),sql.Identifier(t));field=sql.Identifier(col)
        for op,stmt in (
            ('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),
            ('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),
            ('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),
            ('truncate',sql.SQL('TRUNCATE {}').format(rel))):
            expect('gm_recovery_'+s+'_'+t+'_'+op+'_statement_denied',denied('snapshot_owner',stmt),True)
    expect('gm_recovery_metadata_evidence_preserved',counts(),(1,1,0,0,0,0,1,0))
    expect('gm_recovery_full_catalog_post_quarantine',missing(),[])
    expect('gm_recovery_existing_gates_and_acl_preserved',before(),baseline)
    with admin() as c:
        try:c.execute(down,prepare=False)
        except psycopg.Error as e:expect('gm_recovery_quarantine_rollback_denied',e.diag.message_primary,'GM recovery rollback quarantine');c.rollback()
        else:raise AssertionError('quarantined rollback accepted')
