"""Disposable combined recovery statement gate proof, no logical backup or restore."""
from pathlib import Path
import psycopg
from internal.recovery.fenced_restore import gate_problems
from psycopg import sql

TABLES=[('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation')]
EXPECTED=sorted('.'.join(x) for x in TABLES)
LAUNCH=['manifest_launch_binding','manifest_launch_approval','manifest_launch_revoked','manifest_launch_observed']
BROKER=['manifest_broker_binding','manifest_broker_disabled','manifest_broker_request','manifest_broker_consumed','manifest_broker_unknown']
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
    # Launch proposal tables are in snapshot_v1 and must be covered by the
    # existing owner gate's exact all-snapshot inventory. Do not create new product triggers.
    def launch_acl():
        with admin() as c:return c.execute("""SELECT c.relname,c.relowner::regrole::text,c.relacl::text,
            c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='snapshot_v1' AND c.relname=ANY(%s) ORDER BY 1""",(LAUNCH,)).fetchall()
    raw_purpose=__import__('os').getenv('SMARTON_COMBINED_RAW_PURPOSE')=='yes'
    RAW=[('gm_raw_purpose_v1','enrollment'),('gm_raw_purpose_v1','decision')]
    RAW_EXPECTED=sorted('.'.join(x) for x in RAW) if raw_purpose else []
    def raw_acl():
        with admin() as c:return c.execute("""SELECT c.relname,c.relowner::regrole::text,c.relacl::text,c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='gm_raw_purpose_v1' AND c.relname IN ('enrollment','decision') ORDER BY 1""").fetchall()
    raw_before=raw_acl()
    raw_live=__import__('os').getenv('SMARTON_COMBINED_RAW_LIVE')=='yes'
    LIVE=[('gm_raw_live_v1','source_row'),('gm_raw_live_v1','registration')]
    LIVE_EXPECTED=sorted('.'.join(x) for x in LIVE) if raw_live else []
    if raw_live:assert raw_purpose
    def live_acl():
        with admin() as c:return c.execute("""SELECT c.relname,c.relowner::regrole::text,c.relacl::text,c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='gm_raw_live_v1' AND c.relname IN ('source_row','registration') ORDER BY 1""").fetchall()
    live_before=live_acl() if raw_live else []
    if raw_live:assert len(live_before)==2 and all(row[1]=='snapshot_owner' and row[3] and row[4] for row in live_before)
    if raw_purpose:assert len(raw_before)==2 and all(row[1]=='snapshot_owner' and row[3] and row[4] for row in raw_before)
    broker_metadata=__import__('os').getenv('SMARTON_COMBINED_BROKER_METADATA')=='yes'
    def broker_acl():
        with admin() as c:return c.execute("""SELECT c.relname,c.relowner::regrole::text,c.relacl::text,c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname=ANY(%s) ORDER BY 1""",(BROKER,)).fetchall()
    broker_before=broker_acl()
    if broker_metadata:assert len(broker_before)==5 and all(row[1]=='snapshot_owner' and row[3] and row[4] for row in broker_before)
    launch_before=launch_acl()
    assert len(launch_before)==4 and all(row[1]=='snapshot_owner' and row[3] and row[4] for row in launch_before)
    owner_install('owner_password_v1.sql');owner_install('owner_recovery_gate_v1.proposal.sql')
    with db('snapshot_owner') as c:c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.write_recovery_gate() TO profile_owner');c.commit()
    with admin() as c:
        c.execute('SET SESSION AUTHORIZATION profile_owner')
        c.execute((m/'profile_recovery_gate_v1.proposal.sql').read_text(),prepare=False);c.commit()
    def before():
        with admin() as c:
            acl=c.execute("""SELECT n.nspname,c.relname,c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_full_witness_v1','gm_projection_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND c.relkind IN ('r','p','f') ORDER BY 1,2""").fetchall()
            old=c.execute("""SELECT n.nspname,c.relname,t.tgname,t.tgtype,t.tgfoid,t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','owner_password_v1') AND (left(t.tgname,15)='a_recovery_gate' OR t.tgname='end_owner_session_on_quarantine') ORDER BY 1,2,3""").fetchall()
            return acl,old
    def missing():
        with admin() as c:return gate_problems(c)
    baseline=before()
    expect('gm_recovery_exact_missing_eight',missing(),sorted(EXPECTED+RAW_EXPECTED+LIVE_EXPECTED))
    with admin() as c:
        expect('launch_recovery_existing_exact_four_gates',c.execute("""SELECT count(*) FROM pg_trigger x JOIN pg_class c ON c.oid=x.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname='snapshot_v1' AND c.relname=ANY(%s) AND x.tgname='a_recovery_gate' AND x.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()')
          AND x.tgtype=62 AND x.tgenabled='O' AND x.tgqual IS NULL AND x.tgattr::text='' AND x.tgnargs=0 AND x.tgconstraint=0 AND x.tgparentid=0 AND NOT x.tgisinternal""",(LAUNCH,)).fetchone()[0],4)
    if broker_metadata:
        with admin() as c:expect('broker_recovery_existing_exact_five_gates',c.execute("""SELECT count(*) FROM pg_trigger x JOIN pg_class c ON c.oid=x.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname=ANY(%s) AND x.tgname='a_recovery_gate' AND x.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()') AND x.tgtype=62 AND x.tgenabled='O' AND x.tgqual IS NULL AND x.tgattr::text='' AND x.tgnargs=0 AND x.tgconstraint=0 AND x.tgparentid=0 AND NOT x.tgisinternal""",(BROKER,)).fetchone()[0],5)
    owner_install('gm_metadata_recovery_gate_v1.proposal.sql')
    if raw_purpose:
        expect('raw_recovery_only_two_exact_missing',[x for x in missing() if x not in LIVE_EXPECTED],RAW_EXPECTED)
        if raw_live:expect('live_recovery_remaining_exact_raw_and_live_four',missing(),sorted(RAW_EXPECTED+LIVE_EXPECTED))
        owner_install('gm_raw_purpose_recovery_gate_v1.proposal.sql')
        expect('raw_recovery_full_inventory_gated',[x for x in missing() if x not in LIVE_EXPECTED],[])
    if raw_live:
        expect('live_recovery_only_two_exact_missing',missing(),LIVE_EXPECTED)
        owner_install('gm_raw_live_witness_recovery_gate_v1.proposal.sql')
        expect('live_recovery_full_inventory_gated',missing(),[])
    expect('gm_recovery_full_inventory_gated',missing(),[])
    expect('gm_recovery_existing_trigger_acl_unchanged',before(),baseline)
    down=(m/'gm_metadata_recovery_gate_v1_down.proposal.sql').read_text()
    if raw_live:
        live_down=(m/'gm_raw_live_witness_recovery_gate_v1_down.proposal.sql').read_text()
        with admin() as c:c.execute(live_down,prepare=False);c.commit()
        expect('live_recovery_empty_rollback_only_two',missing(),LIVE_EXPECTED)
    if raw_purpose:
        raw_down=(m/'gm_raw_purpose_recovery_gate_v1_down.proposal.sql').read_text()
        with admin() as c:c.execute(raw_down,prepare=False);c.commit()
        expect('raw_recovery_empty_rollback_only_two',[x for x in missing() if x not in LIVE_EXPECTED],RAW_EXPECTED)
        if raw_live:expect('live_recovery_empty_reverse_raw_and_live_exact',missing(),sorted(RAW_EXPECTED+LIVE_EXPECTED))
    with admin() as c:c.execute(down,prepare=False);c.commit()
    expect('gm_recovery_empty_rollback_only_new',missing(),sorted(EXPECTED+RAW_EXPECTED+LIVE_EXPECTED))
    expect('gm_recovery_empty_rollback_preserves_old',before(),baseline)
    owner_install('gm_metadata_recovery_gate_v1.proposal.sql')
    if raw_purpose:owner_install('gm_raw_purpose_recovery_gate_v1.proposal.sql')
    if raw_live:owner_install('gm_raw_live_witness_recovery_gate_v1.proposal.sql')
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
    if raw_purpose:
        # Deliberately expired and mismatched scope, no owner approval or actual
        # data. Offline metadata only; revoke remains legitimate OPEN operation.
        with db('snapshot_owner') as c:
            c.execute("""INSERT INTO gm_raw_purpose_v1.enrollment
              (purpose,base_sha,custody_sha,tenant,subject,run_key,job,worker,generation,owner_actor,operator_actor,source_owner_actor,storage_owner_actor,
              manifest_sha,policy_version,limit_version,gm_descriptor,provider,model,seal,source_tuple,authority_sha,sources,files,source_login,custody_login,source_uid,storage_uid,store_device,store_inode,expiry)
              VALUES('GM_PRECLAIM_DIGEST_ONLY',%s,repeat('1',64),'fixture','fixture','absent-fixture','absent-fixture','fixture-worker',1,
              'fixture-owner','fixture-operator','fixture-source-owner','fixture-storage-owner',repeat('2',64),1,1,'{}'::jsonb,'deepseek','deepseek-flash',repeat('3',64),repeat('4',64),repeat('5',64),
              '[[],[],[],[],[],[]]'::jsonb,'[[],[],[],[]]'::jsonb,'gm_plan_projector','customer_strategy_gm_custody_reader',42001,42002,0,1,floor(extract(epoch FROM clock_timestamp()))::bigint-1)""",(digest,))
            raw_digest=c.execute("SELECT gm_raw_purpose_v1.record_sha(e) FROM gm_raw_purpose_v1.enrollment e").fetchone()[0];c.commit()
        with db('gm_raw_owner_approver') as c:
            expect('raw_recovery_expired_scope_approve_denied',c.execute("SELECT gm_raw_purpose_v1.decide(%s,'approve')",(raw_digest,)).fetchone()[0],False)
            expect('raw_recovery_open_independent_revoke_only',c.execute("SELECT gm_raw_purpose_v1.decide(%s,'revoke')",(raw_digest,)).fetchone()[0],True);c.commit()
        with admin() as c:
            try:c.execute(raw_down,prepare=False)
            except psycopg.Error as e:expect('raw_recovery_populated_rollback_denied',e.diag.message_primary,'GM raw-purpose recovery rollback populated');c.rollback()
            else:raise AssertionError('raw populated down accepted')
        expect('raw_recovery_populated_gate_retained',missing(),[])
    if raw_live:
        # Offline expired exact-scope marker only; no fabricated registration,
        # source transaction witness, approved raw scope, dispatch or raw data.
        with admin() as c:
            base_expiry=c.execute("SELECT expires_at FROM gm_full_witness_v1.source_row WHERE enrollment_sha=%s",(digest,)).fetchone()[0]
        with db('snapshot_owner') as c:
            expect('live_recovery_expired_marker_provisioned',c.execute("""INSERT INTO gm_raw_live_v1.source_row(scope_sha,base_sha,tenant,subject,account,grant_generation,binding_generation,receipt_sha,credential_generation,credential_sha,base_expiry,expiry)
              SELECT %s,%s,'fixture','fixture','fixture',1,1,decode(repeat('0',64),'hex'),1,decode(repeat('1',64),'hex'),%s,e.expiry
              FROM gm_raw_purpose_v1.enrollment e""",(raw_digest,digest,base_expiry)).rowcount,1);c.commit()
        with db('gm_plan_projector') as c:
            expect('live_recovery_expired_source_publish_denied',c.execute('SELECT gm_raw_live_v1.publish(%s)',(raw_digest,)).fetchone()[0],False)
        with db('gm_raw_storage_witness') as c:
            expect('live_recovery_expired_registration_denied',c.execute('SELECT gm_raw_live_v1.register(%s)',(raw_digest,)).fetchone()[0],False)
        with admin() as c:
            try:c.execute(live_down,prepare=False)
            except psycopg.Error as e:expect('live_recovery_populated_rollback_denied',e.diag.message_primary,'GM raw live witness recovery rollback populated');c.rollback()
            else:raise AssertionError('live populated down accepted')
        expect('live_recovery_populated_gate_retained',missing(),[])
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
    # All four launch observation tables inherit the existing canonical gate:
    # use real snapshot_owner session and zero-row statements; no launch evidence
    # fabricated. Approval TRUNCATE includes its referenced children, so FKs
    # cannot mask the canonical BEFORE STATEMENT denial.
    for t in LAUNCH:
        with admin() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",('snapshot_v1.'+t,)).fetchone()[0]
        rel=sql.SQL('snapshot_v1.{}').format(sql.Identifier(t));field=sql.Identifier(col)
        children=['manifest_launch_revoked','manifest_launch_observed'] if t=='manifest_launch_approval' else []
        if broker_metadata and t in ('manifest_launch_approval','manifest_launch_observed'):children+=['manifest_broker_request','manifest_broker_consumed','manifest_broker_unknown']
        truncate=sql.SQL('TRUNCATE {}').format(sql.SQL(',').join(sql.SQL('snapshot_v1.{}').format(sql.Identifier(x)) for x in [t,*children]))
        for op,stmt in (
            ('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),
            ('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),
            ('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),
            ('truncate',truncate)):
            expect('launch_recovery_'+t+'_'+op+'_statement_denied',denied('snapshot_owner',stmt),True)
    if broker_metadata:
        # New broker tables are in snapshot_v1 too; no separately installed
        # gate and no metadata approval. Zero-row statements use the real owner
        # session; TRUNCATE includes all dependent empty tables to avoid FK masking.
        descendants={
            'manifest_broker_binding':BROKER[1:],
            'manifest_broker_request':BROKER[3:],
            'manifest_broker_consumed':BROKER[4:]}
        for t in BROKER:
            with admin() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",('snapshot_v1.'+t,)).fetchone()[0]
            rel=sql.SQL('snapshot_v1.{}').format(sql.Identifier(t));field=sql.Identifier(col)
            truncate=sql.SQL('TRUNCATE {}').format(sql.SQL(',').join(sql.SQL('snapshot_v1.{}').format(sql.Identifier(x)) for x in [t,*descendants.get(t,[])]))
            for op,stmt in (
                ('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),
                ('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),
                ('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),
                ('truncate',truncate)):
                expect('broker_recovery_'+t+'_'+op+'_statement_denied',denied('snapshot_owner',stmt),True)
        expect('broker_recovery_acl_exact_preserved',broker_acl(),broker_before)
        with admin() as c:
            expect('broker_recovery_no_metadata_or_dispatch',(
                tuple(c.execute(sql.SQL('SELECT count(*) FROM snapshot_v1.{}').format(sql.Identifier(t))).fetchone()[0] for t in BROKER),
                c.execute("SELECT snapshot_v1.manifest_transport_catalog(),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding)").fetchone()),((0,0,0,0,0),(True,0,0)))
    expect('launch_recovery_acl_exact_preserved',launch_acl(),launch_before)
    with admin() as c:
        expect('launch_recovery_no_observation_or_approval',tuple(c.execute(sql.SQL('SELECT count(*) FROM snapshot_v1.{}').format(sql.Identifier(t))).fetchone()[0] for t in LAUNCH),(0,0,0,0))
        expect('launch_recovery_managed_dispatch_still_denied',c.execute("SELECT snapshot_v1.manifest_transport_catalog(),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding)").fetchone(),(True,0,0))
    if raw_purpose:
        expect('raw_recovery_quarantined_independent_revoke_denied',denied('gm_raw_source_approver',"SELECT gm_raw_purpose_v1.decide(%s,'revoke')",(raw_digest,)),True)
        for sc,t in RAW:
            with admin() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",(sc+'.'+t,)).fetchone()[0]
            rel=sql.SQL('{}.{}').format(sql.Identifier(sc),sql.Identifier(t));field=sql.Identifier(col)
            for op,stmt in (
                ('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),
                ('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),
                ('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),
                ('truncate',sql.SQL('TRUNCATE {}').format(rel))):
                expect('raw_recovery_'+t+'_'+op+'_statement_denied',denied('snapshot_owner',stmt),True)
        expect('raw_recovery_acl_preserved',raw_acl(),raw_before)
        with admin() as c:
            expect('raw_recovery_no_approval_or_dispatch',c.execute("SELECT (SELECT count(*) FROM gm_raw_purpose_v1.enrollment),(SELECT count(*) FROM gm_raw_purpose_v1.decision WHERE action='revoke'),(SELECT count(*) FROM gm_raw_purpose_v1.decision WHERE action='approve'),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(1,1,0,0))
            try:c.execute(raw_down,prepare=False)
            except psycopg.Error as e:expect('raw_recovery_quarantine_rollback_denied',e.diag.message_primary,'GM raw-purpose recovery rollback quarantine');c.rollback()
            else:raise AssertionError('raw quarantined down accepted')
    if raw_live:
        for sc,t in LIVE:
            with admin() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",(sc+'.'+t,)).fetchone()[0]
            rel=sql.SQL('{}.{}').format(sql.Identifier(sc),sql.Identifier(t));field=sql.Identifier(col)
            for op,stmt in (
                ('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),
                ('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),
                ('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),
                ('truncate',sql.SQL('TRUNCATE {}').format(rel))):
                expect('live_recovery_'+t+'_'+op+'_statement_denied',denied('snapshot_owner',stmt),True)
        expect('live_recovery_acl_preserved',live_acl(),live_before)
        with db('gm_plan_projector') as c:expect('live_recovery_quarantined_publish_denied',c.execute('SELECT gm_raw_live_v1.publish(%s)',(raw_digest,)).fetchone()[0],False)
        with db('gm_raw_storage_witness') as c:expect('live_recovery_quarantined_register_denied',c.execute('SELECT gm_raw_live_v1.register(%s)',(raw_digest,)).fetchone()[0],False)
        with admin() as c:
            expect('live_recovery_expired_marker_no_registration_or_dispatch',c.execute("SELECT (SELECT count(*) FROM gm_raw_live_v1.source_row),(SELECT count(*) FROM gm_raw_live_v1.registration),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(1,0,0))
            try:c.execute(live_down,prepare=False)
            except psycopg.Error as e:expect('live_recovery_quarantine_rollback_denied',e.diag.message_primary,'GM raw live witness recovery rollback quarantine');c.rollback()
            else:raise AssertionError('live quarantined down accepted')
    expect('gm_recovery_metadata_evidence_preserved',counts(),(1,1,0,0,0,0,1,0))
    expect('gm_recovery_full_catalog_post_quarantine',missing(),[])
    expect('gm_recovery_existing_gates_and_acl_preserved',before(),baseline)
    with admin() as c:
        try:c.execute(down,prepare=False)
        except psycopg.Error as e:expect('gm_recovery_quarantine_rollback_denied',e.diag.message_primary,'GM recovery rollback quarantine');c.rollback()
        else:raise AssertionError('quarantined rollback accepted')
