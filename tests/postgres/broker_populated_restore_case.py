"""Actual consumed/UNKNOWN A14 synthetic metadata restore; no transport activation."""
from pathlib import Path
import secrets
from hashlib import sha256
import psycopg
from psycopg import sql
from internal.recovery.fenced_restore import gate_problems
from populated_restore_rehearsal import safety,run_restore
import w07_service_harness as pg
import customer_run_case as customer

TABLES=('manifest_broker_binding','manifest_broker_disabled','manifest_broker_request','manifest_broker_consumed','manifest_broker_unknown')
BROKER='customer_strategy_transport_broker'
REVIEWER='customer_strategy_launch_reviewer'

def run(factory,admin,t,s,j,epoch):
    safety()
    m=Path(__file__).resolve().parents[2]/'internal/db'
    def owner_install(name):
        with factory('snapshot_owner')() as c:c.execute((m/name).read_text(),prepare=False);c.commit()
    # No invented launch or consumption records. All supplied by canonical
    # A14 fixture; independently disable the already terminal binding.
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.manifest_broker_disabled(tenant_id,subject,job_id,epoch) VALUES(%s,%s,%s,%s)",(t,s,j,epoch));c.commit()
    with admin() as c:
        roles=tuple(n for n in ('owner_password_runtime','recovery_operator') if c.execute("SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname=%s)",(n,)).fetchone()[0])
        if roles:customer._logins(c,roles)
        assert c.execute("SELECT to_regnamespace('owner_password_v1') IS NULL").fetchone()[0]
        profile=c.execute("SELECT to_regnamespace('profile_v1') IS NOT NULL").fetchone()[0]
    owner_install('owner_password_v1.sql')
    owner_install('owner_recovery_gate_v1.proposal.sql')
    if profile:
        with factory('snapshot_owner')() as c:c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.write_recovery_gate() TO profile_owner');c.commit()
        with admin() as c:
            c.execute('SET SESSION AUTHORIZATION profile_owner')
            c.execute((m/'profile_recovery_gate_v1.proposal.sql').read_text(),prepare=False);c.commit()
    with admin() as c:
        # The A14 test uses the snapshot runtime topology, not the separate GM overlay installation.
        assert gate_problems(c)==[],gate_problems(c)
        assert c.execute("SELECT state FROM snapshot_v1.recovery_control").fetchone()[0]=='OPEN'
        c.execute('SET SESSION AUTHORIZATION recovery_operator')
        assert c.execute("SELECT snapshot_v1.quarantine_restored_database()").fetchone()[0] is True
        c.commit()
    def verify(tf,ta,source,check):
        def state(c):
            return (c.execute("SELECT state FROM snapshot_v1.recovery_control").fetchone()[0],
              c.execute("SELECT count(*) FROM snapshot_v1.customer_session WHERE revoked_at IS NULL").fetchone()[0],
              c.execute("SELECT count(*) FROM owner_password_v1.active_session WHERE digest IS NOT NULL").fetchone()[0])
        def rows(c):
            return tuple(c.execute(sql.SQL('SELECT count(*) FROM snapshot_v1.{} WHERE (tenant_id,subject,job_id)=(%s,%s,%s)').format(sql.Identifier(tab)),(t,s,j)).fetchone()[0] for tab in TABLES)
        def identity(c):
            return c.execute("""SELECT b.epoch,b.stage,r.epoch,r.stage,r.challenge_sha,r.plan_sha,r.request_sha,r.payload_sha,r.attempt_id,
              x.epoch,x.challenge_sha,x.attempt_id,u.epoch,u.challenge_sha
              FROM snapshot_v1.manifest_broker_binding b JOIN snapshot_v1.manifest_broker_request r USING(tenant_id,subject,job_id)
              JOIN snapshot_v1.manifest_broker_consumed x USING(tenant_id,subject,job_id)
              JOIN snapshot_v1.manifest_broker_unknown u USING(tenant_id,subject,job_id)
              WHERE (b.tenant_id,b.subject,b.job_id)=(%s,%s,%s)""",(t,s,j)).fetchone()
        def scoped_counts(c):
            return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval WHERE job_id=%s),
                (SELECT count(*) FROM snapshot_v1.manifest_launch_observed WHERE job_id=%s),
                (SELECT count(*) FROM snapshot_v1.manifest_launch_revoked WHERE job_id=%s),
                (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
                (SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)""",(j,)*5).fetchone()
        with source() as c:
            check('broker_source_all_tables_gated',gate_problems(c),[])
            check('broker_source_quarantine',state(c),('QUARANTINED',0,0))
            check('broker_source_actual_historical_rows',rows(c),(1,1,1,1,1))
            rec=identity(c)
            check('broker_source_exact_one_shot_identity',rec[:4]+rec[9:10]+rec[12:13],(epoch,'A14',epoch,'A14',epoch,epoch))
            check('broker_source_exact_same_challenge_and_attempt',rec[4]==rec[10]==rec[13] and rec[8]==rec[11])
            check('broker_source_revoked_launch_no_dispatch',scoped_counts(c),(1,1,1,0,0))
        with ta() as c:
            check('broker_target_all_tables_gated',gate_problems(c),[])
            check('broker_target_quarantine',state(c),('QUARANTINED',0,0))
            check('broker_target_actual_historical_rows',rows(c),(1,1,1,1,1))
            check('broker_target_exact_identity',identity(c),rec)
            check('broker_target_revoked_launch_no_dispatch',scoped_counts(c),(1,1,1,0,0))
            check('broker_target_callback_and_raw_key_still_private',c.execute("""SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','EXECUTE'),
                NOT has_table_privilege(%s,'snapshot_v1.deepseek_vault','SELECT'),
                NOT has_function_privilege(%s,'snapshot_v1.resolve_deepseek_key_cipher(text,text,text,text,bigint,text,text)','EXECUTE'),
                NOT has_function_privilege(%s,'snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','EXECUTE')""",(BROKER,)*3).fetchone(),(True,True,True,True))
        def closed(role,statement,args=()):
            with tf(role)() as c:
                try:return c.execute(statement,args).fetchone()[0] is False
                except psycopg.Error as e:c.rollback();return e.diag.message_primary=='recovery quarantine'
        check('broker_target_request_replay_closed',closed(BROKER,'SELECT snapshot_v1.request_broker_launch(%s,%s,%s,%s,%s,clock_timestamp()+interval \'1 minute\')',(epoch,rec[5],rec[6],rec[7],rec[4])))
        check('broker_target_new_challenge_closed',closed(BROKER,'SELECT snapshot_v1.request_broker_launch(%s,%s,%s,%s,%s,clock_timestamp()+interval \'1 minute\')',(epoch,rec[5],rec[6],rec[7],sha256(secrets.token_bytes(32)).hexdigest())))
        check('broker_target_UNKNOWN_replay_closed',closed(BROKER,'SELECT snapshot_v1.broker_mark_unknown(%s,%s)',(epoch,rec[4])))
        check('broker_target_launch_reapproval_closed',closed(REVIEWER,'SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,clock_timestamp()+interval \'1 minute\')',(rec[5],rec[6],rec[7])))
        check('broker_target_launch_revocation_replay_closed',closed(REVIEWER,'SELECT snapshot_v1.revoke_manifest_launch()'))
        # All five tables and four zero-row statements: use real owner identity
        # and exact FK-closed TRUNCATE lists, never bypass triggers.
        for i,tab in enumerate(TABLES):
            rel=sql.SQL('snapshot_v1.{}').format(sql.Identifier(tab))
            with ta() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",('snapshot_v1.'+tab,)).fetchone()[0]
            field=sql.Identifier(col)
            deps={0:TABLES,1:(tab,),2:TABLES[2:],3:TABLES[3:],4:(tab,)}[i]
            trunc=sql.SQL('TRUNCATE ')+sql.SQL(',').join(sql.SQL('snapshot_v1.{}').format(sql.Identifier(x)) for x in deps)
            for verb,stmt in [('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),('truncate',trunc)]:
                with tf('snapshot_owner')() as c:
                    try:c.execute(stmt)
                    except psycopg.Error as e:c.rollback();check('broker_target_'+tab+'_'+verb+'_denied',e.diag.message_primary,'recovery quarantine')
                    else:raise AssertionError(tab+' unfenced '+verb)
        with ta() as c:check('broker_target_historical_rows_retained_after_denials',rows(c),(1,1,1,1,1))
        with source() as c:check('broker_source_historical_rows_retained_after_target_denials',rows(c),(1,1,1,1,1))
    run_restore('BROKER',admin,verify)
