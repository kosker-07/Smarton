"""Actual separate full-canonical-proof witness; no raw read or provider."""
import json,os
import psycopg
from psycopg.types.json import Jsonb
import w07_service_harness as pg

PLAN="gm_plan_projector"
READ="customer_strategy_gm_custody_reader"
APP="customer_strategy_gm_custody_approver"
SOURCE="gm_plan_source_approver"
PUBLISH="SELECT * FROM gm_full_witness_v1.publish()"
BEGIN="SELECT * FROM gm_full_witness_v1.observe_begin()"
FINISH="SELECT * FROM gm_full_witness_v1.observe_finish()"
METADATA="SELECT * FROM gm_witness_v1.publish_metadata()"

def run(admin,db,authority,sha,accepted):
    assert os.getenv("GM_FULL_PROOF_WITNESS_ONLY")=="yes"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    k=authority.key;checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    mig=pg.ROOT/"internal/db"
    up=(mig/"gm_commitment_full_proof_witness_v1.proposal.sql").read_text()
    down=(mig/"gm_commitment_full_proof_witness_v1_down.proposal.sql").read_text()
    with admin() as c:
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check("empty_full_witness_reverse_preserves_metadata_extension",c.execute("""SELECT to_regnamespace('gm_full_witness_v1') IS NULL,
          to_regnamespace('gm_witness_v1') IS NOT NULL,to_regnamespace('gm_projection_v1') IS NOT NULL,
          EXISTS(SELECT 1 FROM pg_extension WHERE extname='pgrowlocks')""").fetchone()==(True,)*4)
        c.commit();c.execute(up,prepare=False);c.commit()
        check("empty_full_witness_reapply",c.execute("SELECT count(*) FROM gm_full_witness_v1.source_row").fetchone()==(0,))
        e=c.execute("SELECT tenant,subject,job,worker,generation,scope,expiry,sources,seal,source_tuple FROM gm_commitment_v1.enrollment").fetchone()
        expiry=e[6];src=sorted([v for v in e[7] if v[0].startswith("A")],key=lambda v:v[0])
        refs={x[0]:x[2] for x in e[7]}
    def call(role,stmt):
        with db(role) as c:return c.execute(stmt).fetchall()
    def denied(role,stmt):
        try:
            with db(role) as c:c.execute(stmt).fetchall()
        except psycopg.errors.InsufficientPrivilege:return True
        return False
    def blocked(role,stmt,args=(),settings=()):
        try:
            cm=admin() if role is None else db(role)
            with cm as c:
                c.execute("SET LOCAL lock_timeout='250ms'")
                for n,v in settings:c.execute("SELECT set_config(%s,%s,true)",(n,v))
                c.execute(stmt,args)
        except psycopg.errors.LockNotAvailable:return True
        return False
    expected_source=[(sha,e[8],e[9],refs["versioned_brand_facts"],refs["approved_goals_caps"],expiry,True,False,False)]
    check("no_full_witness_row_default_off",call(PLAN,PUBLISH)==[] and call(READ,BEGIN)==[])
    with admin() as c:
        c.execute("""INSERT INTO gm_custody_v1.enrollment(gm_enrollment_sha,tenant,subject,job,worker,generation,scope,planner_login,storage_approver_login,storage_reader_login,expiry,private_sources)
          VALUES(%s,%s,%s,%s,%s,%s,%s,'gm_plan_projector','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',%s,%s)""",(sha,*e[:7],Jsonb(src)))
        cs=c.execute("SELECT gm_custody_v1.record_sha(e) FROM gm_custody_v1.enrollment e").fetchone()[0]
        privsha=c.execute("SELECT encode(sha256(convert_to(private_sources::text,'UTF8')),'hex') FROM gm_custody_v1.enrollment").fetchone()[0]
        c.execute("INSERT INTO gm_witness_v1.source_row VALUES(%s,%s)",(sha,expiry))
        c.execute("INSERT INTO gm_full_witness_v1.source_row VALUES(%s,%s)",(sha,expiry))
    expected_custody=[(sha,cs,privsha,expiry,True,False,False)]
    with admin() as c:
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:
            primary=exc.diag.message_primary;c.rollback()
            check("populated_full_witness_reverse_refused",primary=="GM full witness enrollment or observation exists")
        else:raise AssertionError("populated full witness down accepted")
    with db(PLAN) as s:
        check("full_source_can_publish_metadata_before_custody_approval",s.execute(PUBLISH).fetchall()==expected_source)
        check("independent_custody_approval_still_required",call(READ,BEGIN)==[])
    with db(APP) as r:
        check("actual_independent_storage_approval",r.execute("SELECT gm_custody_v1.decide(%s,%s,'approve')",(sha,cs)).fetchone()==(True,))
    if os.getenv("GM_RAW_PURPOSE_ONLY")=="yes":
        from gm_raw_purpose_probe import run as raw_probe
        raw_probe(admin,db,authority,sha,cs,expiry)
        return
    if os.getenv("GM_SQL_PEER_CALLBACK_ONLY")=="yes":
        from gm_sql_peer_callback_probe import run as callback_probe
        callback_probe(admin,db,authority,sha,cs,privsha,expiry,e[8],e[9],refs)
        return
    check("source_cannot_call_full_custody",denied(PLAN,BEGIN))
    check("custody_cannot_call_full_publish",denied(READ,PUBLISH))
    check("source_no_full_row_direct_access",denied(PLAN,"SELECT * FROM gm_full_witness_v1.source_row"))
    check("custody_no_full_row_direct_access",denied(READ,"SELECT * FROM gm_full_witness_v1.source_row"))
    check("custody_no_extension_direct_access",denied(READ,"SELECT * FROM gm_witness_ext.pgrowlocks('gm_full_witness_v1.source_row')"))
    with db(PLAN) as s:
        check("old_metadata_publish_still_works",s.execute(METADATA).fetchall()==[(sha,expiry,False,False)])
        check("metadata_only_witness_cannot_satisfy_full_witness",call(READ,BEGIN)==[])
    a01=accepted["A01_competitor_profile"];a02=accepted["A02_market_matrix"];a13=accepted["A13_attribution_evidence"];a14=accepted["A14_performance_report"]
    with admin() as c:
        receipt01=c.execute("SELECT receipt_id FROM snapshot_v1.a01_public_approval WHERE tenant_id=%s AND subject=%s AND job_id=%s AND kind='dated_public_source_snapshot'",(k.tenant,k.subject,a01[0])).fetchone()[0]
        receipt02=c.execute("SELECT receipt_id FROM snapshot_v1.a02_source_approval WHERE tenant_id=%s AND subject=%s AND job_id=%s AND kind='adult_audience_aggregate'",(k.tenant,k.subject,a02[0])).fetchone()[0]
        receipt14=c.execute("SELECT receipt_id FROM snapshot_v1.a14_history_approval WHERE tenant_id=%s AND subject=%s AND job_id=%s AND kind='campaign_receipts'",(k.tenant,k.subject,a14[0])).fetchone()[0]
        account,gen=c.execute("SELECT account,grant_generation FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a13[0],a13[1])).fetchone()
    with db(PLAN) as s:
        check("actual_full_canonical_proof_bound_row",s.execute(PUBLISH).fetchall()==expected_source)
        check("exact_shared_source_root_lock",s.execute("""SELECT count(*) FILTER(WHERE mode='ShareLock'),count(*) FILTER(WHERE mode='ExclusiveLock') FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND classid=0::oid AND objid=726485108::oid AND objsubid=1 AND granted""").fetchone()==(1,0))
        with db(READ) as r:
            observed=r.execute(BEGIN).fetchall()
            if observed!=expected_custody:
                with admin() as diag:
                    info=diag.execute("""SELECT x.multi,cardinality(x.xids),cardinality(x.pids),x.modes,
                    x.pids[1]>0,EXISTS(SELECT 1 FROM pg_stat_activity a WHERE a.pid=x.pids[1] AND a.usename='gm_plan_projector'),
                    EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=x.pids[1] AND l.transactionid=x.xids[1] AND l.mode='ExclusiveLock' AND l.granted),
                    EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=x.pids[1] AND l.locktype='advisory' AND l.mode='ShareLock' AND l.classid=0::oid AND l.objid=726485108::oid AND l.granted)
                    FROM gm_witness_ext.pgrowlocks('gm_full_witness_v1.source_row') x""").fetchall()
                print(json.dumps({"full_witness_lock_diagnostic_only":info}))
            check("actual_concurrent_full_custody_begin",observed==expected_custody)
            check("full_custody_other_session_cannot_finish",call(READ,FINISH)==[])
            check("a01_public_source_revoke_waits",blocked("a01_source_approver","SELECT snapshot_v1.a01_revoke_public(%s,%s,%s)",(k.tenant,k.subject,receipt01)))
            check("a02_source_revoke_waits",blocked("a02_aggregate_approver","SELECT snapshot_v1.a02_revoke_source(%s,%s,%s)",(k.tenant,k.subject,receipt02)))
            check("a14_history_revoke_waits",blocked("a14_history_approver","SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)",(k.tenant,k.subject,receipt14)))
            check("a13_provider_consent_revoke_waits",blocked("a13_consent_approver","SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,%s)",(k.tenant,k.subject,a13[0],a13[1])))
            check("ga4_connector_revoke_waits",blocked("connector_revoker","UPDATE snapshot_v1.connector_grant SET active=false WHERE tenant_id=%s AND subject=%s AND account=%s AND source='ga4_firebase' AND generation=%s",(k.tenant,k.subject,account,gen),(("smarton.tenant",k.tenant),("smarton.connector_subject",k.subject))))
            check("prior_provider_revoke_waits",blocked("production_provider_revoker","UPDATE snapshot_v1.production_provider_approval SET active=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(k.tenant,k.subject,a02[0],a02[1]),(("smarton.tenant",k.tenant),)))
            check("selected_vault_lock_waits",blocked(None,"SELECT 1 FROM snapshot_v1."+("deepseek_vault" if authority.provider=="deepseek" else "customer_api_vault")+" WHERE tenant_id=%s FOR UPDATE",(k.tenant,)))
            check("owner_cap_lock_waits",blocked(None,"SELECT 1 FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date FOR UPDATE"))
            check("gm_worker_membership_lock_waits",blocked(None,"SELECT 1 FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=%s FOR UPDATE",(k.tenant,k.worker_actor)))
            check("full_proof_custody_finish_same_live_tx",r.execute(FINISH).fetchall()==expected_custody)
            check("full_proof_witness_consumed_once",r.execute(FINISH).fetchall()==[])
    check("ended_full_source_denies_custody",call(READ,BEGIN)==[])
    with db(PLAN) as s:
        check("first_actual_full_source_tx",s.execute(PUBLISH).fetchall()==expected_source)
        with db(READ) as r:
            check("begin_first_full_source_tx",r.execute(BEGIN).fetchall()==expected_custody)
            s.commit()
            with db(PLAN) as next_source:
                check("second_actual_full_source_tx",next_source.execute(PUBLISH).fetchall()==expected_source)
                check("full_witness_source_aba_denies_finish",r.execute(FINISH).fetchall()==[])
    with db("a01_source_approver") as c:
        check("actual_source_revoke_after_readers_release",c.execute("SELECT snapshot_v1.a01_revoke_public(%s,%s,%s)",(k.tenant,k.subject,receipt01)).fetchone()==(True,))
    with db(PLAN) as s:
        check("revoked_source_full_proof_denies_publish",s.execute(PUBLISH).fetchall()==[])
        check("old_metadata_still_not_source_authority",s.execute(METADATA).fetchall()==[(sha,expiry,False,False)])
        check("revoked_source_metadata_cannot_satisfy_full_custody",call(READ,BEGIN)==[])
    with admin() as c:
        check("no_gm_hold_attempt_dispatch",c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(k.job_id,)*3).fetchone()==(0,0,0))
    print(json.dumps({"gm_full_proof_witness_pg16":True,"checks":checks,"passed":len(checks),"canonical_sources_current_tested":True,"source_access_authorized":False,"storage_read_authorized":False,"external_provider_calls":0}))
