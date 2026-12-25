"""Actual disposable PG16 independent transaction row-lock witness; no bytes."""
import json,os,secrets,time
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import w07_service_harness as pg

PLAN="gm_plan_projector"
READ="customer_strategy_gm_custody_reader"
APP="customer_strategy_gm_custody_approver"
SOURCE="gm_plan_source_approver"
OWNER="gm_plan_owner_approver"
PUB="SELECT * FROM gm_witness_v1.publish_metadata()"
BEGIN="SELECT * FROM gm_witness_v1.observe_begin()"
FINISH="SELECT * FROM gm_witness_v1.observe_finish()"

def run(admin,db,authority,sha):
    assert os.getenv("GM_TX_WITNESS_ONLY")=="yes"
    assert (pg.HOST,pg.DB,pg.ADMIN_USER)==("127.0.0.1","smarton_w07_service","smarton_ci")
    checks=[]
    def check(name,ok):
        if ok is not True:raise AssertionError(name)
        checks.append(name)
    migration_dir=pg.ROOT/"internal/db"
    witness_up=(migration_dir/"gm_commitment_tx_witness_v1.proposal.sql").read_text()
    witness_down=(migration_dir/"gm_commitment_tx_witness_v1_down.proposal.sql").read_text()
    with admin() as c:
        for role in (APP,READ):
            pg.ROLES[role]="fixture_"+secrets.token_hex(24)
            c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        for file in ("gm_custody_enrollment_v1.proposal.sql","gm_commitment_tx_witness_v1.proposal.sql"):
            c.execute((pg.ROOT/"internal/db"/file).read_text(),prepare=False);c.commit()
        check("actual_pg16_restricted_extension",c.execute("""SELECT current_setting('server_version_num')::int/10000=16,
             EXISTS(SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pgrowlocks' AND n.nspname='gm_witness_ext')""").fetchone()==(True,True))
        c.commit()
        c.execute(witness_down,prepare=False);c.commit()
        check("empty_witness_reverse_removes_only_own_extension_schema",c.execute("""SELECT to_regnamespace('gm_witness_v1') IS NULL,to_regnamespace('gm_witness_ext') IS NULL,
           NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname='pgrowlocks'),to_regnamespace('gm_commitment_v1') IS NOT NULL,to_regnamespace('gm_custody_v1') IS NOT NULL""").fetchone()==(True,)*5)
        c.commit();c.execute(witness_up,prepare=False);c.commit()
        check("empty_witness_reapply",c.execute("SELECT count(*) FROM gm_witness_v1.source_row").fetchone()==(0,))
        e=c.execute("SELECT tenant,subject,job,worker,generation,scope,expiry,sources FROM gm_commitment_v1.enrollment").fetchone()
        expiry=e[-2]
        src=sorted([v for v in e[-1] if v[0].startswith("A")],key=lambda v:v[0])
        check("four_exact_custody_sources",len(src)==4)
    def call(role,stmt):
        with db(role) as c:return c.execute(stmt).fetchall()
    def blocked(role,stmt,args=()):
        try:
            with db(role) as c:
                c.execute("SET LOCAL lock_timeout='250ms'")
                c.execute(stmt,args).fetchall()
        except psycopg.errors.LockNotAvailable:return True
        return False
    def denied(role,stmt):
        try:
            with db(role) as c:c.execute(stmt).fetchall()
        except psycopg.errors.InsufficientPrivilege:return True
        return False
    check("no_offline_witness_default_denies",call(PLAN,PUB)==[] and call(READ,BEGIN)==[])
    with admin() as c:
        c.execute("""INSERT INTO gm_custody_v1.enrollment(gm_enrollment_sha,tenant,subject,job,worker,generation,scope,planner_login,storage_approver_login,storage_reader_login,expiry,private_sources)
        VALUES(%s,%s,%s,%s,%s,%s,%s,'gm_plan_projector','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',%s,%s)""",(sha,*e[:-1],Jsonb(src)))
        cs=c.execute("SELECT gm_custody_v1.record_sha(e) FROM gm_custody_v1.enrollment e").fetchone()[0]
        c.execute("INSERT INTO gm_witness_v1.source_row VALUES(%s,%s)",("1"*64,expiry))
    check("wrong_enrollment_witness_row_denied",call(PLAN,PUB)==[])
    with admin() as c:
        c.execute("INSERT INTO gm_witness_v1.source_row VALUES(%s,%s)",(sha,int(time.time())-1))
    check("wrong_expired_witness_row_denied",call(PLAN,PUB)==[])
    with admin() as c:
        c.execute("UPDATE gm_witness_v1.source_row SET expires_at=%s WHERE enrollment_sha=%s",(expiry,sha))
    with admin() as c:
        try:c.execute(witness_down,prepare=False)
        except psycopg.errors.RaiseException as exc:
            primary=exc.diag.message_primary;c.rollback()
            check("populated_witness_reverse_refused",primary=="GM witness enrollment or observation exists")
        else:raise AssertionError("populated witness rollback accepted")
        check("populated_witness_reversal_preserves_data",c.execute("SELECT (SELECT count(*) FROM gm_witness_v1.source_row),(SELECT count(*) FROM gm_commitment_v1.enrollment),(SELECT count(*) FROM gm_custody_v1.enrollment)").fetchone()==(2,1,1))
    check("no_independent_custody_approval_denies",call(READ,BEGIN)==[])
    with db(APP) as c:
        check("actual_independent_custody_approval",c.execute("SELECT gm_custody_v1.decide(%s,%s,'approve')",(sha,cs)).fetchone()==(True,))
    expected_source=[(sha,expiry,False,False)]
    expected_custody=[(sha,cs,expiry,False,False)]
    check("no_live_source_denies",call(READ,BEGIN)==[])
    for role in (PLAN,READ):
        check(role+"_direct_table_denied",denied(role,"SELECT * FROM gm_witness_v1.source_row"))
        check(role+"_extension_scan_denied",denied(role,"SELECT * FROM gm_witness_ext.pgrowlocks('gm_witness_v1.source_row')"))
    check("source_cannot_invoke_custody",denied(PLAN,BEGIN))
    check("custody_cannot_invoke_source",denied(READ,PUB))
    with db(PLAN) as s:
        s.execute("SELECT pg_advisory_xact_lock_shared(726485108::bigint)")
        check("forged_shared_lock_alone_denies",call(READ,BEGIN)==[])
    with admin() as s:
        s.execute("SELECT pg_advisory_xact_lock_shared(726485108::bigint)")
        s.execute("SELECT * FROM gm_witness_v1.source_row WHERE enrollment_sha=%s FOR UPDATE",(sha,)).fetchall()
        check("wrong_peer_actual_row_lock_denies",call(READ,BEGIN)==[])
        s.rollback()
    with db(PLAN) as s:
        check("source_exact_private_row_lock_metadata",s.execute(PUB).fetchall()==expected_source)
        check("old_exclusive_custody_route_still_serialized",blocked(READ,"SELECT * FROM gm_custody_v1.locked_metadata()"))
        with db(READ) as r:
            check("actual_independent_concurrent_custody_begin",r.execute(BEGIN).fetchall()==expected_custody)
            check("one_begin_per_actual_custody_tx",r.execute(BEGIN).fetchall()==[])
            check("other_custody_transaction_cannot_finish",call(READ,FINISH)==[])
            check("root_revoke_waits_for_shared_readers",blocked(SOURCE,"SELECT gm_commitment_v1.decide(%s,'revoke')",(sha,)))
            check("custody_revoke_waits_for_shared_readers",blocked(APP,"SELECT gm_custody_v1.decide(%s,%s,'revoke')",(sha,cs)))
            check("same_live_source_and_custody_tx_finish",r.execute(FINISH).fetchall()==expected_custody)
            check("consumed_witness_no_replay",r.execute(FINISH).fetchall()==[])
    check("source_release_denies_new_observation",call(READ,BEGIN)==[])
    with db(PLAN) as s:
        check("source_aba_first_lock",s.execute(PUB).fetchall()==expected_source)
        with db(READ) as r:
            check("source_aba_begin",r.execute(BEGIN).fetchall()==expected_custody)
            s.commit()
            with db(PLAN) as second:
                check("source_aba_second_lock",second.execute(PUB).fetchall()==expected_source)
                check("different_live_source_tx_denies_finish",r.execute(FINISH).fetchall()==[])
    s=pg.connect(PLAN,pg.ROLES[PLAN])
    try:
        check("actual_backend_exit_source_lock",s.execute(PUB).fetchall()==expected_source)
        with db(READ) as r:
            check("actual_backend_exit_custody_begin",r.execute(BEGIN).fetchall()==expected_custody)
            s.close();time.sleep(.15)
            check("actual_backend_exit_denies_finish",r.execute(FINISH).fetchall()==[])
    finally:
        if not s.closed:s.close()
    with db(PLAN) as s:
        check("before_expiry_source_lock",s.execute(PUB).fetchall()==expected_source)
        with db(READ) as r:
            check("before_expiry_custody_begin",r.execute(BEGIN).fetchall()==expected_custody)
            time.sleep(max(0,expiry-time.time()+.15))
            check("absolute_expiry_denies_same_tx_finish",r.execute(FINISH).fetchall()==[])
    check("expired_source_publish_denied",call(PLAN,PUB)==[])
    with db(APP) as r:
        check("independent_custody_revoke_after_readers_release",r.execute("SELECT gm_custody_v1.decide(%s,%s,'revoke')",(sha,cs)).fetchone()==(True,))
    with db(SOURCE) as r:
        check("independent_source_revoke_after_readers_release",r.execute("SELECT gm_commitment_v1.decide(%s,'revoke')",(sha,)).fetchone()==(True,))
    check("revoked_source_and_custody_denied",call(PLAN,PUB)==[] and call(READ,BEGIN)==[])
    with admin() as c:
        check("no_gm_hold_attempt_dispatch",c.execute("""SELECT
          (SELECT count(*) FROM snapshot_v1.gm_hold_approval WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
          (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(authority.key.job_id,)*3).fetchone()==(0,0,0))
    print(json.dumps({"gm_tx_witness_pg16":True,"checks":checks,"passed":len(checks),"source_access_authorized":False,"storage_read_authorized":False,"external_provider_calls":0}))
