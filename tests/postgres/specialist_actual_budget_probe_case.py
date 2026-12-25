"""Exact rollback-only existing BudgetAuthority reserve diagnosis on accepted-GM fixture."""
import time,json
import psycopg
from psycopg import sql

def reserve_probe(admin,db,*,tenant,subject,request,period,check,invoke):
    def state():
        with admin() as c:
            return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key=%s),
            (SELECT count(*) FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s),
            (SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD')""",
                (tenant,request,tenant,request,tenant,period)).fetchone()
    before=state();check("budget_probe_no_existing_hold",before[:2],(0,0))
    def rollback_probe(off):
        start=time.monotonic();result=None;error=None;shown=None
        c=db("budget_runtime")
        try:
            c.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
            c.execute("SET LOCAL search_path=pg_catalog,pg_temp");c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
            if off:c.execute("SET LOCAL jit=off")
            shown=c.execute("SHOW jit").fetchone()[0]
            ident=c.execute("""SELECT current_database(),current_user,session_user,current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
             nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.budget_subject',true),''),
             NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
             NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid) FROM pg_catalog.pg_roles r WHERE rolname=current_user""").fetchone()
            assert ident==("smarton_w07_service","budget_runtime","budget_runtime","read committed","off",True,None,None,True,True)
            assert c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,)).fetchone()==(tenant,)
            assert c.execute("SELECT set_config('smarton.budget_subject',%s,true)",(subject,)).fetchone()==(subject,)
            result=c.execute("SELECT * FROM snapshot_v1.budget_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                 (tenant,subject,request,"operating",period,"USD",4,"reserve",True,None,None)).fetchall()
        except psycopg.Error as ex:error=ex.sqlstate
        finally:
            c.rollback();c.close()
        elapsed=time.monotonic()-start
        print(json.dumps(dict(actual_A06_budget_rollback_probe=True,jit=shown,elapsed=round(elapsed,3),sqlstate=error,result_reason=result[0][0] if result and len(result)==1 else None)),flush=True)
        check("budget_probe_rollback_clean_"+("off" if off else "default"),state(),before)
        return result,error,elapsed,shown
    prior,error,elapsed,jit=rollback_probe(False)
    # No unconfirmed commit occurred: both probes always rolled back.
    # Compare same query only for known timeout/slow default JIT.
    if jit=="on" and (error=="57014" or (error is None and elapsed>=3.5)):
        second,e2,_,shown=rollback_probe(True)
        check("budget_probe_JIT_off_exact_reserved",e2 is None and shown=="off" and second is not None and second[0][0]=="reserved",True)
        with admin() as c:
            old=dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='budget_runtime'").fetchone()[0] or []))
            c.execute("ALTER ROLE budget_runtime SET jit=off")
        try:
            result=invoke()
        finally:
            with admin() as c:
                if "jit" in old:c.execute(sql.SQL("ALTER ROLE budget_runtime SET jit TO {}").format(sql.Literal(old["jit"])))
                else:c.execute("ALTER ROLE budget_runtime RESET jit")
            with admin() as c:
                restored=dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='budget_runtime'").fetchone()[0] or []))
            check("budget_probe_role_jit_restored",restored,old)
    else:
        check("budget_probe_default_exact_reserved",error is None and prior is not None and prior[0][0]=="reserved",True)
        result=invoke()
    check("actual_existing_cap_reserves_A06",result.reason,"reserved")
    check("actual_one_hold_after_verified_reserve",state()[:2],(1,1))
