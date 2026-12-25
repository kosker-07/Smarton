"""Disposable A14 query planner measurement only, before original 50s lease.
No SQL routine, ACL, input, timeout, lease or authority change.
"""
import json,os,time
from psycopg import sql
import w07_service_harness as pg
_OLD={}
ROLES=('a14_plan_reader','a14_worker_reader','a14_hold_writer','a14_promotion_writer',
       'customer_strategy_manifest_a14_gate','role_attempt_runtime','production_usage_reviewer','customer_strategy_limit_admin','production_grant_issuer')
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
def set_role(c,role):
    safety()
    if role in _OLD:return
    row=c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()
    assert row is not None
    old=dict(v.split('=',1) for v in (row[0] or []));_OLD[role]=old.get('jit')
    c.execute(sql.SQL('ALTER ROLE {} SET jit=off').format(sql.Identifier(role)))
def compare(admin,plan,check):
    safety()
    start=time.monotonic();before=plan.ready();elapsed=round(time.monotonic()-start,4)
    check('late_A14_actual_three_normalized_sources',before,True)
    with admin() as c:
        for role in ROLES:
            if c.execute("SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=%s)",(role,)).fetchone()[0]:set_role(c,role)
        c.commit()
    start=time.monotonic();after=plan.ready();new=round(time.monotonic()-start,4)
    check('actual_A14_exact_source_plan_same_after_disposable_JIT_off',after,before)
    print(json.dumps({'actual_A14_disposable_planner_only':True,'same_exact_ready':after==before,'baseline_seconds':elapsed,'jit_off_seconds':new,'role_settings_count':len(_OLD),'original_lease_not_created_yet':True}),flush=True)
def restore(admin,check):
    if not _OLD:return
    safety()
    with admin() as c:
        for role,old in _OLD.items():
            if old is None:c.execute(sql.SQL('ALTER ROLE {} RESET jit').format(sql.Identifier(role)))
            else:c.execute(sql.SQL('ALTER ROLE {} SET jit TO {}').format(sql.Identifier(role),sql.Literal(old)))
        c.commit()
        for role,old in _OLD.items():
            got=dict(v.split('=',1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
            check('actual_A14_disposable_JIT_restored_'+role,got.get('jit'),old)
    _OLD.clear()
