"""CI-only patch of exact genuine mixed GM parent fixture, no new history."""
from pathlib import Path
from hashlib import sha256,sha1
import json,os
from internal.runtime.customer_strategy_specialist_planner import CustomerStrategySpecialistPlanner
import w07_service_harness as pg

def run(adapter,db,admin,t,s,parent,gm,phase):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_SPECIALIST_PLANNER_ADAPTER_ONLY")=="yes"
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==("127.0.0.1",55432,"smarton_ci","smarton_w07_service")
    def check(n,x,y):
        assert x==y,(n,x,y)
        print("SPECIALIST_PLANNER_ADAPTER_PASS "+n,flush=True)
    def make(subject=s,enabled=True):
        return CustomerStrategySpecialistPlanner(lambda:db("customer_strategy_specialist_planner"),expected_database=pg.DB,subject=subject,enabled=enabled)
    if phase=="before":
        check("default_off",make(enabled=False).plan(parent),"REFUSED")
        check("missing_owner_optin",adapter.plan(parent),"REFUSED")
        return
    check("wrong_subject",make(subject="nonexistent-fixture-subject").plan(parent),"REFUSED")
    check("unknown_request",adapter.plan(sha256(b"nonexistent fixture request").hexdigest()[:48]),"REFUSED")
    reviewer=gm[2]["reviewer"]
    # Existing actual canonical accepted GM receipt remains untouched. A
    # disposable synthetic reviewer membership lapse denies new planning.
    with admin() as c:
        assert c.execute("UPDATE snapshot_v1.membership SET active=false WHERE (tenant_id,subject)=(%s,%s) AND active RETURNING 1",(t,reviewer)).fetchall()==[(1,)]
        c.commit()
    try:
        check("stale_independent_reviewer",adapter.plan(parent),"REFUSED")
        with admin() as c:check("negatives_no_map",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_specialist_job").fetchone(),(0,))
    finally:
        with admin() as c:
            assert c.execute("UPDATE snapshot_v1.membership SET active=true WHERE (tenant_id,subject)=(%s,%s) AND NOT active RETURNING 1",(t,reviewer)).fetchall()==[(1,)]
            c.commit()

if __name__=="__main__":
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_SPECIALIST_PLANNER_ADAPTER_ONLY")=="yes"
    p=Path(__file__).with_name("specialist_actual_gm_handoff_case.py")
    raw=p.read_bytes()
    assert sha1(b'blob '+str(len(raw)).encode()+b'\x00'+raw).hexdigest()=='19056f96229381bc2c33d88ecd506daa35d7d4db'
    s=raw.decode()
    # Exact single markers, old actual receipt/current/owner/queue checks intact.
    old="    check(\"actual_no_independent_optin_no_plan\",call(PLANNER,\"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)\",(s,parent)),\"REFUSED\")"
    assert s.count(old)==1
    s=s.replace(old,old+"""
    from specialist_planner_adapter_fixture_hook import run as adapter_test,CustomerStrategySpecialistPlanner
    adapter=CustomerStrategySpecialistPlanner(lambda:db(PLANNER),expected_database=pg.DB,subject=s,enabled=True)
    adapter_test(adapter,db,admin,t,s,parent,gm,"before")""")
    old='    check("actual_planner_eight_jobs",call(PLANNER,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(s,parent)),"PLANNED")'
    assert s.count(old)==1
    s=s.replace(old,'    adapter_test(adapter,db,admin,t,s,parent,gm,"after")\n    check("actual_planner_eight_jobs",adapter.plan(parent),"PLANNED")')
    old='    check("actual_planner_replay_no_duplicate",call(PLANNER,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(s,parent)),"ALREADY")'
    assert s.count(old)==1
    s=s.replace(old,'    check("actual_planner_replay_no_duplicate",adapter.plan(parent),"ALREADY")')
    p.write_text(s)
