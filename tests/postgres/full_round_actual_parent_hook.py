"""Actual corrected-115 parent integration hook; no synthetic accepted history.
Call after the existing guarded GM has actually reached ACCEPTED and owner/
planner/media actions have separately run through their authorized APIs. This
does not enroll an actor or make a new owner decision.
"""
import os
from internal.runtime.full_round_coordination import FullRoundCoordinator

def observe_actual_parent(*,admin,connect,tenant,subject,request_key,body_sha256):
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("SMARTON_SPECIALIST_115_ACTUAL_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("actual 115 disposable parent required")
    expected={"GM","A01","A02","A13","A14"}
    with admin() as db:
        assert db.execute("SELECT current_database()").fetchone()==("smarton",)
        rows=db.execute("""SELECT r.stage,q.state FROM snapshot_v1.customer_strategy_run_job r
          JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(r.tenant_id,r.subject,r.job_key)
          WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s)""",(tenant,subject,request_key)).fetchall()
        assert len(rows)==5 and {r[0] for r in rows}==expected and all(r[1]=="ACCEPTED" for r in rows)
        assert db.execute("""SELECT count(*) FROM snapshot_v1.full_round_binding
         WHERE reader_login='customer_strategy_full_round_reader' AND (tenant_id,subject,request_key)=(%s,%s,%s)
         AND expires_at>clock_timestamp()""",(tenant,subject,request_key)).fetchone()==(1,)
        initial=db.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone()
    adapter=FullRoundCoordinator(lambda:connect("customer_strategy_full_round_reader"),expected_database="smarton",body_sha256=body_sha256,enabled=True)
    report=adapter.tick()
    assert report is not None and len(report.roles)==16 and report.live_ready is False
    status=dict(report.roles)
    assert all(status[r]=="EXACT_DRAFT_ACCEPTED" for r in expected), "actual parent exact independent receipts unavailable"
    with admin() as db:
        assert db.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone()==initial
    return report
