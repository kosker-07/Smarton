"""Future actual corrected-115 full-round integration hooks.

Do not create any accepted job, lease, receipt, credential, budget or approval.
Only called on a disposable native signed-customer catalog after actual
canonical parent/child artifacts exist and scoped independent actors have
already been separately enrolled. Default OFF; no production or provider.
"""
import os,re
from datetime import datetime,timezone
from internal.runtime.full_round_coordination import FullRoundCoordinator
from internal.runtime.specialist_output_promotion import SpecialistResponseReviewer
ROLES=frozenset(("GM",*(f"A{i:02}" for i in range(1,15))))
SPECS=frozenset(("A03","A06","A07","A08","A09","A10","A11","A12"))
def _guard():
    if (os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("SMARTON_SPECIALIST_115_ACTUAL_DISPOSABLE_ONLY")!="yes"
      or os.getenv("SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY")!="yes"):
        raise RuntimeError("explicit corrected 115 disposable custody only")
def _scope(admin,tenant,subject,request,until=None):
    _guard()
    if not all(type(x) is str and x for x in (tenant,subject,request)) or not re.fullmatch("[a-f0-9]{48}",request):
        raise ValueError("exact native request scope")
    with admin() as c:
        if c.execute("SELECT current_database()").fetchone()!=("smarton",):raise ValueError("wrong database")
        row=c.execute("SELECT deadline FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,request)).fetchone()
        if row is None or row[0]<=datetime.now(timezone.utc):raise ValueError("original request unavailable")
        if until is not None and (type(until) is not datetime or until.tzinfo is None or not datetime.now(timezone.utc)<until<=row[0]):
            raise ValueError("original owner deadline")
        return row[0]
def response_reviewer(connect,*,body_sha256,reviewer_actor,enabled=False):
    _guard()
    return SpecialistResponseReviewer(connect,expected_database="smarton",body_sha256=body_sha256,
      reviewer_actor=reviewer_actor,enabled=enabled,source_fd_profile="corrected-115-review")
def plan_media_from_actual_copy(*,admin,connect,tenant,subject,request,until):
    """Use exact pre-enrolled independent owner/planner RPC; no seeded copy."""
    _scope(admin,tenant,subject,request,until)
    a06="sp1-"+request+"-A06";child="copy1-"+a06
    with admin() as c:
        row=c.execute("""SELECT q.state,q.predecessor,q.draft_sha256,p.state,p.draft_sha256,q.deadline=p.deadline
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.queue_job p ON (q.tenant_id,q.subject,q.predecessor)=(p.tenant_id,p.subject,p.request_key)
          WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(tenant,subject,child)).fetchone()
        if row is None or row[0]!="ACCEPTED" or row[1]!=a06 or row[3]!="ACCEPTED" or row[2]==row[4] or row[5] is not True:
            raise ValueError("actual accepted copy child missing")
    with connect("customer_strategy_specialist_owner") as c:
        if c.execute("SELECT current_database(),session_user").fetchone()!=("smarton","customer_strategy_specialist_owner"):raise ValueError("media owner scope")
        if c.execute("SELECT snapshot_v1.approve_customer_strategy_media(%s,%s,%s)",(subject,request,until)).fetchone()!=(True,):raise ValueError("independent media owner opt-in denied")
    with connect("customer_strategy_specialist_planner") as c:
        if c.execute("SELECT current_database(),session_user").fetchone()!=("smarton","customer_strategy_specialist_planner"):raise ValueError("media planner scope")
        if c.execute("SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(subject,request)).fetchone()!=("PLANNED",):raise ValueError("media plan denied")
        if c.execute("SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(subject,request)).fetchone()!=("ALREADY",):raise ValueError("media plan replay not idempotent")
    with admin() as c:
        rows=c.execute("""SELECT m.role,q.request_key,q.state,q.predecessor FROM snapshot_v1.customer_strategy_media_job m
         JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
         WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) ORDER BY m.role""",(tenant,subject,request)).fetchall()
        expected=[("A04","md1-"+request+"-A04","PLANNED",child),("A05","md1-"+request+"-A05","PLANNED","md1-"+request+"-A04")]
        if rows!=expected:raise ValueError("exact same-run media map")
    return {r:j for r,j,_,_ in rows}
def observe_completed(*,admin,connect,tenant,subject,request,body_sha256):
    """Only observe real same-catalog 15 role receipts plus A15 coverage."""
    _scope(admin,tenant,subject,request)
    def snapshot(c):
        return (
          c.execute("SELECT request_key,state,generation,draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject)=(%s,%s) ORDER BY request_key",(tenant,subject)).fetchall(),
          c.execute("SELECT job_id,request_sha256 FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject)=(%s,%s) ORDER BY job_id",(tenant,subject)).fetchall(),
          c.execute("SELECT job_id,request_sha256 FROM snapshot_v1.production_usage_receipt WHERE (tenant_id,subject)=(%s,%s) ORDER BY job_id",(tenant,subject)).fetchall())
    with admin() as c:
        if c.execute("""SELECT count(*) FROM snapshot_v1.full_round_binding WHERE reader_login='customer_strategy_full_round_reader'
          AND (tenant_id,subject,request_key)=(%s,%s,%s) AND expires_at>clock_timestamp()""",(tenant,subject,request)).fetchone()!=(1,):
            raise ValueError("separate reader scope absent")
        mapped=c.execute("""SELECT stage,job_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)
          UNION ALL SELECT role,job_key FROM snapshot_v1.customer_strategy_specialist_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)
          UNION ALL SELECT role,job_key FROM snapshot_v1.customer_strategy_media_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)""",(tenant,subject,request)*3).fetchall()
        if len(mapped)!=15 or len({j for r,j in mapped})!=15 or {r for r,j in mapped}!=ROLES:raise ValueError("full actual role map missing")
        before=snapshot(c)
        queue={q[0]:q[1:] for q in before[0]}
        if any(j not in queue or queue[j][0]!="ACCEPTED" or queue[j][2] is None for r,j in mapped):
            raise ValueError("actual role outputs incomplete")
        for r,j in mapped:
            if r in SPECS and (sum(x[0]==j for x in before[1]),sum(x[0]==j for x in before[2]))!=(1,1):raise ValueError("specialist exact once-only history")
    coord=FullRoundCoordinator(lambda:connect("customer_strategy_full_round_reader"),expected_database="smarton",body_sha256=body_sha256,enabled=True)
    report=coord.tick()
    if report is None or report.live_ready or not report.technical_round_complete or report.reviewed_count!=report.required_reviews or report.required_reviews!=15 or not report.materialized_copy_verified:
        raise ValueError("actual corrected 115 full round not accepted")
    status=dict(report.roles)
    if set(status)!=ROLES|{"A15"} or status["A15"]!="INDEPENDENT_REVIEWS" or any(status[r]!="EXACT_FIXTURE_MEDIA_ACCEPTED" for r in ("A04","A05")):
        raise ValueError("fixture media/A15 proof incomplete")
    if coord.tick()!=report:raise ValueError("projection replay changed")
    with admin() as c:
        if snapshot(c)!=before:raise ValueError("projection wrote authority")
    return report
