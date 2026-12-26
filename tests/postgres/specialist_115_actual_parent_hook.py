"""Hook for the *actual* corrected 115 guarded GM pipeline and isolated specialist RPC.

No seeding, no session_replication_role, no synthetic accepted GM/A06 history.
Call only after actual GM/A15 acceptance on the same disposable catalog; live
fixture remains blocked until that prerequisite exists.
"""
import os
import re
import secrets
from datetime import datetime, timezone
from internal.skills.role_attempts import RoleAttemptRepository, _digest, _key_tuple, _SQL_CURRENT, _SQL_CLAIM
from internal.runtime.openai_specialist_115_role_attempts import Specialist115RoleAttemptRepository

ROLES=("A03","A06","A07","A08","A09","A10","A11","A12")
STAGES=("A01","A02","A13","A14","GM")
def _guard():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("SMARTON_SPECIALIST_115_ACTUAL_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("specialist guarded 115 fixture only")

def open_from_actual_parent(*,admin,connect,tenant,subject,request_key,until):
    """Owner opt-in and planner only through canonical new RPCs.
    The existing parent run must actually be accepted under its unchanged
    original scope/deadline. A06 is not seeded; A03 waits for actual A06 proof.
    """
    _guard()
    if type(request_key) is not str or not re.fullmatch(r"[a-f0-9]{48}",request_key) or type(until) is not datetime or until.tzinfo is None:
        raise ValueError("exact parent key/window required")
    with admin() as db:
        if db.execute("SELECT current_database()").fetchone()!=("smarton",):
            raise AssertionError("wrong disposable profile")
        deadline=db.execute("SELECT deadline FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,request_key)).fetchone()
        if deadline is None or not datetime.now(timezone.utc)<until<=deadline[0]:
            raise AssertionError("original parent deadline not current")
        rows=db.execute("""SELECT r.stage,q.request_key,q.state,q.draft_sha256,q.reviewer
          FROM snapshot_v1.customer_strategy_run_job r JOIN snapshot_v1.queue_job q
          ON (r.tenant_id,r.subject,r.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) ORDER BY r.stage""",
          (tenant,subject,request_key)).fetchall()
        if len(rows)!=5 or {r[0] for r in rows}!=set(STAGES) or any(r[2]!="ACCEPTED" or r[3] is None or r[4] is None for r in rows):
            raise AssertionError("actual five accepted parent artifacts not available")
        gm=next(r for r in rows if r[0]=="GM")
        exact=db.execute("""SELECT count(*) FROM snapshot_v1.artifact_receipt a
        JOIN snapshot_v1.artifact_receipt v ON (a.tenant_id,a.job_subject,a.job_key,a.generation,a.receipt_id,a.digest,a.actor_id)
         =(v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer)
        JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)
         =(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
        WHERE (a.tenant_id,a.job_subject,a.job_key)=(%s,%s,%s) AND a.kind='GM_strategy'
        AND a.provenance='AGENT_ARTIFACT' AND a.digest=%s AND v.kind='A15_exact_artifact_verdict'
        AND v.verdict='PASS' AND v.provenance='INDEPENDENT_VERDICT' AND v.actor_id=%s AND v.actor_id<>a.actor_id
        AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE'
        AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id)
        AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id""",(tenant,subject,gm[1],gm[3],gm[4])).fetchone()
        if exact!=(1,):raise AssertionError("actual exact GM/A15 history absent")
    with connect("customer_strategy_specialist_owner") as db:
        if db.execute("SELECT session_user,current_database()").fetchone()!=("customer_strategy_specialist_owner","smarton"):
            raise AssertionError("independent specialist owner identity")
        if db.execute("SELECT snapshot_v1.approve_customer_strategy_specialists(%s,%s,%s)",(subject,request_key,until)).fetchone()!=(True,):
            raise AssertionError("independent specialist owner approval denied")
    with connect("customer_strategy_specialist_planner") as db:
        if db.execute("SELECT session_user,current_database()").fetchone()!=("customer_strategy_specialist_planner","smarton"):
            raise AssertionError("independent specialist planner identity")
        result=db.execute("SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(subject,request_key)).fetchone()
        if result!=("PLANNED",):raise AssertionError("specialist plan denied")
    with admin() as db:
        result=db.execute("SELECT role,job_key FROM snapshot_v1.customer_strategy_specialist_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,request_key)).fetchall()
        if len(result)!=8 or dict(result)!={role:"sp1-"+request_key+"-"+role for role in ROLES}:
            raise AssertionError("exact planned specialist map missing")
    return dict(result)

def legacy_denials(ctx, *, after_dispatch):
    """Call old SQL through actual worker identity, compare exact same job state.
    Use after canonical specialist current/claim before presend, then again
    after the actual one-shot local TLS dispatch (before independent finish).
    """
    _guard()
    if type(after_dispatch) is not bool or type(ctx["repository"]) is not Specialist115RoleAttemptRepository:
        raise ValueError("corrected 115 specialist context required")
    a=ctx["authority"]; key=a.key; plan=ctx["plan"]; t,s,j,w,g=_key_tuple(key)
    if key.job_id!="sp1-"+key.job_id[4:52]+"-"+a.role or a.role not in ROLES:
        raise AssertionError("specialist scope")
    old=RoleAttemptRepository(ctx["connection_factory"],key,lambda _:a.role_job,
                             expected_database="smarton",production_mode=True,provider_mode="openai")
    def snapshot():
        with ctx["admin"]() as db:
            return db.execute("""SELECT
             (SELECT count(*) FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
             (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
             (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE (tenant_id,subject,job_id)=(%s,%s,%s))""",
              (t,s,j,t,s,j,t,s,j)).fetchone()
    before=snapshot()
    if before!=(1,int(after_dispatch),0):
        raise AssertionError("unexpected canonical claim/dispatch state")
    if old._run(_SQL_CURRENT,(t,s,j,w,g))!=[]:raise AssertionError("legacy current leaked specialist")
    if old._run(_SQL_CLAIM,(t,s,j,w,g,_digest(a),plan.request.request_sha256,secrets.token_hex(16)))!=[(False,)]:
        raise AssertionError("legacy claim accepted specialist")
    args=(t,s,j,w,g,plan.request.request_sha256,plan.payload_sha256,a.model)
    for name in ("consume_production_dispatch","reverify_production_dispatch"):
        if old._run("SELECT * FROM snapshot_v1."+name+"(%s,%s,%s,%s,%s,%s,%s,%s)",args)!=[]:
            raise AssertionError("legacy dispatch exposed specialist")
    if old._run("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",
                (t,s,j,w,g,ctx["credential_ref"],ctx["candidate"].configuration_sha256))!=[]:
        raise AssertionError("legacy ciphertext exposed specialist")
    if snapshot()!=before:raise AssertionError("legacy RPC changed canonical attempt, dispatch or usage")
    return True
