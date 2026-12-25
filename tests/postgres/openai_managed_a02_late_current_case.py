"""Actual managed A01 accepted -> late source A02 HELD -> canonical CLAIMED.
No stage launch/broker singleton reuse, no provider wire or actual customer.
"""
from pathlib import Path
from hashlib import sha256
import os,sys,time
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable
from internal.skills.role_execution import AttemptBinding,AuditEvent,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.runtime.worker_authority import _reviewed
from internal.runtime.managed_openai_a02_late_current_preflight import verify_late_current_profile,PINS
from internal.runtime.provider_openai_broker_canonical_dispatch_review import _PINS as OLD_BROKER_PINS,_PIN_SQL as OLD_PIN_SQL

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A02_LATE_CURRENT_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def run(factory,admin,t,s,root,key,a,req,p,job,plan,base,check):
    safety();j=key.job_id;role='role_attempt_runtime';owner='customer_strategy_limit_admin'
    old_pin=next(x[1] for x in OLD_BROKER_PINS if x[0]=='snapshot_v1.broker_metadata_prerequisites()')
    new_pin=next(x[1] for x in PINS if x[0]=='snapshot_v1.broker_metadata_prerequisites()')
    def catalog_digest(c):
        return c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.broker_metadata_prerequisites()')").fetchone()[0]
    def a01_evidence(c):
        return c.execute("""SELECT q.state,q.draft_sha256,v.normalized_output_sha,u.response_sha256,d.digest,d.review_sha256,d.proof_sha256
        FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
        JOIN snapshot_v1.manifest_broker_response_reviewed v ON (q.tenant_id,q.subject,q.request_key)=(v.tenant_id,v.subject,v.job_id)
        JOIN snapshot_v1.production_usage_receipt u ON (v.tenant_id,v.subject,v.job_id)=(u.tenant_id,u.subject,u.job_id)
        JOIN snapshot_v1.a01_public_derived d ON (v.tenant_id,v.subject,v.job_id)=(d.tenant_id,d.subject,d.source_job)
        WHERE m.request_key=%s AND m.stage='A01'""",(root,)).fetchone()
    with admin() as c:
        check('late_A02_current_old_startup_exact_before',catalog_digest(c),old_pin)
        wire_fp=c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()[0]
        prev=a01_evidence(c)
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_a02_openai_late_current.proposal.sql').read_text(),prepare=False);c.commit()
        check('late_A02_current_new_distinct_startup_pin',catalog_digest(c),new_pin)
        check('late_A02_current_old_startup_pin_refuses',catalog_digest(c)!=old_pin,True)
        check('late_A02_current_wire_fingerprint_unchanged',c.execute("SELECT snapshot_v1.broker_wire_catalog_fingerprint()").fetchone()[0],wire_fp)
        check('late_A02_current_A01_receipt_exact_prereqs',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites()").fetchone(),(True,)*4)
        check('late_A02_current_prior_A01_receipt_unchanged',a01_evidence(c),prev)
    with factory(role)() as c:check('late_A02_current_new_startup_profile_exact',verify_late_current_profile(c),True)
    with factory('customer_strategy_transport_broker')() as c:
        row=c.execute(OLD_PIN_SQL,(False,'snapshot_v1.broker_metadata_prerequisites()')).fetchone()
        check('late_A02_current_actual_old_startup_pin_query_refuses',row[0]==new_pin and row!=(old_pin,False,'s','snapshot_owner',True,False,True),True)
    def call(role,stmt,args):
        with factory(role)() as c:
            val=c.execute(stmt,args).fetchone()[0];c.commit();return val
    def claim():
        with factory(role)() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            try:
                val=c.execute("SELECT snapshot_v1.claim_preapproved_a02(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,a.scope_grant_id,base['credential_ref'],base['config_sha'])).fetchone()[0]
                c.commit();return val
            except psycopg.errors.InsufficientPrivilege:c.rollback();return None
    def restore():
        with admin() as c:c.execute("DELETE FROM snapshot_v1.manifest_a02_late_source_revoked WHERE job_id=%s",(j,));c.commit()
    check('late_A02_current_owner_revokes_before_claim',call(owner,'SELECT snapshot_v1.revoke_manifest_a02_late_source(%s,%s,%s)',(s,root,j)),True)
    check('late_A02_current_revoked_claim_denied',claim(),None)
    with admin() as c:check('late_A02_current_revoked_still_planned',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('PLANNED',0))
    restore()
    check('late_A02_current_actual_canonical_queue_claim',claim(),1)
    repo=RoleAttemptRepository(factory(role),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
    check('late_A02_current_actual_authority',repo.current(key),a)
    contract,content=_reviewed()
    _,actual=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=plan.current,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True,provider='openai')._prepare(key,a)
    check('late_A02_current_actual_audited_request',actual,req)
    check('late_A02_current_preclaim_exact_request',repo.audit(AuditEvent('PRECLAIM','AUTHORIZED',req.request_sha256)),True)
    check('late_A02_current_owner_revokes_before_attempt',call(owner,'SELECT snapshot_v1.revoke_manifest_a02_late_source(%s,%s,%s)',(s,root,j)),True)
    try:blocked=repo.claim(AttemptBinding(a,req.request_sha256)) is None
    except AttemptUnavailable:blocked=True
    check('late_A02_current_revoked_durable_attempt_denied',blocked,True)
    with admin() as c:check('late_A02_current_revoked_no_attempt',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone()[0],0)
    restore()
    attempt=repo.claim(AttemptBinding(a,req.request_sha256));check('late_A02_current_actual_durable_attempt',attempt is not None,True)
    with admin() as c:
        plan_sha=c.execute("SELECT execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a02_plan WHERE job_id=%s",(j,)).fetchone()[0]
        before_binding=c.execute("SELECT reviewer_login,job_id,stage FROM snapshot_v1.manifest_launch_binding").fetchall()
    # A01 singleton is never rebound; deferred A02 launch intentionally blocked.
    check('late_A02_current_existing_A01_launch_login_cannot_approve_A02',call('customer_strategy_launch_reviewer','SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,to_timestamp(%s))',(plan_sha,req.request_sha256,p['provider']['payload_sha256'],a.lease_until)),False)
    check('late_A02_current_presend_intentionally_HOLD',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
    with factory(role)() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        try:
            rows=c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)).fetchall();c.rollback();blocked=rows==[]
        except psycopg.errors.InsufficientPrivilege:c.rollback();blocked=True
        check('late_A02_current_direct_dispatch_denied',blocked,True)
    with admin() as c:
        check('late_A02_current_canonical_A01_A02_progression',c.execute("""SELECT q.state,q.generation,ra.state,o.state,ra.request_sha256
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.role_attempt ra ON (q.tenant_id,q.subject,q.request_key)=(ra.tenant_id,ra.subject,ra.job_id)
          JOIN snapshot_v1.role_attempt_grant g ON (ra.tenant_id,ra.subject,ra.job_id,ra.lease_generation)=(g.tenant_id,g.subject,g.job_id,g.lease_generation)
          JOIN snapshot_v1.outbox o ON (g.tenant_id,g.reservation_id)=(o.tenant_id,o.request_key)
          WHERE q.request_key=%s""",(j,)).fetchone(),('RUNNING',1,'CLAIMED','HELD',req.request_sha256))
        check('late_A02_current_no_launch_or_dispatch_or_presend',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(j,j,j)).fetchone(),(0,0,0))
        check('late_A02_current_A01_singleton_not_reused',c.execute("SELECT reviewer_login,job_id,stage FROM snapshot_v1.manifest_launch_binding").fetchall(),before_binding)
        check('late_A02_current_A01_accepted_receipt_retained',a01_evidence(c),prev)
        check('late_A02_current_A01_exact_release_still_true',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.broker_metadata_prerequisites()").fetchone(),(True,)*3)

def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a02_late_source_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='c832caef89b1bade8bbf659c6e794b5692f3a201108480202efa7f7c2ba86831'
    marker="        check('late_A02_prior_A01_receipt_pins_still_exact',c.execute(\"SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()\").fetchone(),(True,True))"
    extra="\n    from openai_managed_a02_late_current_case import run as continue_claim\n    continue_claim(factory,admin,t,s,root,key,a2,req,p,job,plan,base,check)"
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,marker+extra,1))
    import openai_managed_a02_late_source_case as held
    held.install()
if __name__=='__main__':install()
