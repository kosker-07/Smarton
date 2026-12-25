"""Actual same-catalog A06 protected-local wire and accepted reference-plan/copy.

Only after accepted guarded GM, exact independent owner opt-in and actual
A06 current+claim. Uses existing fixture-only vault generation; does not
modify credential or budget. All actual provider calls remain disabled.
"""
from pathlib import Path
from hashlib import sha256
import json,os,time,re
from unittest.mock import patch
import w07_service_harness as pg
from customer_run_case import _logins
from internal.runtime.openai_specialist_shared_review import OpenAISpecialistSharedReview,MODEL
from internal.runtime.openai_specialist_canonical_gateway import SpecialistCanonicalReviewGateway
from internal.runtime.openai_specialist_canonical_current import SpecialistCanonicalCurrent
from internal.runtime.openai_specialist_115_role_attempts import Specialist115RoleAttemptRepository
from internal.runtime.provider_transport_broker_proposal import BrokerLaunch
from internal.runtime.specialist_output_promotion import ObservedSpecialistResponse,reconstruct_specialist_output,_REVIEW,_PROMOTE
from internal.skills.role_attempts import RoleAttemptRepository,_key_tuple,_digest
from internal.skills.role_execution import AuditEvent
from internal.vault.customer_keys import VaultCipher
from openai_specialist_shared_review_case import TLSFixture
from openai_specialist_output_positive_case import enroll_output_fixture,run_observed_output_fixture
import customer_strategy_specialist_dag_case as dag
import specialist_actual_gm_a06_copy_child_case as child
ROOT=Path(__file__).resolve().parents[2]
KEY="sk-synthetic-never-sent-a01"
PROFILE="guarded-mixed-review"
CHECKS=set()
def check(n,v):
    if n in CHECKS or not v:raise AssertionError(n)
    CHECKS.add(n);print("ACTUAL_MIXED_A06_WIRE_PASS "+n,flush=True)
def guard():
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")=="yes" and os.getenv("SMARTON_SPECIALIST_GM_A06_WIRE_ONLY")=="yes"
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==("127.0.0.1",55432,"smarton_ci","smarton_w07_service")
def prepare(ctx):
    guard()
    a,db,t=ctx["admin"],ctx["db"],ctx["tenant"]
    f=dict(admin=a,connect=db,tenant=t,subject=ctx["subject"],jobs=ctx["jobs"],request=ctx["parent"])
    with a() as c:
        pre=dict(c.execute("""SELECT p.oid::regprocedure::text,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)::text FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname NOT LIKE 'specialist_%'""").fetchall())
        _logins(c,("specialist_response_reviewer","specialist_draft_promoter","customer_strategy_specialist_broker"))
        for role in ("specialist_response_reviewer","specialist_draft_promoter","customer_strategy_specialist_broker"):
            c.execute("ALTER ROLE "+role+" SET jit=off")
            c.execute("ALTER ROLE "+role+" SET log_parameter_max_length=0")
            c.execute("ALTER ROLE "+role+" SET log_parameter_max_length_on_error=0")
        for actor,role in (("fixture-test-proof","artifact_evidence"),("fixture-independent-A15","artifact_reviewer_A15")):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true) ON CONFLICT DO NOTHING",(t,actor,role))
            check("actual_independent_actor_"+actor,c.execute("SELECT member_role,active FROM snapshot_v1.membership WHERE (tenant_id,subject)=(%s,%s)",(t,actor)).fetchone()==(role,True))
        c.commit()
        for path in ("openai_specialist_output_promotion_v1.proposal.sql","openai_specialist_mixed_canonical_broker_v1.proposal.sql"):
            c.execute((ROOT/"internal/db"/path).read_text(),prepare=False);c.commit()
        after=dict(c.execute("""SELECT p.oid::regprocedure::text,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)::text FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.proname NOT LIKE 'specialist_%'""").fetchall())
        check("actual_wire_old_functions_unchanged",all(after.get(k)==v for k,v in pre.items()))
        pins={}
        for role,sig in (("specialist_response_reviewer",_REVIEW),("specialist_draft_promoter",_PROMOTE)):
            body,pin=c.execute("SELECT prosrc,encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()
            check("exact_output_pin_"+role,sha256(body.encode()).hexdigest()==pin and body in (ROOT/"internal/db/openai_specialist_output_promotion_v1.proposal.sql").read_text())
            pins[role]=pin
        check("actual_specialist_broker_empty_before_roles",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.specialist_broker_binding),(SELECT count(*) FROM snapshot_v1.specialist_reviewed_output)").fetchone()==(0,0))
    copy_pre=child.enroll(f)
    return dict(pins=pins,f=f,copy_pre=copy_pre)
def invoke(ctx,wire_pins,a,p,claim,manifest,content,evidence,source_sha,owner,config,ref,generation,expires):
    guard()
    f=wire_pins["f"];pins=wire_pins["pins"];db=f["connect"];ad=f["admin"];k=a.key;stage=a.role
    assert stage in ("A06","A07","A08","A09","A10","A12") or (stage in ("A03","A11") and os.getenv("SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY")=="yes")
    local=[];base_check=globals()["check"]
    def check(n,v):
        name=n if stage=="A06" else stage+"_"+n.replace("A06",stage)
        base_check(name,v);local.append(name)
    check("actual_A06_profile_scope",k.job_id==ctx["jobs"][stage])
    launch_sha=sha256(("actual-guarded-GM-"+stage+"-fixture-launch-v1").encode()).hexdigest()
    with db("snapshot_owner") as d:
        d.execute("SELECT set_config('smarton.specialist_source_tenant',%s,true),set_config('smarton.specialist_source_subject',%s,true),set_config('smarton.specialist_source_job',%s,true)",(k.tenant,k.subject,k.job_id))
        d.execute("""INSERT INTO snapshot_v1.specialist_transport_binding VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,to_timestamp(%s))""",
          (k.tenant,k.subject,k.job_id,source_sha,_digest(a),p.request.request_sha256,p.payload_sha256,p.shape_sha256,config,ref,generation,owner,launch_sha,expires))
    factory=lambda role:lambda:db(role)
    repo=Specialist115RoleAttemptRepository(factory("role_attempt_runtime"),k,lambda _:a.role_job,expected_database=pg.DB,enabled=True,profile=PROFILE)
    read=SpecialistCanonicalCurrent(factory("role_attempt_runtime"),k,lambda _:a.role_job,expected_database=pg.DB,enabled=True,profile=PROFILE)
    candidate=read.candidate(manifest=manifest,content=content,evidence=evidence)
    check("actual_A06_exact_current_transport_candidate",candidate is not None and candidate.launch_sha256==launch_sha and candidate.configuration_sha256==config and candidate.credential_generation==generation)
    enroll_output_fixture(f,a)
    with db("snapshot_owner") as d:
        d.execute("SELECT snapshot_v1.specialist_broker_scope(%s,%s,%s)",(k.tenant,k.subject,k.job_id))
        d.execute("INSERT INTO snapshot_v1.specialist_broker_binding VALUES(%s,%s,%s,%s,'customer_strategy_specialist_broker',%s,to_timestamp(%s))",
                   (k.tenant,k.subject,k.job_id,k.lease_generation,candidate.launch_sha256,candidate.expires_at))
    check("actual_A06_presend_audit",repo.audit(AuditEvent("PRESEND","AUTHORIZED",p.request.request_sha256)))
    launch=BrokerLaunch(k,candidate.launch_sha256,candidate.epoch,candidate.owner_decision_sha256,a.scope_grant_id,p.request.request_sha256,p.payload_sha256,p.shape_sha256,
       "openai",MODEL,ref,candidate.credential_generation,candidate.configuration_sha256,candidate.expires_at)
    phases=[]
    class TraceConn:
        def __init__(self,conn,label):self.conn=conn;self.label=label
        def __getattr__(self,name):return getattr(self.conn,name)
        def execute(self,stmt,*args,**kwargs):
            # Report only static RPC identifier, timing and SQLSTATE. Never
            # argument values, returned rows, credentials or raw responses.
            match=re.search(r"snapshot_v1\.([a-z_]+)\(",stmt) if type(stmt) is str else None
            rpc=match.group(1) if match else None
            started=time.monotonic()
            try:
                result=self.conn.execute(stmt,*args,**kwargs)
                if rpc:phases.append(dict(db=self.label,rpc=rpc,elapsed=round(time.monotonic()-started,3),ok=True))
                return result
            except Exception as exc:
                phases.append(dict(db=self.label,rpc=rpc,elapsed=round(time.monotonic()-started,3),ok=False,error=type(exc).__name__,sqlstate=getattr(exc,"sqlstate",None)))
                raise
    def traced(role):return lambda:TraceConn(db(role),role)
    def gateway():
        g=SpecialistCanonicalReviewGateway(traced("customer_strategy_specialist_broker"),traced("role_attempt_runtime"),k,lambda _:a.role_job,
             evidence,manifest,content,launch,VaultCipher(lambda _:b"z"*32,"fixture-v1"),expected_database=pg.DB,enabled=True,profile=PROFILE)
        g.auth=a;g.plan=p
        for name in ("authenticated_launch","current","audit","consume_exact","count_exact","resolve_synthetic_credential","consume_presend_after_tls","verify_usage","record_terminal"):
            original=getattr(g,name)
            def observed(*args,_original=original,_name=name,**kw):
                started=time.monotonic()
                try:
                    value=_original(*args,**kw)
                    phases.append(dict(method=_name,elapsed=round(time.monotonic()-started,3),result="NONE" if value is None else ("TRUE" if value is True else ("FALSE" if value is False else type(value).__name__))))
                    return value
                except Exception as exc:
                    phases.append(dict(method=_name,elapsed=round(time.monotonic()-started,3),error=type(exc).__name__,sqlstate=getattr(exc,"sqlstate",None)))
                    raise
            setattr(g,name,observed)
        return g
    with TLSFixture(gateway(),fixture_key=KEY,response_id="resp_synthetic_actual_guarded_gm_"+stage.lower()) as wire:
        result=wire.execute()
        if not (wire.calls==[True] and result.state=="REVIEW_PENDING" and result.production is False and result.execution_authorized is False):
            with ad() as diag:
                state=diag.execute("""SELECT
                 (SELECT count(*) FROM snapshot_v1.specialist_broker_request WHERE job_id=%s),
                 (SELECT state FROM snapshot_v1.specialist_broker_consumed WHERE job_id=%s),
                 (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
                 (SELECT count(*) FROM snapshot_v1.specialist_broker_observation WHERE job_id=%s),
                 (SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s),
                 (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,)*6).fetchone()
            print(json.dumps(dict(actual_A06_wire_safe_diagnostic=True,stage=stage,wire_calls=wire.calls,result_state=result.state,
                  phases=phases,durable_request=state[0],durable_consume_state=state[1],dispatch=state[2],observation=state[3],attempt_state=state[4],usage=state[5])),flush=True)
        check("actual_A06_protected_canonical_TLS_once",wire.calls==[True] and result.state=="REVIEW_PENDING" and result.production is False and result.execution_authorized is False)
        check("actual_A06_exact_response_custody",type(result.raw_response) is bytes and sha256(result.raw_response).hexdigest()==result.response_sha256 and sha256(result.normalized).hexdigest()==result.normalized_sha256)
        replay=OpenAISpecialistSharedReview(gateway(),wire.wire,True).execute(manifest=manifest,content=content)
        check("actual_A06_restart_no_retry",replay.state=="NOT_SENT" and wire.calls==[True])
    with ad() as d:
        check("actual_A06_exact_dispatch_observation",d.execute("""SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),(SELECT state FROM snapshot_v1.specialist_broker_consumed WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),(SELECT response_sha256 FROM snapshot_v1.specialist_broker_observation WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),(SELECT normalized_sha256 FROM snapshot_v1.specialist_broker_observation WHERE (tenant_id,subject,job_id)=(%s,%s,%s))""",(k.tenant,k.subject,k.job_id)*4).fetchone()==(1,"OBSERVED",result.response_sha256,result.normalized_sha256))
    old=RoleAttemptRepository(factory("role_attempt_runtime"),k,lambda _:a.role_job,expected_database=pg.DB,production_mode=True)
    args=(*_key_tuple(k),p.request.request_sha256,p.payload_sha256,MODEL)
    for n in ("consume_production_dispatch","reverify_production_dispatch"):
        check("actual_A06_postwire_legacy_"+n,old._run("SELECT * FROM snapshot_v1."+n+"(%s,%s,%s,%s,%s,%s,%s,%s)",args)==[])
    check("actual_A06_postwire_legacy_cipher",old._run("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",(*_key_tuple(k),ref,config))==[])
    obs=ObservedSpecialistResponse(result.response_evidence,result.normalized_sha256,result.usage,result.state)
    independent=reconstruct_specialist_output(authority=a,manifest=manifest,content=content,evidence=evidence,audit=lambda _:True,observed=obs,raw=result.raw_response)
    check("actual_A06_independent_exact_raw_before_usage",independent is not None and independent.normalized==result.normalized and result.usage.cost_microusd==result.usage.input_tokens+result.usage.output_tokens)
    ev=obs.evidence;u=obs.usage
    with db("production_usage_reviewer") as d:
        d.execute("SELECT set_config('smarton.tenant',%s,true)",(k.tenant,))
        d.execute("""INSERT INTO snapshot_v1.production_usage_receipt(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,response_id_sha256,response_sha256,reply_sha256,input_tokens,output_tokens,cost_microusd,provider)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'openai')""",(k.tenant,k.subject,k.job_id,ev.request_sha256,ev.payload_sha256,ev.configuration_sha256,ev.response_id_sha256,ev.response_sha256,ev.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd))
    def accepted(f,authority,stored,store,target,review_digest):
        child.accepted(wire_pins["copy_pre"],f,authority,stored,store,target,review_digest)
    # Reuse exact source-only fixture's independent reviewer/receipt/A15,
    # selecting the actual mixed disposable DB only in the fixture constant.
    from psycopg import sql
    # Disposable role-local execution tuning, not catalog/authority changes.
    roles=("queue_reviewer","artifact_writer")
    saved={}
    with ad() as d:
        for role in roles:
            saved[role]=dict(v.split("=",1) for v in (d.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))
            d.execute(sql.SQL("ALTER ROLE {} SET jit=off").format(sql.Identifier(role)))
    try:
        with patch.object(dag,"DB",pg.DB):
            final=run_observed_output_fixture(f,pins,authority=a,manifest=manifest,content=content,evidence=evidence,raw=result.raw_response,observed=obs,repository=repo,claim=claim,after_accepted=accepted if stage=="A06" else None)
    finally:
        with ad() as d:
            for role,settings in saved.items():
                if 'jit' in settings:d.execute(sql.SQL("ALTER ROLE {} SET jit TO {}").format(sql.Identifier(role),sql.Literal(settings['jit'])))
                else:d.execute(sql.SQL("ALTER ROLE {} RESET jit").format(sql.Identifier(role)))
        with ad() as d:
            check("actual_copy_reviewer_writer_jit_restored",all(dict(v.split("=",1) for v in (d.execute("SELECT rolconfig FROM pg_roles WHERE rolname=%s",(role,)).fetchone()[0] or []))==settings for role,settings in saved.items()))
    check("actual_A06_reference_plan_A15_accepted" if stage=="A06" else "actual_A15_accepted",final.get("accepted") is True)
    with ad() as d:
        check("actual_existing_vault_ref_generation_unchanged_after_wire",d.execute("SELECT key_ref,generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s AND active",(k.tenant,)).fetchone()==(ref,generation))
        if stage=="A06":
            check("actual_A06_plan_and_child_accepted",d.execute("SELECT count(*) FROM snapshot_v1.queue_job WHERE (tenant_id,subject)=(%s,%s) AND request_key IN (%s,%s) AND state='ACCEPTED'",(k.tenant,k.subject,k.job_id,"copy1-"+k.job_id)).fetchone()==(2,))
            check("actual_A06_one_dispatch_one_usage_child_zero",d.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s)",(k.job_id,k.job_id,"copy1-"+k.job_id)).fetchone()==(1,1,0))
        else:
            check("actual_exact_role_accepted",d.execute("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(k.tenant,k.subject,k.job_id)).fetchone()==("ACCEPTED",result.normalized_sha256))
            check("actual_one_dispatch_one_usage",d.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(k.job_id,k.job_id)).fetchone()==(1,1))
    if stage=="A06" and os.getenv("SMARTON_MEDIA_ACTUAL_PARENT_ONLY")=="yes":
        from customer_strategy_media_execution_case import run_on_accepted_parent
        media=run_on_accepted_parent(ad,db,ctx["gm_authority"])
        check("actual_same_catalog_media_fixture_chain",media.get("actual_parent_same_catalog") is True and media.get("external")==media.get("paid")==0)
    if stage=="A06":
        print(json.dumps(dict(actual_guarded_GM_to_A06_wire_copy=True,passed=len(CHECKS),checks=sorted(CHECKS),actual_A06_plan_accepted=True,actual_A06_copy_child_accepted=True,actual_A06_local_tls=1,specialist_dispatch=1,specialist_usage=1,external_provider_calls=0,actual_customer=False,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
    else:
        print(json.dumps(dict(actual_guarded_GM_to_specialist_wire=True,role=stage,passed=len(local),checks=sorted(local),actual_role_accepted=True,actual_local_tls=1,specialist_dispatch=1,specialist_usage=1,external_provider_calls=0,actual_customer=False,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
