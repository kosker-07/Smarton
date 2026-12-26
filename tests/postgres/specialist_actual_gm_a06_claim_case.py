"""Bounded direct A06 claim on the exact accepted-GM mixed PG16 fixture.

Explicit synthetic inputs under the real source/grant/lease/budget gates. No
GM/A06 accepted-history writes, no trigger suppression, no external provider.
"""
import os,json,time,sys,secrets
from dataclasses import replace
from pathlib import Path
from psycopg import sql
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from internal.skills.role_attempts import RoleAttemptRepository,_COLUMNS,_digest,_key_tuple,_SQL_CURRENT,_SQL_CLAIM,_SQL_AUDIT,_SQL_FINISH
from internal.skills.role_envelope import RoleJob
from internal.skills.role_execution import Authority,ExecutionKey,ApprovedEvidence,AttemptBinding,AuditEvent,REVIEWED_MANIFEST
from internal.skills.loader import ReviewedSkillLoader
from internal.runtime.openai_specialist_shared_review import prepare_specialist_review,POLICY_VERSION,MODEL
from internal.queue.postgres import PostgresQueue,QueueStorageError
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.contracts.service import Context
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tests/skills"))
from test_role_execution import reviewed_bytes
from test_contracts import fixture_policy,pin
_MAP={v:v.replace("snapshot_v1.","snapshot_v1.specialist_",1) for v in (_SQL_CURRENT,_SQL_CLAIM,_SQL_AUDIT,_SQL_FINISH)}
class MixedFixtureSpecialistRepo(RoleAttemptRepository):
    def _run(self,stmt,args):
        if stmt not in _MAP:raise AssertionError("mixed isolated RPC only")
        return super()._run(_MAP[stmt],args)

def _verify_source_fd_reviewer_scope(ctx):
    """Actual disposable exact two-RPC profile only; adversarial no-data probes."""
    from internal.runtime.specialist_output_promotion import SpecialistResponseReviewer,_SOURCE_FD_RPC,_SOURCE_FD_PIN,_SOURCE_FD_PROFILE
    a,db=ctx["admin"],ctx["db"];pins=ctx["wire_pins"]["pins"]
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")=="yes"
    assert os.getenv("SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY")=="yes" and pg.DB=="smarton_w07_service"
    def reviewer(profile,login="specialist_response_reviewer"):
        return SpecialistResponseReviewer(lambda:db(login),expected_database=pg.DB,body_sha256=pins["specialist_response_reviewer"],
            reviewer_actor="fixture-test-proof",enabled=True,source_fd_profile=profile)
    assert not reviewer(None).ready() # old one-RPC contract stays exact
    assert not reviewer("wrong-profile").ready()
    assert not reviewer(_SOURCE_FD_PROFILE,"specialist_draft_promoter").ready()
    assert reviewer(_SOURCE_FD_PROFILE).ready()
    # An unrelated third RPC has no data access and can never be allowlisted.
    with a() as con:
        con.execute("""SET LOCAL ROLE snapshot_owner;
          CREATE FUNCTION snapshot_v1.specialist_fd_fixture_wrong_rpc() RETURNS boolean LANGUAGE sql AS 'SELECT false';
          REVOKE ALL ON FUNCTION snapshot_v1.specialist_fd_fixture_wrong_rpc() FROM PUBLIC;
          GRANT EXECUTE ON FUNCTION snapshot_v1.specialist_fd_fixture_wrong_rpc() TO specialist_response_reviewer""",prepare=False)
    try:assert not reviewer(_SOURCE_FD_PROFILE).ready()
    finally:
        with a() as con:con.execute("DROP FUNCTION snapshot_v1.specialist_fd_fixture_wrong_rpc()")
    assert reviewer(_SOURCE_FD_PROFILE).ready()
    # Exact metadata-only RPC must not be shared with a different principal.
    with a() as con:con.execute("GRANT EXECUTE ON FUNCTION "+_SOURCE_FD_RPC+" TO specialist_draft_promoter")
    try:assert not reviewer(_SOURCE_FD_PROFILE).ready()
    finally:
        with a() as con:con.execute("REVOKE EXECUTE ON FUNCTION "+_SOURCE_FD_RPC+" FROM specialist_draft_promoter")
    assert reviewer(_SOURCE_FD_PROFILE).ready()
    # Modified fail-closed predicate body must be rejected even with same
    # function identity, attributes and grant. Restore the exact reviewed body.
    proposal=(ROOT/"internal/db/specialist_parent_source_fd_current_v1.proposal.sql").read_text()
    start=proposal.index("CREATE FUNCTION snapshot_v1.specialist_parent_source_fd_current(")
    end=proposal.index("REVOKE ALL ON FUNCTION",start)
    original=proposal[start:end].replace("CREATE FUNCTION","CREATE OR REPLACE FUNCTION",1)
    with a() as con:
        con.execute("SET LOCAL ROLE snapshot_owner")
        con.execute("""CREATE OR REPLACE FUNCTION snapshot_v1.specialist_parent_source_fd_current(t text,s text,j text,w text,g bigint,st text)
         RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$BEGIN RETURN false;END;$f$""")
    try:assert not reviewer(_SOURCE_FD_PROFILE).ready()
    finally:
        with a() as con:
            con.execute("SET LOCAL ROLE snapshot_owner")
            con.execute(original,prepare=False)
    with a() as con:
        assert con.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(_SOURCE_FD_RPC,)).fetchone()==(_SOURCE_FD_PIN,)
        assert con.execute("SELECT to_regprocedure('snapshot_v1.specialist_fd_fixture_wrong_rpc()') IS NULL").fetchone()==(True,)
    assert reviewer(_SOURCE_FD_PROFILE).ready()
    pins["source_fd_profile"]=_SOURCE_FD_PROFILE
    print(json.dumps(dict(actual_source_fd_exact_two_rpc_profile=True,old_default_denied=True,wrong_extra_rpc_denied=True,wrong_role_denied=True,wrong_extra_acl_denied=True,wrong_body_denied=True,restored=True,production=False)),flush=True)

def run(ctx,role="A06",prepared=False,source_builder=None):
    independent=role in ("A07","A08","A09","A10","A12")
    dependent=role in ("A03","A11")
    assert (role=="A06" and source_builder is None or independent and prepared is True and source_builder is None and os.getenv("SMARTON_SPECIALIST_GM_INDEPENDENT_ROLES_ONLY")=="yes" or dependent and prepared is True and callable(source_builder) and os.getenv("SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY")=="yes")
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")=="yes" and os.getenv("SMARTON_SPECIALIST_GM_A06_CLAIM_ONLY")=="yes"
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==("127.0.0.1",55432,"smarton_ci","smarton_w07_service")
    a,raw_db,t,s=ctx["admin"],ctx["db"],ctx["tenant"],ctx["subject"]
    # For only the dependent fixture route, optimize the database connection
    # session, not the role, execution lease, provider grant or authority.
    def db(login):
        con=raw_db(login)
        if dependent and login=="role_attempt_runtime":
            try:
                con.execute("SET jit=off")
                assert con.execute("SHOW jit").fetchone()==("off",)
                con.commit()
                assert con.info.transaction_status.name=="IDLE"
            except BaseException:
                con.close();raise
        return con
    def diag(label):
        if os.getenv("SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY")=="yes":
            from gm_actual_specialist_parent_custody_case import diagnostic
            diagnostic(a,db,label)
    if not prepared and role=="A06":diag("after_original_GM_specialist_map")
    parent=ctx["parent"];j=ctx["jobs"][role];worker="fixture-actual-specialist-"+role; reviewer="fixture-actual-specialist-A15"
    assert j=="sp1-"+parent+"-"+role
    checks=[]
    def check(n,a,b):
        if role!="A06":n=n.replace("A06",role)
        assert n not in checks and a==b,(n,a,b)
        checks.append(n);print("ACTUAL_GM_"+role+"_PASS "+n,flush=True)
    def fac(role):return lambda:db(role)
    def pins(c):
        return dict(c.execute("""SELECT p.oid::regprocedure::text,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)::text FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace""").fetchall())
    with a() as c:
        prior_attempt_role=c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()
        if not prepared:
            prior=pins(c)
            for path in ("openai_specialist_115_canonical_current_v1.proposal.sql","openai_specialist_115_current_rpc_v1.proposal.sql"):
                c.execute((ROOT/"internal/db"/path).read_text(),prepare=False);c.commit()
                now=pins(c);check("historical_body_acl_unchanged_"+path,all(now.get(k)==v for k,v in prior.items()),True)
        check("original_five_accepted",c.execute("""SELECT count(*) FROM snapshot_v1.customer_strategy_run_job r JOIN snapshot_v1.queue_job q ON (r.tenant_id,r.subject,r.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) AND q.state='ACCEPTED'""",(t,s,parent)).fetchone(),(5,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true),(%s,%s,'artifact_reviewer_A15',true) ON CONFLICT DO NOTHING",(t,worker,"artifact_producer_"+role,t,reviewer))
        check("actual_role_worker_current",c.execute("SELECT member_role,active FROM snapshot_v1.membership WHERE (tenant_id,subject)=(%s,%s)",(t,worker)).fetchone(),("artifact_producer_"+role,True))
        period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
        vault=c.execute("SELECT key_ref,generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s AND active",(t,)).fetchone()
        assert vault is not None
        ref,credential_generation=vault
        owner=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array('smarton-specialist-owner-decision-v1',tenant_id::text,subject::text,request_key::text,owner_actor::text,gm_sha256,gm_review_id,(extract(epoch FROM approved_at)*1000000)::bigint,(extract(epoch FROM expires_at)*1000000)::bigint)::text,'UTF8')),'hex') FROM snapshot_v1.customer_strategy_specialist_policy WHERE (tenant_id,subject,request_key)=(%s,%s,%s)""",(t,s,parent)).fetchone()[0]
    if not prepared and role=="A06":diag("after_new_current_rpc")
    wire_enabled=os.getenv("SMARTON_SPECIALIST_GM_A06_WIRE_ONLY")=="yes"
    if wire_enabled:
        from specialist_actual_gm_a06_wire_case import prepare as wire_prepare, invoke as wire_invoke
        if not prepared:
            ctx['wire_pins']=wire_prepare(ctx)
            diag("after_new_wire_copy_install")
        wire_pins=ctx['wire_pins']
        if dependent:
            wire_pins={**wire_pins,"f":{**wire_pins["f"],"connect":db}}
    manifest,content=reviewed_bytes();loader=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True)
    entry=next(x for x in json.loads(manifest)["skills"] if x["roles"]==[role]);contract=loader.load(role,entry["skill"],entry["version"],entry["digest"])
    policy=fixture_policy(contract);inputs=[];rows=[];contents={}
    hydrate=None
    if dependent:
        inputs,rows,hydrate=source_builder(ctx,role,worker,contract,policy)
        assert type(inputs) is tuple and type(rows) is list and callable(hydrate)
    else:
        with a() as c:
            for item in policy.job.inputs:
                assert item.producer_role is None and item.provenance in ("VERSIONED_FACTS","OWNER_POLICY","VERIFIED_JOB_INPUT","PUBLIC_EVIDENCE","AUTHORIZED_AGGREGATE")
                item=replace(item,tenant=t);v=item.kind.encode();source_ref="fixture-actual-"+role+"-"+item.kind
                c.execute("INSERT INTO snapshot_v1.source VALUES(%s,%s,'verified')",(t,source_ref))
                c.execute("INSERT INTO snapshot_v1.read_grant VALUES(%s,%s,%s,ARRAY['snapshot:read'],true,floor(extract(epoch FROM clock_timestamp()+interval '10 minutes'))::bigint)",(t,s,source_ref))
                inputs.append(item);contents[item.id]=v
                rows.append(dict(kind=item.kind,id=item.id,digest=item.digest,provenance=item.provenance,producer_role=None,producer_actor=None,
                    reviewer_actor=None,target_sha=None,verdict=None,source_ref=source_ref,receipt_id=None))
    from internal.runtime.openai_specialist_canonical_current import specialist_tuple_sha
    job=RoleJob(t,tuple(inputs),(),worker);source_sha=specialist_tuple_sha(job)
    queue=PostgresQueue(fac("queue_runtime"),fac("queue_reviewer"))
    # Record current disposable role configuration, prove missing enrollment
    # stays PLANNED before adjusting test-only JIT and taking the one claim.
    with a() as c:
        previous=dict(v.split("=",1) for v in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='queue_runtime'").fetchone()[0] or []))
    start=time.monotonic()
    try:baseline=queue.claim(t,s,j,worker,seconds=60)
    except QueueStorageError:baseline=None
    print(json.dumps(dict(actual_A06_queue_unenrolled_default_elapsed=round(time.monotonic()-start,3))),flush=True)
    check("no_source_no_claim",baseline,None)
    with a() as c:
        check("no_enrollment_original_PLANNED",c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)).fetchone(),("PLANNED",0))
        c.execute("ALTER ROLE queue_runtime SET jit=off");c.commit()
    try:
        check("jit_off_same_missing_source_denies",queue.claim(t,s,j,worker,seconds=60),None)
        with db("snapshot_owner") as c:
            c.execute("SELECT set_config('smarton.specialist_source_tenant',%s,true),set_config('smarton.specialist_source_subject',%s,true),set_config('smarton.specialist_source_job',%s,true)",(t,s,j))
            c.execute("""INSERT INTO snapshot_v1.specialist_source_binding(tenant_id,subject,job_id,role,worker_actor,reviewer_actor,role_job_sha,source_sha,inputs,expires_at)
                 VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '10 minutes')""",(t,s,j,role,worker,reviewer,_digest(job),source_sha,Jsonb(rows)))
            check("exact_source_binding",c.execute("SELECT snapshot_v1.specialist_source_tuple_sha(%s)",(Jsonb(rows),)).fetchone(),(source_sha,))
        # Reserve existing current operating allocation, not a new owner policy
        # or replacement vault. No new actual provider credential.
        budget=BudgetAuthority(fac("budget_runtime"),fac("budget_receipt_issuer"),fac("budget_reconciler"),expected_database=pg.DB)
        reserve="specialist-reserve-"+role+"-actual-GM"
        from specialist_actual_budget_probe_case import reserve_probe
        reserve_probe(a,db,tenant=t,subject=s,request=reserve,period=period,check=check,
               invoke=lambda:budget.reserve(Context(t,s,True,True),Request(reserve,"operating",period,"USD",4),enabled=True))
        lease=queue.claim(t,s,j,worker,seconds=60);check("actual_A06_queue_claim",lease is not None and lease.generation==1,True)
        k=ExecutionKey(t,s,j,worker,1)
        if dependent:
            contents=hydrate(k)
            assert type(contents) is dict and set(contents)=={i.id for i in job.inputs} and all(type(contents[i.id]) is bytes and pin(contents[i.id])==i.digest for i in job.inputs)
        with a() as c:
            deadline,lease_until=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)).fetchone()
        now=int(time.time());expires=min(lease_until,now+50)
        au=Authority(k,role,contract.skill,contract.version,contract.digest,contract.envelope.digest,REVIEWED_MANIFEST,job,
             POLICY_VERSION,"actual-specialist-scope-"+role,1,reserve,1,"operating","USD",40000,MODEL,"gpt-primary","openai",
             "actual-specialist-idem-"+role,deadline,lease_until,expires,expires,30000,512,"AUTHORIZED_PILOT",True,True,True,True,1,"model_inference","model_inference")
        def evidence(key,aid):
            if key!=k:return None
            refitem=next((x for x in job.inputs if x.id==aid),None)
            return ApprovedEvidence(t,aid,refitem.digest,contents[aid],True,"openai",au.scope_grant_id) if refitem else None
        plan=prepare_specialist_review(authority=au,manifest=manifest,content=content,evidence=evidence,audit=lambda _:True)
        vals=dict(tenant_id=t,subject=s,job_id=j,worker_actor=worker,lease_generation=1,role=role,
             skill=au.skill,version=au.version,skill_sha256=au.skill_sha256,envelope_sha256=au.envelope_sha256,manifest_sha256=au.manifest_sha256,
             role_job_sha256=_digest(job),authority_sha256=_digest(au),policy_version=au.policy_version,scope_grant_id=au.scope_grant_id,scope_generation=1,
             reservation_id=reserve,reservation_generation=1,reserved_microusd=40000,model=MODEL,route="gpt-primary",idempotency_key=au.idempotency_key,
             deadline=deadline,lease_until=lease_until,grant_expires_at=expires,reservation_expires_at=expires,max_input_tokens=au.max_input_tokens,
             max_output_tokens=au.max_output_tokens,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
        with db("production_grant_issuer") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(["%s"]*len(_COLUMNS))+")",tuple(vals[x] for x in _COLUMNS))
        config=pin(("fixture-actual-accepted-GM-specialist-"+role+"-config").encode())
        with db("production_provider_approver") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
            c.execute("""INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,output_rate_microusd_per_million,owner_cap_microusd,expires_at) VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,30000,1000000,1000000,40000,to_timestamp(%s))""",(t,s,j,_digest(au),MODEL,plan.request.request_sha256,plan.payload_sha256,config,ref,expires))
        repo=MixedFixtureSpecialistRepo(fac("role_attempt_runtime"),k,lambda _:job,expected_database=pg.DB,production_mode=True)
        old=RoleAttemptRepository(fac("role_attempt_runtime"),k,lambda _:job,expected_database=pg.DB,production_mode=True)
        if dependent:
            # Compare the same actual read-only canonical authority under the
            # historical default and optimized session. Never replay claim/wire.
            default_repo=MixedFixtureSpecialistRepo(lambda:raw_db("role_attempt_runtime"),k,lambda _:job,expected_database=pg.DB,production_mode=True)
            start=time.monotonic();baseline=default_repo.current(k);old_elapsed=time.monotonic()-start
            start=time.monotonic();optimized=repo.current(k);new_elapsed=time.monotonic()-start
            check("actual_A06_exact_session_jit_same_current",(baseline,optimized),(au,au))
            print(json.dumps(dict(actual_dependent_role_session_jit=role,default_seconds=round(old_elapsed,3),jit_off_seconds=round(new_elapsed,3),identical_authority=True,queue_lease_seconds=60,grant_window_seconds=50)),flush=True)
        check("actual_isolated_A06_current",repo.current(k),au)
        check("actual_legacy_current_denied",old._run(_SQL_CURRENT,_key_tuple(k)),[])
        check("actual_legacy_claim_denied",old._run(_SQL_CLAIM,(*_key_tuple(k),_digest(au),plan.request.request_sha256,secrets.token_hex(16))),[(False,)])
        check("actual_A06_skill_audit",repo.audit(AuditEvent("SKILL_LOAD","ALLOW",None,manifest_sha256=au.manifest_sha256,skill_sha256=au.skill_sha256)),True)
        check("actual_A06_preclaim",repo.audit(AuditEvent("PRECLAIM","AUTHORIZED",plan.request.request_sha256)),True)
        claim=repo.claim(AttemptBinding(au,plan.request.request_sha256))
        check("actual_isolated_A06_attempt_claim",claim is not None,True)
        for name in ("consume_production_dispatch","reverify_production_dispatch"):
            check("actual_A06_legacy_"+name,old._run("SELECT * FROM snapshot_v1."+name+"(%s,%s,%s,%s,%s,%s,%s,%s)",(*_key_tuple(k),plan.request.request_sha256,plan.payload_sha256,MODEL)),[])
        check("actual_A06_legacy_cipher_denied",old._run("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",(*_key_tuple(k),ref,config)),[])
        with a() as c:
            check("actual_A06_one_claim_no_dispatch_usage",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)",(j,j,j)).fetchone(),(1,0,0))
            check("actual_existing_credential_generation_unmodified",c.execute("SELECT key_ref,generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s AND active",(t,)).fetchone(),vault)
            check("actual_old_GM_transport_guards_unchanged",c.execute("SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites()").fetchone(),(True,True,True))
        if role=="A06":
            print(json.dumps(dict(actual_guarded_GM_to_A06_claim=True,passed=len(checks),checks=checks,actual_specialist_claimed=1,specialist_dispatch=0,specialist_usage=0,external_provider_calls=0,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
        else:
            print(json.dumps(dict(actual_guarded_GM_to_specialist_claim=True,role=role,passed=len(checks),checks=checks,actual_specialist_claimed=1,specialist_dispatch=0,specialist_usage=0,external_provider_calls=0,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
        if wire_enabled:
            wire_invoke(ctx,wire_pins,au,plan,claim,manifest,content,evidence,source_sha,owner,config,ref,credential_generation,expires)

    finally:
        with a() as c:
            if "jit" in previous:c.execute(sql.SQL("ALTER ROLE queue_runtime SET jit TO {}").format(sql.Literal(previous["jit"])))
            else:c.execute("ALTER ROLE queue_runtime RESET jit")
            if dependent:
                assert c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()==prior_attempt_role
    if not prepared and role=="A06" and os.getenv("SMARTON_SPECIALIST_GM_INDEPENDENT_ROLES_ONLY")=="yes":
        # Consume genuinely current accepted GM provenance promptly: its original
        # independently attested source window is never extended for this fixture.
        dependent_enabled=os.getenv("SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY")=="yes"
        if dependent_enabled:
            diag("after_actual_A06_child")
            assert wire_enabled and os.getenv("SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY")=="yes"
            with a() as con:
                prior=pins(con)
                con.execute((ROOT/"internal/db/specialist_parent_source_fd_current_v1.proposal.sql").read_text(),prepare=False);con.commit()
                after=pins(con)
                assert all(after.get(k)==v for k,v in prior.items())
            _verify_source_fd_reviewer_scope(ctx)
            from specialist_actual_gm_dependent_sources_case import build
            if os.getenv("SMARTON_SPECIALIST_EXPIRED_BUNDLE_NEGATIVE_ONLY")=="yes":
                assert os.getenv("SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY")!="yes"
                # Natural expiration of the original short fixture bundle only.
                # No clock change, no row write, no renewal, trigger or guard bypass.
                with a() as con:
                    remain=con.execute("SELECT extract(epoch FROM expires_at-clock_timestamp()) FROM snapshot_v1.gm_evidence_bundle WHERE (tenant_id,subject,job_id)=(%s,%s,%s)",(t,s,parent)).fetchone()[0]
                assert remain<=60
                if remain>0:time.sleep(float(remain)+0.1)
                try:run(ctx,role="A03",prepared=True,source_builder=build)
                except ValueError as exc:assert str(exc)=="GM not accepted current"
                else:raise AssertionError("expired original GM bundle authorized source bytes")
                with a() as con:
                    target=ctx["jobs"]["A03"]
                    assert con.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(target,target,target)).fetchone()==(0,0,0)
                    assert con.execute("SELECT state FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,parent)).fetchone()==("ACCEPTED",)
                print(json.dumps(dict(actual_guarded_GM_expired_bundle_negative=True,protected_source_denied=True,role_attempt=0,specialist_dispatch=0,specialist_usage=0,external_provider_calls=0,production=False)),flush=True)
                return
            for next_role in ("A03","A11"):
                run(ctx,role=next_role,prepared=True,source_builder=build)
            if os.getenv("SMARTON_MEDIA_ACTUAL_PARENT_ONLY")=="yes":
                assert os.getenv("SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY")=="yes"
                from customer_strategy_media_execution_case import run_on_accepted_parent
                media=run_on_accepted_parent(a,db,ctx["gm_authority"])
                assert media.get("actual_parent_same_catalog") is True and media.get("external")==media.get("paid")==0
        for next_role in ("A07","A08","A09","A10","A12"):
            run(ctx,role=next_role,prepared=True)
        with a() as con:
            accepted=con.execute("""SELECT x.role,q.state FROM snapshot_v1.customer_strategy_specialist_job x JOIN snapshot_v1.queue_job q ON (x.tenant_id,x.subject,x.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.role""",(t,s,parent)).fetchall()
            assert accepted==[(r,"ACCEPTED" if dependent_enabled or r not in ("A03","A11") else "PLANNED") for r in ("A03","A06","A07","A08","A09","A10","A11","A12")]
        if dependent_enabled:
            print(json.dumps(dict(actual_guarded_GM_eight_specialists=True,accepted=8,remaining_dependency_bound=0,external_provider_calls=0,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
        else:
            print(json.dumps(dict(actual_guarded_GM_six_specialists=True,accepted=6,remaining_dependency_bound=2,external_provider_calls=0,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
