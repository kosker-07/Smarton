"""Actual prospective canonical PG16 specialist metadata/claim integration.

Uses real product schema/queue/receipt/attempt/budget/vault tables, actual
queue claim and canonical attempt claim, explicit synthetic approved records.
The upstream accepted GM and A06 fact-checked copy histories are fixture-only
as documented by DAG setup. No provider call, ciphertext resolution, wire,
real paid use, customer data or product activation.
"""
import json,os,time
from pathlib import Path
from dataclasses import replace
from hashlib import sha256
import customer_strategy_specialist_dag_case as dag
from psycopg.types.json import Jsonb
from psycopg import sql
from test_role_execution import reviewed_bytes
from test_contracts import fixture_policy,pin
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.role_envelope import RoleJob
from internal.skills.role_execution import Authority,ExecutionKey,ApprovedEvidence,AttemptBinding,AuditEvent,REVIEWED_MANIFEST
from internal.skills.role_attempts import RoleAttemptRepository,_COLUMNS,_digest,AttemptUnavailable
from internal.runtime.openai_specialist_shared_review import prepare_specialist_review,POLICY_VERSION,MODEL
from internal.runtime.openai_specialist_canonical_current import SpecialistCanonicalCurrent,specialist_tuple_sha
from internal.queue.postgres import PostgresQueue
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.contracts.service import Context
from internal.vault.customer_keys import VaultCipher

ROOT=Path(__file__).resolve().parents[2]
CHECKS=set()
def check(label,ok):
    if label in CHECKS or not ok:raise AssertionError(label)
    CHECKS.add(label);print("PASS "+label,flush=True)

def main(*,selected_roles=None,on_claim=None,after_setup=None,setup_only=False,same_run_copy=None):
    assert os.getenv("SMARTON_SPECIALIST_CANONICAL_DISPOSABLE")=="yes"
    f=dag.main(setup_only=True)
    a=f["admin"];connect=f["connect"];tenant,subject=f["tenant"],f["subject"];jobs=f["jobs"]
    factory=lambda role: lambda:connect(role)
    with a() as c:
        c.execute((ROOT/"internal/db/openai_specialist_canonical_current_v1.proposal.sql").read_text(),prepare=False);c.commit()
        c.execute((ROOT/"internal/db/openai_specialist_canonical_attempt_bridge_v1.proposal.sql").read_text(),prepare=False);c.commit()
        check("existing_transport_catalog_still_exact",c.execute("SELECT snapshot_v1.manifest_transport_catalog()").fetchone()==(True,))
        check("canonical_source_proposal_installed",c.execute("SELECT count(*) FROM snapshot_v1.specialist_source_binding").fetchone()==(0,))
        check("canonical_map_eight",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_specialist_job").fetchone()==(8,))
        check("original_five_preserved",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_run_job").fetchone()==(5,))
        for role in ("budget_runtime","budget_receipt_issuer","budget_reconciler","production_grant_issuer","production_provider_approver","queue_reviewer","snapshot_owner"):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(dag.DB),sql.Identifier(role)))
        for role in jobs:
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true) ON CONFLICT DO NOTHING",(tenant,"fixture-producer-"+role,"artifact_producer_"+role))
        period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
        # Explicit isolated fixture policy with genuine encrypted synthetic key
        # at rest in canonical private vault. Not a real owner or key enrollment.
        c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,cap_minor,server_charge_minor,server_receipt_sha256) VALUES(%s,10000,1000,%s)",(period,pin(b"fixture server receipt")))
        c.execute("INSERT INTO snapshot_v1.tenant_model_allocation VALUES(%s,%s,1000)",(tenant,period))
        c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES(%s,'operating',%s,'USD',1000)",(tenant,period))
        fixture_cipher=VaultCipher(lambda _:b"x"*32,"fixture-v1")
        record=fixture_cipher.encrypt(tenant,1,"sk-smarton_fixture_only_not_a_provider_key")
        c.execute("""INSERT INTO snapshot_v1.customer_api_vault(tenant_id,generation,revision,key_ref,encryption_key_version,nonce,ciphertext,active,monthly_cap_minor)
          VALUES(%s,1,1,%s,%s,%s,%s,true,1000)""",(tenant,record.ref,record.version,record.nonce,record.ciphertext))
        owner=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array('smarton-specialist-owner-decision-v1',
          tenant_id::text,subject::text,request_key::text,owner_actor::text,gm_sha256,gm_review_id,
          (extract(epoch FROM approved_at)*1000000)::bigint,(extract(epoch FROM expires_at)*1000000)::bigint)::text,'UTF8')),'hex')
          FROM snapshot_v1.customer_strategy_specialist_policy WHERE tenant_id=%s AND subject=%s""",(tenant,subject)).fetchone()[0]
        check("no_provider_authority_created_by_install",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone()==(0,0,0))
        check("worker_no_raw_source_or_vault_grants",c.execute("""SELECT NOT has_table_privilege('role_attempt_runtime','snapshot_v1.specialist_source_binding','SELECT'),
         NOT has_table_privilege('role_attempt_runtime','snapshot_v1.customer_api_vault','SELECT'),NOT has_function_privilege('queue_runtime','snapshot_v1.specialist_canonical_transport_candidate(text,text,text,text,bigint,text,text,text,text,text,text,text)','EXECUTE')""").fetchone()==(True,True,True))
    if after_setup is not None:after_setup(f)
    manifest,content=reviewed_bytes()
    loader=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True)
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    budget=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=dag.DB)
    ctx=Context(tenant,subject,True,True)
    results={};contexts={}
    lane=os.getenv("SMARTON_SPECIALIST_LANE","seven")
    selected=(frozenset(jobs)-{"A03"} if lane=="seven" else frozenset({"A03"})) if selected_roles is None else frozenset(selected_roles)
    if "A03" in selected and "A06" in selected and not callable(same_run_copy):raise ValueError("same-run copy callback required")
    if not selected or not selected<=frozenset(jobs):raise ValueError('role selection')
    def rolecase(role):
        worker="fixture-producer-"+role;j=jobs[role]
        e=next(x for x in json.loads(manifest)["skills"] if x["roles"]==[role])
        contract=loader.load(role,e["skill"],e["version"],e["digest"])
        policy=fixture_policy(contract)
        inputs=[];rows=[];contents={}
        with a() as c:
            for item in policy.job.inputs:
                item=replace(item,tenant=tenant);source_ref=receipt_id=None
                if role=="A03" and callable(same_run_copy) and item.kind=="A06_fact_checked_copy":
                    child=same_run_copy();receipt_id=child["copy_id"];v=child["copy_bytes"]
                    item=replace(item,id=receipt_id,digest=pin(v),producer_id=child["producer"])
                elif role=="A03" and callable(same_run_copy) and item.kind=="A15_exact_artifact_verdict":
                    child=same_run_copy();receipt_id=child["verdict_id"];v=child["verdict_bytes"]
                    item=replace(item,id=receipt_id,digest=pin(v),target_sha256=pin(child["copy_bytes"]),
                        producer_id=child["producer"],reviewer_id=child["reviewer"])
                elif item.provenance=="AGENT_ARTIFACT":
                    receipt_id="fixture-draft-"+item.producer_role
                    v=receipt_id.encode();item=replace(item,id=receipt_id,digest=pin(v),producer_id="fixture-producer-"+item.producer_role)
                elif item.provenance=="INDEPENDENT_VERDICT":
                    target="A06" if role=="A03" else "GM";receipt_id="fixture-verdict-"+target;v=receipt_id.encode()
                    item=replace(item,id=receipt_id,digest=pin(v),target_sha256=pin(("fixture-draft-"+target).encode()),
                        producer_id="fixture-producer-"+target,reviewer_id="fixture-independent-A15")
                else:
                    v=item.kind.encode();source_ref="fixture-"+role+"-"+item.kind
                    c.execute("INSERT INTO snapshot_v1.source VALUES(%s,%s,'verified')",(tenant,source_ref))
                    c.execute("INSERT INTO snapshot_v1.read_grant VALUES(%s,%s,%s,ARRAY['snapshot:read'],true,floor(extract(epoch FROM clock_timestamp()+interval '10 minutes'))::bigint)",(tenant,subject,source_ref))
                contents[item.id]=v;inputs.append(item)
                rows.append(dict(kind=item.kind,id=item.id,digest=item.digest,provenance=item.provenance,
                    producer_role=item.producer_role,producer_actor=item.producer_id,reviewer_actor=item.reviewer_id,
                    target_sha=item.target_sha256,verdict=item.verdict,source_ref=source_ref,receipt_id=receipt_id))
        job=RoleJob(tenant,tuple(inputs),(),worker)
        source_sha=specialist_tuple_sha(job)
        check(role+"_no_enrollment_no_queue_claim",queue.claim(tenant,subject,j,worker,seconds=60) is None)
        with connect("snapshot_owner") as c:
            c.execute("SELECT set_config('smarton.specialist_source_tenant',%s,true),set_config('smarton.specialist_source_subject',%s,true),set_config('smarton.specialist_source_job',%s,true)",(tenant,subject,j))
            c.execute("""INSERT INTO snapshot_v1.specialist_source_binding(tenant_id,subject,job_id,role,worker_actor,reviewer_actor,role_job_sha,source_sha,inputs,expires_at)
                VALUES(%s,%s,%s,%s,%s,'fixture-independent-A15',%s,%s,%s,clock_timestamp()+interval '10 minutes')""",
                (tenant,subject,j,role,worker,_digest(job),source_sha,Jsonb(rows)))
            check(role+"_sql_exact_source_tuple",c.execute("SELECT snapshot_v1.specialist_source_tuple_sha(%s)",(Jsonb(rows),)).fetchone()==(source_sha,))
        if role=="A03" and callable(same_run_copy):
            # Disposable catalog negative ONLY: swap the exact reviewed child
            # reference to the original accepted reference PLAN, with a valid
            # digest, exact plan A15 PASS and matching forged source tuple.
            # Restore the legitimate immutable binding before positive claim.
            with a() as c:
                parent=jobs["A06"]
                wrong=c.execute("""SELECT d.receipt_id,d.digest,d.actor_id,v.receipt_id,v.digest,v.actor_id
                    FROM snapshot_v1.artifact_receipt d JOIN snapshot_v1.artifact_receipt v
                      ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id)=(d.tenant_id,d.job_subject,d.job_key,d.generation,d.receipt_id)
                    WHERE (d.tenant_id,d.job_subject,d.job_key)=(%s,%s,%s) AND d.kind='A06_copy_reference_plan'
                     AND v.kind='A15_exact_artifact_verdict' AND v.verdict='PASS'""",(tenant,subject,parent)).fetchone()
                check("A03_negative_exact_accepted_original_plan_exists",wrong is not None)
                bad=[]
                for row in rows:
                    row=dict(row)
                    if row["kind"]=="A06_fact_checked_copy":
                        row.update(id=wrong[0],digest=wrong[1],producer_actor=wrong[2],receipt_id=wrong[0])
                    if row["kind"]=="A15_exact_artifact_verdict":
                        row.update(id=wrong[3],digest=wrong[4],producer_actor=wrong[2],reviewer_actor=wrong[5],target_sha=wrong[1],receipt_id=wrong[3])
                    bad.append(row)
                badrefs=[]
                for item,row in zip(job.inputs,bad):
                    badrefs.append(replace(item,id=row["id"],digest=row["digest"],producer_id=row["producer_actor"],reviewer_id=row["reviewer_actor"],target_sha256=row["target_sha"]))
                badjob=replace(job,inputs=tuple(badrefs))
                bad_source=specialist_tuple_sha(badjob)
                check("A03_negative_distinct_plan_source_tuple",bad_source!=source_sha and c.execute("SELECT snapshot_v1.specialist_source_tuple_sha(%s)",(Jsonb(bad),)).fetchone()==(bad_source,))
                c.execute("""UPDATE snapshot_v1.specialist_source_binding SET role_job_sha=%s,source_sha=%s,inputs=%s
                  WHERE (tenant_id,subject,job_id)=(%s,%s,%s)""",(_digest(badjob),bad_source,Jsonb(bad),tenant,subject,j))
            try:
                check("A03_accepted_reference_plan_substitution_denied",queue.claim(tenant,subject,j,worker,seconds=60) is None)
                with a() as c:
                    check("A03_negative_no_claim_attempt_or_dispatch",c.execute("""SELECT q.state,q.generation,
                      (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)
                      FROM snapshot_v1.queue_job q WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(j,j,tenant,subject,j)).fetchone()==("PLANNED",0,0,0))
            finally:
                with a() as c:
                    c.execute("""UPDATE snapshot_v1.specialist_source_binding SET role_job_sha=%s,source_sha=%s,inputs=%s
                      WHERE (tenant_id,subject,job_id)=(%s,%s,%s)""",(_digest(job),source_sha,Jsonb(rows),tenant,subject,j))
        lease=queue.claim(tenant,subject,j,worker,seconds=60)
        check(role+"_canonical_queue_claim",lease is not None and lease.generation==1)
        key=ExecutionKey(tenant,subject,j,worker,1)
        reserve="specialist-reserve-"+role
        check(role+"_canonical_operating_hold",budget.reserve(ctx,Request(reserve,"operating",period,"USD",4),enabled=True).reason=="reserved")
        with a() as c:
            deadline,lease_until=c.execute("""SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM lease_until))::bigint
             FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)""",(tenant,subject,j)).fetchone()
        now=int(time.time());expires=min(lease_until,now+50)
        au=Authority(key,role,contract.skill,contract.version,contract.digest,contract.envelope.digest,REVIEWED_MANIFEST,job,
                     POLICY_VERSION,"specialist-scope-"+role,1,reserve,1,"operating","USD",40000,MODEL,"gpt-primary","openai",
                     "specialist-idem-"+role,deadline,lease_until,expires,expires,30000,512,"AUTHORIZED_PILOT",True,True,True,True,1,"model_inference","model_inference")
        def evidence(k,aid):
            if k!=key:return None
            ref=next((x for x in job.inputs if x.id==aid),None)
            return ApprovedEvidence(tenant,aid,ref.digest,contents[aid],True,"openai",au.scope_grant_id) if ref else None
        plan=prepare_specialist_review(authority=au,manifest=manifest,content=content,evidence=evidence,audit=lambda _:True)
        vals=dict(tenant_id=tenant,subject=subject,job_id=j,worker_actor=worker,lease_generation=1,role=role,
            skill=au.skill,version=au.version,skill_sha256=au.skill_sha256,envelope_sha256=au.envelope_sha256,
            manifest_sha256=au.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(au),policy_version=au.policy_version,
            scope_grant_id=au.scope_grant_id,scope_generation=1,reservation_id=reserve,reservation_generation=1,reserved_microusd=40000,
            model=MODEL,route="gpt-primary",idempotency_key=au.idempotency_key,deadline=deadline,lease_until=lease_until,
            grant_expires_at=expires,reservation_expires_at=expires,max_input_tokens=au.max_input_tokens,max_output_tokens=au.max_output_tokens,
            fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
        # Synthetic independent existing grant/approval issuers, no real keys
        # or cost. The product-specific issuance service is still HOLD.
        with connect("production_grant_issuer") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
            c.execute("INSERT INTO snapshot_v1.role_attempt_grant("+",".join(_COLUMNS)+") VALUES("+",".join(["%s"]*len(_COLUMNS))+")",tuple(vals[x] for x in _COLUMNS))
        config=pin(("fixture-config-"+role).encode())
        with connect("production_provider_approver") as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
            c.execute("""INSERT INTO snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,authority_sha256,model,
             request_sha256,payload_sha256,configuration_sha256,credential_ref,approved_input_tokens,input_rate_microusd_per_million,
             output_rate_microusd_per_million,owner_cap_microusd,expires_at)
             VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,30000,1000000,1000000,40000,to_timestamp(%s))""",
             (tenant,subject,j,_digest(au),MODEL,plan.request.request_sha256,plan.payload_sha256,config,record.ref,expires))
        repository=RoleAttemptRepository(factory("role_attempt_runtime"),key,lambda _:job,expected_database=dag.DB,production_mode=True)
        actual=repository.current(key)
        if actual!=au:
            try:
                with connect("role_attempt_runtime") as diagnostic:
                    diagnostic.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    diagnostic.execute("SET LOCAL statement_timeout='5s'")
                    diagnostic.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,worker))
                    rows=diagnostic.execute("SELECT * FROM snapshot_v1.role_attempt_current(%s,%s,%s,%s,%s)",(tenant,subject,j,worker,1)).fetchall()
                    print("CURRENT_DIAGNOSTIC",role,"rows",len(rows),flush=True)
            except Exception as exc:
                print("CURRENT_DIAGNOSTIC",role,type(exc).__name__,getattr(exc,"sqlstate",None),getattr(getattr(exc,"diag",None),"message_primary",None),flush=True)
            if actual is not None:
                print("CURRENT_DIAGNOSTIC authority_field_diff",[k for k in au.__dataclass_fields__ if getattr(au,k)!=getattr(actual,k)],flush=True)
        check(role+"_canonical_current_exact",actual==au)
        read=SpecialistCanonicalCurrent(factory("role_attempt_runtime"),key,lambda _:job,expected_database=dag.DB,enabled=True)
        check(role+"_metadata_no_launch_no_candidate",read.candidate(manifest=manifest,content=content,evidence=evidence) is None)
        check(role+"_canonical_skill_audit",repository.audit(AuditEvent("SKILL_LOAD","ALLOW",None,manifest_sha256=au.manifest_sha256,skill_sha256=au.skill_sha256)))
        check(role+"_canonical_preclaim_audit",repository.audit(AuditEvent("PRECLAIM","AUTHORIZED",plan.request.request_sha256)))
        claim=repository.claim(AttemptBinding(au,plan.request.request_sha256))
        check(role+"_canonical_attempt_claim",claim is not None)
        launch=pin(("fixture-launch-"+role).encode())
        with connect("snapshot_owner") as c:
            c.execute("SELECT set_config('smarton.specialist_source_tenant',%s,true),set_config('smarton.specialist_source_subject',%s,true),set_config('smarton.specialist_source_job',%s,true)",(tenant,subject,j))
            c.execute("""INSERT INTO snapshot_v1.specialist_transport_binding VALUES(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s,1,%s,%s,1,to_timestamp(%s))""",
              (tenant,subject,j,source_sha,_digest(au),plan.request.request_sha256,plan.payload_sha256,plan.shape_sha256,config,record.ref,owner,launch,expires))
        disabled=SpecialistCanonicalCurrent(factory("role_attempt_runtime"),key,lambda _:job,expected_database=dag.DB)
        check(role+"_candidate_default_off",disabled.candidate(manifest=manifest,content=content,evidence=evidence) is None)
        result=read.candidate(manifest=manifest,content=content,evidence=evidence)
        check(role+"_exact_canonical_candidate",result is not None and result.role==role and result.source_sha256==source_sha and
             result.launch_sha256==launch and result.request_sha256==plan.request.request_sha256 and result.configuration_sha256==config
             and result.owner_decision_sha256==owner and result.credential_generation==1 and result.dispatch_authorized is False and result.key_access_authorized is False)
        check(role+"_canonical_presend_audit",repository.audit(AuditEvent("PRESEND","AUTHORIZED",plan.request.request_sha256)))
        check(role+"_candidate_presend_current",read.candidate(manifest=manifest,content=content,evidence=evidence)==result)
        try:
            permit=repository.consume_dispatch(plan.request,plan.payload_sha256)
            denied=permit is None
        except AttemptUnavailable:
            denied=True
        check(role+"_legacy_direct_dispatch_denied",denied)
        check(role+"_legacy_cipher_denied",repository._run("SELECT * FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,%s,%s,%s)",(tenant,subject,j,worker,1,record.ref,config))==[])
        results[role]=(read,evidence,j)
        contexts[role]=dict(authority=au,plan=plan,repository=repository,claim=claim,connection_factory=factory("role_attempt_runtime"),connect=connect,admin=a,tenant=tenant,subject=subject,
            owner_decision_sha=owner,credential_generation=record.generation,credential_ref=record.ref,source_sha=source_sha,evidence=evidence,manifest=manifest,content=content,dag=f,candidate=result)
        if on_claim is not None:on_claim(role,contexts[role])
    for role in ("A06","A07","A08","A09","A10","A11","A12"):
        if role in selected:rolecase(role)
    # The independent source path requires fact-checked copy, NOT the A06
    # reference-plan candidate. Use DAG's explicitly synthetic accepted
    # materialized-copy history in this fixture; no product copy acceptance.
    if "A03" in selected:
        if not callable(same_run_copy):f["synthetic_history"]("A06",jobs["A06"])
        rolecase("A03")
    if setup_only:return contexts
    revoked_role="A07" if "A07" in selected else next(iter(sorted(selected)))
    rd,ev,_=results[revoked_role]
    check("source_before_revoke_current",rd.candidate(manifest=manifest,content=content,evidence=ev) is not None)
    with connect("snapshot_owner") as c:
        j=jobs[revoked_role]
        c.execute("SELECT set_config('smarton.specialist_source_tenant',%s,true),set_config('smarton.specialist_source_subject',%s,true),set_config('smarton.specialist_source_job',%s,true)",(tenant,subject,j))
        c.execute("INSERT INTO snapshot_v1.specialist_source_revoked(tenant_id,subject,job_id) VALUES(%s,%s,%s)",(tenant,subject,j))
    rd,ev,_=results[revoked_role]
    check("source_revocation_denies_current_candidate",rd.candidate(manifest=manifest,content=content,evidence=ev) is None)
    with a() as c:
        check("zero_actual_dispatch_and_usage",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)").fetchone()==(0,0))
        check("selected_actual_canonical_attempts",c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id LIKE 'sp1-%'").fetchone()==(len(selected),))
        check("all_holds_unsettled",c.execute("SELECT count(*) FROM snapshot_v1.outbox WHERE request_key LIKE 'specialist-reserve-%' AND state='HELD'").fetchone()==(len(selected),))
        check("no_settled_cost",c.execute("SELECT settled FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating'",(tenant,)).fetchone()==(0,))
    print("SPECIALIST_CANONICAL_CURRENT_RESULT "+str(len(CHECKS))+" unique checks PASS; roles="+str(len(selected))+" canonical_attempts="+str(len(selected))+" held="+str(len(selected))+" dispatch=0 usage=0 external=0 paid=0 actual_customer=false synthetic_GM_and_A06_history=true lane="+lane,flush=True)
if __name__=="__main__":main()
