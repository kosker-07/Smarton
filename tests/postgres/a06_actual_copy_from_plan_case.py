"""Actual A06 local synthetic TLS -> accepted reference plan -> copy child.
No relabeling or synthetic accepted A06 history. A03 mapped source must bind the actual accepted materialized copy and exact verdict of the same run.
"""
import json,os,subprocess,sys,time
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
import socket
import openai_specialist_canonical_output_case as case
import customer_strategy_specialist_dag_case as dag
from test_social_copy_draft import reviewed_policy,registry,WORDS
from internal.skills.localized_content import _LOCALES
from internal.skills.accepted_copy_materialization import AcceptedCopyPlan,materialize_accepted_copy
from internal.skills.model_output import OutputPolicy
from internal.skills.role_execution import ExecutionKey,_json
from internal.skills.loader import ContractDenied
from internal.queue.postgres import PostgresQueue
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
from internal.contracts.service import Context,Submission
from internal.runtime.worker_authority import PrivateDraftStore

CHECKS=set()
def check(n,v):
    if n in CHECKS or not v:raise AssertionError(n)
    CHECKS.add(n);print("PASS "+n,flush=True)
def h(b):return sha256(b).hexdigest()
def main():
    assert os.getenv("SMARTON_SPECIALIST_OUTPUT_DISPOSABLE_ONLY")=="yes"
    pre={}
    def enroll(f):
        with f["admin"]() as c:
            c.execute((Path(__file__).resolve().parents[2]/"internal/db/specialist_copy_child_guard_v1.proposal.sql").read_text(),prepare=False)
            c.commit()
            c.execute((Path(__file__).resolve().parents[2]/"internal/db/specialist_copy_a03_lineage_v1.proposal.sql").read_text(),prepare=False)
            c.commit()
        # Synthetic translated approved registry preexists before any A06 response.
        p=reviewed_policy("A06")
        j=replace(p.job,tenant=f["tenant"],actor_id="fixture-producer-A06",
                  inputs=tuple(replace(x,tenant=f["tenant"]) for x in p.job.inputs))
        p=replace(p,job=j)
        audits=[]
        a=registry(p,expires=int(time.time())+600,clock=lambda:int(time.time()),audit=lambda x:audits.append(x) or True)
        pre.update(policy=p,registry=a,audits=audits)
        check("preexisting_approved_registry_before_A06",len(a._fragments)==15 and not audits)
    def accepted(f,a,stored,store,target,review_digest):
        k=a.key
        if a.role=="A03":
            check("actual_A03_same_run_accepted",target.digest==h(stored) and store.contains(k,target.digest))
            parent=pre["parent"]
            with f["connect"]("snapshot_owner") as c:
                c.execute("SELECT set_config('smarton.specialist_source_tenant',%s,true),set_config('smarton.specialist_source_subject',%s,true),set_config('smarton.specialist_source_job',%s,true)",(parent.tenant,parent.subject,parent.job_id))
                c.execute("INSERT INTO snapshot_v1.specialist_source_revoked(tenant_id,subject,job_id) VALUES(%s,%s,%s)",(parent.tenant,parent.subject,parent.job_id))
            check("actual_parent_source_revoked_no_new_copy_authority",pre["parent_current"]() is None)
            return
        check("actual_A06_plan_not_materialized_copy",a.role=="A06" and target.kind=="immutable_artifact_version"
              and target.digest==h(stored) and store.contains(k,target.digest))
        p=OutputPolicy(pre["policy"].contract,frozenset(x.id for x in a.role_job.inputs),
             frozenset(x.digest for x in a.role_job.inputs),frozenset(x.id for x in a.role_job.handoffs),
             frozenset({"gpt-primary"}),a.role_job)
        check("approved_registry_matches_original_fact_offer",tuple((x.kind,x.digest) for x in p.job.inputs)==tuple((x.kind,x.digest) for x in pre["policy"].job.inputs))
        ad=f["admin"];cn=f["connect"];factory=lambda r:lambda:cn(r)
        def current():
            with cn("queue_runtime") as source:
                source.execute("SELECT set_config('smarton.tenant',%s,true)",(k.tenant,))
                row=source.execute("SELECT * FROM snapshot_v1.read_specialist_copy_plan_current(%s,%s,%s,%s)",(k.tenant,k.subject,k.job_id,k.worker_actor)).fetchone()
            if not row or row[0]!=target.digest or row[2]!=review_digest:return None
            return AcceptedCopyPlan(k.tenant,k.subject,k.job_id,row[3],row[0],row[2],row[1])
        proof=current();check("actual_accepted_plan_and_review_exact",proof is not None)
        args=dict(policy=p,stored=stored,proof=proof,current=current,authority=pre["registry"],campaign="copy-fixture")
        for bad in ({"stored":stored+b" "},{"current":lambda:None},{"proof":replace(proof,plan_review_digest="0"*64)}):
            try:materialize_accepted_copy(**{**args,**bad},enabled=True)
            except ContractDenied:pass
            else:raise AssertionError("bad accepted plan materialization")
        try:materialize_accepted_copy(**args)
        except ContractDenied:pass
        else:raise AssertionError("materialization default enabled")
        draft=materialize_accepted_copy(**args,enabled=True)
        check("actual_deterministic_private_five_language_copy",draft.digest==h(draft.content) and draft.digest!=proof.plan_digest
          and draft.state=="REVIEW_PENDING" and len(pre["audits"])==1 and pre["audits"][0]["draft_sha256"]==draft.digest)
        # Distinct deterministic child queue; parent remains immutable.
        child="copy1-"+k.job_id
        qa=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
        with cn("customer_strategy_specialist_planner") as planner:
            check("actual_copy_child_scoped_planner",planner.execute("SELECT snapshot_v1.plan_specialist_copy_child(%s,%s)",(k.subject,f["request"])).fetchone()==("PLANNED",))
        with cn("customer_strategy_specialist_planner") as planner:
            check("copy_child_planner_replay_no_duplicate",planner.execute("SELECT snapshot_v1.plan_specialist_copy_child(%s,%s)",(k.subject,f["request"])).fetchone()==("ALREADY",))
        with ad() as c:
            check("child_bound_original_window",c.execute("""SELECT child.predecessor=parent.request_key AND child.deadline=parent.deadline AND child.created_at=parent.created_at-interval '1 microsecond'
               FROM snapshot_v1.queue_job child JOIN snapshot_v1.queue_job parent ON (child.tenant_id,child.subject,child.predecessor)=(parent.tenant_id,parent.subject,parent.request_key)
               WHERE (child.tenant_id,child.subject,child.request_key)=(%s,%s,%s)""",(k.tenant,k.subject,child)).fetchone()==(True,))
        lease=qa.claim(k.tenant,k.subject,child,k.worker_actor,seconds=60)
        check("actual_copy_child_claim",lease is not None and lease.generation==1)
        ckey=ExecutionKey(k.tenant,k.subject,child,k.worker_actor,lease.generation)
        check("actual_copy_child_exact_private_store",store.put(ckey,draft.digest,draft.content))
        check("actual_deterministic_child_finish",qa.finish(k.tenant,k.subject,child,k.worker_actor,lease.generation,draft.digest))
        aa=ArtifactAuthority(factory("artifact_writer"),factory("artifact_evidence_writer"),factory("artifact_reviewer"),factory("artifact_reader"),expected_database=dag.DB)
        cj=ArtifactJob(k.subject,child,lease.generation)
        actor=ArtifactActor(k.tenant,k.worker_actor,"A06",True);rv=ArtifactActor(k.tenant,"fixture-independent-A15","A15",True)
        tester=ArtifactActor(k.tenant,"fixture-test-proof","EVIDENCE",True)
        rid="copy-"+draft.digest
        check("actual_materialized_copy_receipt",aa.record_draft(actor,cj,rid,"A06_fact_checked_copy",draft.digest)=="registered")
        x=aa.read(rv,cj,rid,review_target=True)
        check("actual_A15_materialized_copy_target",x is not None and x.digest==draft.digest)
        check("copy_child_no_review_no_accept",not qa.accept(k.tenant,k.subject,child,rv.actor_id,draft.digest))
        fd=os.open(store._name(ckey,draft.digest),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=store._dir)
        try:actual=os.read(fd,65537)
        finally:os.close(fd)
        # Independent process compares all exact approved fixture localized text
        # (pre-existing fixture, not model claim) and source plan digest lineage.
        program="""import hashlib,json,sys
x=json.loads(sys.stdin.buffer.read(65537));b=bytes.fromhex(x['copy_hex']);d=json.loads(b)
assert hashlib.sha256(b).hexdigest()==x['digest'] and d['status']=='REVIEW_PENDING'
assert d['audience']=='adult_guardians' and d['brand_slogan']=='PLAY, ENJOY & LEARN'
assert [(v['locale'],v['headline'],v['body'],v['cta']) for v in d['variants']]==[(l,t[0],[t[1]],t[2]) for l,t in x['expected']]
assert len(x['plan'])==64 and len(x['plan_review'])==64
sys.stdout.write(hashlib.sha256((x['plan']+x['plan_review']+x['digest']).encode()+b).hexdigest())
"""
        packet=_json({"copy_hex":actual.hex(),"digest":draft.digest,"plan":proof.plan_digest,
                      "plan_review":proof.plan_review_digest,"expected":[(l,WORDS[l]) for l in _LOCALES]})
        td=subprocess.run([sys.executable,"-c",program],input=packet,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=4).stdout.decode()
        tid="test-"+td
        check("copy_child_independent_exact_lineage_test",aa.record_verified_test(tester,cj,tid,td,x,verified_test=True)=="registered")
        e=aa.read(rv,cj,tid)
        verdict_bytes=(proof.plan_digest+proof.plan_review_digest+draft.digest+td).encode()
        vd=h(verdict_bytes)
        check("copy_child_independent_A15_PASS",aa.record_independent_review(rv,cj,"verdict-"+vd,vd,x,e,"PASS",independently_verified=True)=="registered")
        check("actual_copy_child_accepted",qa.accept(k.tenant,k.subject,child,rv.actor_id,draft.digest))
        with ad() as c:
            check("parent_plan_immutable_and_copy_child_distinct",c.execute("""SELECT p.state,p.draft_sha256,q.state,q.draft_sha256,q.predecessor
                FROM snapshot_v1.queue_job p JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.predecessor)=(p.tenant_id,p.subject,p.request_key)
                WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(k.tenant,k.subject,child)).fetchone()==("ACCEPTED",proof.plan_digest,"ACCEPTED",draft.digest,k.job_id))
            check("copy_child_no_provider_attempt",c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s",(child,)).fetchone()==(0,))
        check("parent_review_still_exact",current()==proof)
        # Separate mapped A03 gate must not admit the old reference plan.
        check("mapped_A03_without_exact_source_binding_denied",qa.claim(k.tenant,k.subject,f["jobs"]["A03"],"fixture-producer-A03",seconds=60) is None)
        pre["parent"]=k;pre["parent_current"]=current
        pre["copy"]={"copy_id":rid,"copy_bytes":actual,"verdict_id":"verdict-"+vd,"verdict_bytes":verdict_bytes,"producer":k.worker_actor,"reviewer":rv.actor_id}
    case.main(selected_roles={"A06","A03"},after_accepted=accepted,before_roles=enroll,same_run_copy=lambda:pre["copy"])
    print("A06_ACTUAL_PLAN_COPY_RESULT "+str(len(CHECKS))+" unique checks PASS; materialized_child=true A03_same_run_accepted=true external=0 paid=0 actual_customer=false",flush=True)

if __name__=="__main__":
    real=socket.getaddrinfo
    def local_only(host,*args,**kwargs):
        if host!="127.0.0.1":raise AssertionError("non-loopback network forbidden")
        return real(host,*args,**kwargs)
    with patch("socket.getaddrinfo",side_effect=local_only):main()
