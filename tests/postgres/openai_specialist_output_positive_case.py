"""Composable positive test of exact real canonical specialist output.

Only callable after the independently scoped synthetic-local-TLS broker has
committed actual canonical observation and usage receipt. Never seed or
invent dispatch, observation, finish, promotion, or accepted artifact here.
"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import json,os,subprocess,sys,tempfile
from psycopg import sql
import customer_strategy_specialist_dag_case as dag
from openai_specialist_output_dormant_case import install
from internal.runtime.specialist_output_promotion import SpecialistResponseReviewer,SpecialistDraftPromoter,KINDS,ObservedSpecialistResponse
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import Completion,State,AttemptBinding,AuditEvent
from internal.artifacts.postgres import ArtifactActor,ArtifactJob,ArtifactAuthority
from internal.queue.postgres import PostgresQueue

def check(name,ok):
    if not ok:raise AssertionError(name)
    print("PASS "+name,flush=True)

def h(raw):return sha256(raw).hexdigest()

def prepare_output_fixture(f):
    """Install only once before the new protected broker source activates."""
    pins=install(f)
    with f["admin"]() as c:
        c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO artifact_reader").format(sql.Identifier(dag.DB)))
    return pins

def enroll_output_fixture(f,authority):
    """Independent fixture offline reviewer binding for an actual claimed job."""
    k=authority.key
    with f["connect"]("snapshot_owner") as c:
        c.execute("SELECT set_config('smarton.specialist_output_tenant',%s,true),set_config('smarton.specialist_output_subject',%s,true),set_config('smarton.specialist_output_job',%s,true)",(k.tenant,k.subject,k.job_id))
        c.execute("""INSERT INTO snapshot_v1.specialist_output_binding(tenant_id,subject,job_id,lease_generation,worker_actor,reviewer_actor,expires_at)
         VALUES(%s,%s,%s,%s,%s,'fixture-test-proof',to_timestamp(%s))""",
         (k.tenant,k.subject,k.job_id,k.lease_generation,k.worker_actor,min(authority.lease_until,authority.grant_expires_at,authority.reservation_expires_at)))

def independently_verify_private_fixture_bytes(raw, role, digest):
    """Separate subprocess exact-byte evidence (test fixture, no provider data)."""
    # Raw bytes stay on a private stdin pipe, not in argv, stdout or logs.
    program="""import hashlib,json,sys
b=sys.stdin.buffer.read(65537)
if len(b)>65536 or hashlib.sha256(b).hexdigest()!=sys.argv[2]: raise SystemExit(2)
d=json.loads(b)
if not (d.get('role')==sys.argv[1] and d.get('status')=='DRAFT' and d.get('execution_authorized') is False and isinstance(d.get('artifact'),dict) and d['artifact'].get('kind')==sys.argv[3]): raise SystemExit(3)
sys.stdout.write(hashlib.sha256(b'fixture-exact-independent-test-v1:'+b).hexdigest())
"""
    r=subprocess.run([sys.executable,"-c",program,role,digest,KINDS[role]],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=4)
    return r.stdout.decode("ascii")

def run_observed_output_fixture(f,pins,*,authority,manifest,content,evidence,raw,observed,repository,claim,after_accepted=None):
    """Actual review→finish→private storage→receipt→independent A15 accept.

    The caller is the protected broker fixture and must already have committed
    one exact canonical provider observation and usage receipt. No fake rows.
    """
    assert os.getenv("SMARTON_SPECIALIST_OUTPUT_DISPOSABLE_ONLY")=="yes"
    assert type(observed) is ObservedSpecialistResponse
    r=authority.role;k=authority.key;ev=observed.evidence;n=observed.normalized_sha256
    cn=f["connect"];ad=f["admin"];factory=lambda role:lambda:cn(role)
    with ad() as c:
        check(r+"_actual_prior_canonical_observation_usage",c.execute("""SELECT
          EXISTS(SELECT 1 FROM snapshot_v1.specialist_broker_observation x WHERE
           (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.request_sha256,x.payload_sha256,x.response_sha256,x.normalized_sha256)=(%s,%s,%s,%s,%s,%s,%s,%s)),
          EXISTS(SELECT 1 FROM snapshot_v1.production_usage_receipt x WHERE
           (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.response_sha256,x.reply_sha256,x.input_tokens,x.output_tokens,x.cost_microusd)=(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s))""",
          (k.tenant,k.subject,k.job_id,k.lease_generation,ev.request_sha256,ev.payload_sha256,ev.response_sha256,n,
           k.tenant,k.subject,k.job_id,ev.request_sha256,ev.payload_sha256,ev.response_sha256,ev.reply_sha256,observed.usage.input_tokens,observed.usage.output_tokens,observed.usage.cost_microusd)).fetchone()==(True,True))
    reviewer=SpecialistResponseReviewer(factory("specialist_response_reviewer"),expected_database=dag.DB,
       body_sha256=pins["specialist_response_reviewer"],reviewer_actor="fixture-test-proof",enabled=True,source_fd_profile=pins.get("source_fd_profile"))
    args=dict(authority=authority,manifest=manifest,content=content,evidence=evidence,audit=lambda _:True,raw=raw,observed=observed)
    check(r+"_forged_normalized_sha_review_denied",reviewer.review(**{**args,"observed":replace(observed,normalized_sha256="0"*64)}) is None)
    proof=reviewer.review(**args)
    check(r+"_actual_independent_response_review",proof is not None and h(proof.normalized)==n)
    check(r+"_independent_review_replay_denied",reviewer.review(**args) is None)
    state=State(observed.state)
    check(r+"_actual_precommit",repository.audit(AuditEvent("PRECOMMIT",state.value,ev.request_sha256,n)))
    finished=repository.finish(claim,AttemptBinding(authority,ev.request_sha256),Completion(state,ev.request_sha256,n,proof.normalized,ev.reply_sha256,observed.usage))
    check(r+"_canonical_finish_exact",finished is state)
    with tempfile.TemporaryDirectory() as path:
        os.chmod(path,0o700);store=PrivateDraftStore(path)
        try:
            promoter=SpecialistDraftPromoter(factory("specialist_draft_promoter"),expected_database=dag.DB,
                      body_sha256=pins["specialist_draft_promoter"],private_store=store,enabled=True)
            if state is State.BLOCKED:
                check(r+"_blocked_never_promotion",not promoter.promote(proof) and os.listdir(path)==[])
                return {"blocked":True,"accepted":False}
            check(r+"_tampered_bytes_no_promotion",not promoter.promote(replace(proof,normalized=proof.normalized+b" ")))
            check(r+"_actual_private_canonical_promotion",promoter.promote(proof))
            check(r+"_exact_private_bytes_retained",store.contains(k,n))
            check(r+"_promotion_replay_denied",not promoter.promote(proof))
            qa=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
            a15="fixture-independent-A15";tester="fixture-test-proof"
            check(r+"_no_A15_no_accept",not qa.accept(k.tenant,k.subject,k.job_id,a15,n))
            aa=ArtifactAuthority(factory("artifact_writer"),factory("artifact_evidence_writer"),factory("artifact_reviewer"),factory("artifact_reader"),expected_database=dag.DB)
            job=ArtifactJob(k.subject,k.job_id,k.lease_generation);actor=ArtifactActor(k.tenant,a15,"A15",True)
            target=aa.read(actor,job,"draft-"+n,review_target=True)
            check(r+"_actual_A15_exact_target",target is not None and target.digest==n and target.producer_id==k.worker_actor)
            # Independently re-read the actual durable private artifact bytes.
            fd=os.open(store._name(k,n),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=store._dir)
            try:actual=os.read(fd,65537)
            finally:os.close(fd)
            check(r+"_exact_bytes_from_private_store",actual==proof.normalized)
            test_digest=independently_verify_private_fixture_bytes(actual,r,n)
            test_actor=ArtifactActor(k.tenant,tester,"EVIDENCE",True);tid="test-"+test_digest
            check(r+"_actual_exact_test_receipt",aa.record_verified_test(test_actor,job,tid,test_digest,target,verified_test=True)=="registered")
            tref=aa.read(test_actor,job,tid)
            check(r+"_actual_exact_test_reference",tref is not None and tref.target_sha256==n)
            review_digest=h(("fixture-independent-A15:"+n+":"+test_digest).encode())
            check(r+"_actual_independent_A15_PASS",aa.record_independent_review(actor,job,"verdict-"+review_digest,review_digest,target,tref,"PASS",independently_verified=True)=="registered")
            check(r+"_wrong_digest_accept_denied",not qa.accept(k.tenant,k.subject,k.job_id,a15,"0"*64))
            check(r+"_canonical_exact_A15_accept",qa.accept(k.tenant,k.subject,k.job_id,a15,n))
            with ad() as c:
                check(r+"_actual_accepted_exact_role_artifact",c.execute("""SELECT q.state,q.draft_sha256,a.kind,a.digest,a.actor_role
                 FROM snapshot_v1.queue_job q JOIN snapshot_v1.artifact_receipt a ON (a.tenant_id,a.job_subject,a.job_key,a.generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
                 WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s) AND a.provenance='AGENT_ARTIFACT'""",(k.tenant,k.subject,k.job_id)).fetchone()==("ACCEPTED",n,KINDS[r],n,r))
            if after_accepted is not None:after_accepted(f,authority,actual,store,target,review_digest)
            return {"blocked":False,"accepted":True,"role":r,"digest":n}
        finally:store.close()
