"""Canonical A01 output finish, independent evidence/PASS and accepted derived artifact."""
from tempfile import TemporaryDirectory
from hashlib import sha256
import json
from cryptography import x509
from internal.skills.role_execution import AttemptBinding,AuditEvent,Completion,State
from internal.skills.role_attempts import AttemptUnavailable
from internal.runtime.a01_promotion import A01Promotion
from internal.runtime.a01_public_derived import A01PublicProjector,A01ReviewSourceReader,verify_public_content,exact_review_pass_digest
from internal.runtime.worker_authority import PrivateDraftStore
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
from internal.queue.postgres import PostgresQueue

def run(panel,a,req,repo,plan,attempt,response,connect,reviewer_id,tester_id,check):
    key=a.key;t,s,j=key.tenant,key.subject,key.job_id
    def factory(role):return lambda:connect(panel,role)
    bind=AttemptBinding(a,req.request_sha256);u=response.usage;e=response.evidence
    forged=b'{"forged":"not-provider-normalized"}';forged_sha=sha256(forged).hexdigest()
    check("signed_accept_forged_precommit_audit",repo.audit(AuditEvent("PRECOMMIT","REVIEW_PENDING",req.request_sha256,forged_sha)))
    try:bad=repo.finish(attempt,bind,Completion(State.REVIEW_PENDING,req.request_sha256,forged_sha,forged,e.reply_sha256,u))
    except AttemptUnavailable:bad=None
    check("signed_accept_forged_output_refused",bad,None)
    check("signed_accept_forged_no_mutation",panel.admin("SELECT state,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)),[("PRESEND",None,None,None,None,None)])
    digest=response.normalized_sha256;raw_output=response.normalized
    check("signed_accept_exact_precommit",repo.audit(AuditEvent("PRECOMMIT","REVIEW_PENDING",req.request_sha256,digest)))
    approved=Completion(State.REVIEW_PENDING,req.request_sha256,digest,raw_output,e.reply_sha256,u)
    check("signed_accept_actual_canonical_finish",repo.finish(attempt,bind,approved),State.REVIEW_PENDING)
    check("signed_accept_exact_review_pending_usage",panel.admin("SELECT state,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)),[("REVIEW_PENDING",digest,e.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)])
    check("signed_accept_duplicate_finish_refused",repo.finish(attempt,bind,approved),None)
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            promoter=A01Promotion(factory("a01_promotion_writer"),expected_database="smarton",private_store=store,authority_current=plan.both_current)
            check("signed_accept_missing_private_bytes_refused",promoter.promote(key,digest),False)
            check("signed_accept_exact_private_draft",store.put(key,digest,raw_output))
            check("signed_accept_actual_promotion",promoter.promote(key,digest))
            check("signed_accept_replay_promotion_refused",promoter.promote(key,digest),False)
            check("signed_accept_exact_queue_review_pending",panel.admin("SELECT state,generation,producer,draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)),[("REVIEW_PENDING",key.lease_generation,key.worker_actor,digest)])
            def denied():raise AssertionError("unmounted cross-review role")
            evidence_meta=ArtifactAuthority(denied,factory("artifact_evidence_writer"),denied,factory("artifact_reader"),expected_database="smarton")
            review_meta=ArtifactAuthority(denied,denied,factory("artifact_reviewer"),factory("artifact_reader"),expected_database="smarton")
            evidence_sources=A01ReviewSourceReader(factory("a01_review_source_reader"),expected_database="smarton")
            review_sources=A01ReviewSourceReader(factory("a01_review_source_reader"),expected_database="smarton")
            projector=A01PublicProjector(factory("a01_derived_projector"),expected_database="smarton")
            print(json.dumps({"actual_signed_A01_review_pending":True,"exact_canonical_finish_and_private_promotion":True,"actual_draft_accepted":False,"external_provider_calls":0}),flush=True)
            # Existing dedicated customer queue-review role, same cert and
            # password, now explicitly allowed on the scratch host HBA.
            with connect(panel,"queue_reviewer") as c:
                cert=x509.load_pem_x509_certificate((panel.pem/"queue_reviewer.crt").read_bytes())
                identity=c.execute("SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()").fetchone()
                check("signed_accept_queue_reviewer_native_mtls_identity",identity in (("smarton","queue_reviewer","queue_reviewer",True,"CN=queue_reviewer",cert.serial_number),("smarton","queue_reviewer","queue_reviewer",True,"/CN=queue_reviewer",cert.serial_number)))
            queue=PostgresQueue.for_reviewer(factory("queue_reviewer"))
            # No replacement of ready(): inspect only exact canonical path if
            # false, then fail rather than calling accept on unavailable role.
            ready=queue.ready()
            if not ready:
                from internal.queue.postgres import QueueStorageError
                try:
                    with queue._tx("readiness",review=True) as c:
                        print("SIGNED_ACCEPT_QUEUE_READINESS_EXACT_ROLE_TRANSACTION",True,"exact_ready_role",queue._ready_role(c,True),flush=True)
                except QueueStorageError as exc:
                    print("SIGNED_ACCEPT_QUEUE_READINESS_EXACT_ROLE_TRANSACTION",False,"error",str(exc) if str(exc) in ("connection","queue_transaction","review_unavailable","runtime_unavailable") else "other",flush=True)
            check("signed_accept_review_queue_ready",ready)
            check("signed_accept_producer_cannot_review",evidence_sources.read(key,parent_digest=digest,review_actor=key.worker_actor),None)
            independent=verify_public_content(raw_output,digest,evidence_sources.read(key,parent_digest=digest,review_actor=tester_id))
            check("signed_accept_no_projection_before_independent_pass",projector.project(key,raw_output,independent),None)
            target_job=ArtifactJob(s,j,key.lease_generation);a15=ArtifactActor(t,reviewer_id,"A15",True);tester=ArtifactActor(t,tester_id,"EVIDENCE",True)
            target=review_meta.read(a15,target_job,"draft-"+digest,review_target=True)
            check("signed_accept_exact_review_target",target.digest,digest)
            check("signed_accept_actual_independent_evidence",evidence_meta.record_verified_test(tester,target_job,"test-"+independent.proof_sha256,independent.proof_sha256,target,verified_test=True),"registered")
            proof=review_meta.read(a15,target_job,"test-"+independent.proof_sha256)
            check("signed_accept_actual_independent_source_recheck",verify_public_content(raw_output,digest,review_sources.read(key,parent_digest=digest,review_actor=reviewer_id)),independent)
            verdict=exact_review_pass_digest(independent,reviewer_id)
            check("signed_accept_actual_A15_pass",review_meta.record_independent_review(a15,target_job,"review-"+verdict,verdict,target,proof,"PASS",independently_verified=True),"registered")
            check("signed_accept_no_projection_before_queue_accept",projector.project(key,raw_output,independent),None)
            check("signed_accept_actual_queue_accept",queue.accept(t,s,j,reviewer_id,digest))
            derived=projector.project(key,raw_output,independent)
            check("signed_accept_distinct_derived_artifact",derived is not None and derived[0]!="draft-"+digest and derived[1]!=digest)
            check("signed_accept_exact_accepted_queue",panel.admin("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)),[("ACCEPTED",digest)])
            check("signed_accept_exact_derived_lineage",panel.admin("SELECT source_artifact_sha256,review_sha256,proof_sha256 FROM snapshot_v1.a01_public_derived"),[(digest,verdict,independent.proof_sha256)])
        finally:store.close()
