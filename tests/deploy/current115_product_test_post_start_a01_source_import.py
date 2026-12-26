"""Dormant A01 exact source approval/import via existing canonical RPC only.

Pre-existing independent source approval policy must bind both normalized
documents, receipt IDs, job, scope, and expiry; final metadata alone cannot.
This module neither fetches public websites nor creates a scope grant.
"""
from tests.deploy.current115_product_test_post_start_a01 import need,canonical as encode,h,pairs
from internal.skills.role_attempts import _digest
from internal.skills.role_envelope import RoleJob,ArtifactInput
import json
from tests.deploy import current115_product_test_post_start_a01_canonical as canonical
from internal.runtime.a01_public_evidence import PublicSnapshot,WEB,ADS
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
import time

APPROVE="SELECT snapshot_v1.a01_approve_public(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
IMPORT="SELECT snapshot_v1.a01_import_public(%s,%s,%s,%s,%s,%s,%s,%s)"

def _arguments(source,documents,until,now):
    # Pure normalized exact argument comparison; no source policy authority.
    need(type(source) is A01SourcePlan and type(documents) is tuple and len(documents)==2)
    need(type(now) is int and type(until) is int and now<until)
    need(all(type(d) is PublicSnapshot and 0<d.captured_at_utc_epoch<=now for d in documents))
    need({d.kind for d in documents}=={WEB,ADS})
    k=source.key
    need(k.lease_generation==1 and source.scope_generation==1 and source.provider=="openai")
    job=source.job
    need(type(job) is RoleJob and job.tenant==k.tenant and job.actor_id==k.worker_actor and source.job_sha==_digest(job))
    refs=job.inputs
    need(type(refs) is tuple and len(refs)==2 and {r.kind for r in refs}=={WEB,ADS})
    need(all(type(r) is ArtifactInput and r.tenant==k.tenant and r.provenance=='PUBLIC_EVIDENCE' and r.producer_role is None and r.verified is True for r in refs))
    need(len({r.id for r in refs})==len({r.digest for r in refs})==2)
    by_kind={d.kind:d for d in documents};rows=[]
    for ref in source.job.inputs:
        d=by_kind[ref.kind];need(ref.digest==d.digest)
        approve=(k.tenant,k.subject,ref.id,k.job_id,k.worker_actor,k.lease_generation,
            source.scope_id,source.scope_generation,source.job_sha,d.kind,d.digest,until,True)
        ingest=(k.tenant,k.subject,ref.id,d.kind,d.source_url,d.captured_at_utc_epoch,d.observation,d.channel)
        rows.append((approve,ingest))
    return tuple(rows)

def _policy_sha(binding_sha,phase1_commitment,rows):
    return h(encode(dict(purpose="SMARTON_CURRENT115_A01_EXACT_SOURCE_PAIR_V1",
        binding_sha=binding_sha,phase1_commitment=phase1_commitment,
        operations=rows)))

def _match_signed_policy(raw,decision,binding_sha,phase1_commitment,rows):
    # Pure exact commitment comparison, not signature/unused/authority proof.
    need(type(raw) is bytes and 0<len(raw)<=8192 and h(raw)==decision.decision_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(raw==encode(v))
    need(v["source_policy_sha"]==_policy_sha(binding_sha,phase1_commitment,rows))

def _fixed_call(panel,label,args):
    canonical._gate()
    need(label in ("approve","import") and type(args) is tuple)
    role,statement,n={"approve":("a01_source_approver",APPROVE,13),
                      "import":("a01_source_importer",IMPORT,8)}[label]
    need(len(args)==n)
    with panel.tls(role) as c:
        need(c.execute(statement,args).fetchone()==(True,))
        c.commit()

def import_approved(*,panel,binding,phase1,decision,plan,source,documents,signed_raw):
    """One exact source pair, no retry or replacement, no START/provider.

    Future host must independently verify unused exact source-policy approval
    before this fixed function; hard HOLD precedes any reads or mutations.
    """
    canonical._gate()
    need(type(binding) is ProductTestCanonicalBinding and type(source) is A01SourcePlan)
    canonical._plan_matches_phase(binding.digest,phase1,decision,plan)
    canonical._remaining(plan)
    b=binding.record();a=b["actors"];k=source.key
    need((k.tenant,k.subject,k.job_id,k.worker_actor)==(b["tenant"],a["customer_subject"],phase1.a01_job,a["worker_actor"]))
    now=int(time.time());until=plan.requested_until_us//1000000
    rows=_arguments(source,documents,until,now)
    _match_signed_policy(signed_raw,decision,binding.digest,phase1.commitment,rows)
    need(panel.admin("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(k.tenant,k.subject,k.job_id))==[("PLANNED",0)])
    need(panel.admin("""SELECT (SELECT count(*) FROM snapshot_v1.a01_public_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s)),
       (SELECT count(*) FROM snapshot_v1.a01_public_snapshot WHERE (tenant_id,subject)=(%s,%s))""",(k.tenant,k.subject,k.job_id,k.tenant,k.subject))==[(0,0)])
    need(source.ready() is False)
    # Four separately committed RPCs are NOT atomic. Host must retire all role
    # material and discard the scratch on any exception; never retry or repair.
    for approval,ingest in rows:
        canonical._remaining(plan)
        _fixed_call(panel,"approve",approval)
        canonical._remaining(plan)
        _fixed_call(panel,"import",ingest)
    canonical._remaining(plan)
    need(source.ready() is True)
    need(all(source.planned(k,r.id) is not None for r in source.job.inputs))
    return tuple(r.digest for r in source.job.inputs)
