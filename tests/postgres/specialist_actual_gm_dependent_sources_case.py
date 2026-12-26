"""Actual mixed A03/A11 dependency source builder.

Only metadata is prepared ahead of independent source binding. Exact raw GM
and A13 bytes are read later through protected approved FDs after canonical
scope, never through public customer projection or a synthetic parent record.
A03 uses the retained actual A06 copy child and its exact independent verdict.
"""
import os
from dataclasses import replace
from hashlib import sha256
import w07_service_harness as pg
import gm_actual_specialist_parent_custody_case as parent_custody

ROLES=frozenset(("A03","A11"))
def pin(raw):return sha256(raw).hexdigest()

def _guard(role,worker,ctx):
    if (os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")!="yes"
       or os.getenv("SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY")!="yes"
       or (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)!=("127.0.0.1",55432,"smarton_ci","smarton_w07_service")
       or role not in ROLES or worker!="fixture-actual-specialist-"+role
       or ctx["jobs"].get(role)!="sp1-"+ctx["parent"]+"-"+role):
        raise ValueError("actual guarded dependent specialist fixture only")

def _desc(kind,rid,digest,role,producer,reviewer=None,target=None):
    return dict(kind=kind,id=rid,digest=digest,provenance="INDEPENDENT_VERDICT" if reviewer is not None else "AGENT_ARTIFACT",
                producer_role=role,producer_actor=producer,reviewer_actor=reviewer,target_sha=target,
                verdict="PASS" if reviewer is not None else None,source_ref=None,receipt_id=rid)

def _copy(ctx):
    t,s=ctx["tenant"],ctx["subject"];root=ctx["jobs"]["A06"];child="copy1-"+root
    copy=ctx["wire_pins"]["copy_pre"]["copy"]
    raw=copy["copy_bytes"];verdict=copy["verdict_bytes"]
    if type(raw) is not bytes or type(verdict) is not bytes or not (0<len(raw)<=65536 and 0<len(verdict)<=65536):
        raise ValueError("actual protected copy bytes unavailable")
    cd,vd=pin(raw),pin(verdict)
    # Assert the exact same-run, independently accepted child and its original
    # accepted reference plan; the current source gate rechecks this too.
    with ctx["admin"]() as c:
        actual=c.execute("""SELECT q.state,q.draft_sha256,q.producer,q.reviewer,q.predecessor,
                 p.state,p.draft_sha256,q.deadline=p.deadline
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.queue_job p
          ON (q.tenant_id,q.subject,q.predecessor)=(p.tenant_id,p.subject,p.request_key)
          WHERE (q.tenant_id,q.subject,q.request_key)=(%s,%s,%s)""",(t,s,child)).fetchone()
        if (actual is None or actual[:6]!=("ACCEPTED",cd,copy["producer"],copy["reviewer"],root,"ACCEPTED")
                or actual[6]==cd or actual[7] is not True):
            raise ValueError("actual copy parent/child lineage")
        receipts=c.execute("""SELECT count(*) FROM snapshot_v1.artifact_receipt a
          JOIN snapshot_v1.artifact_receipt v ON (a.tenant_id,a.job_subject,a.job_key,a.generation,a.receipt_id,a.digest,a.actor_id)
            =(v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer)
          JOIN snapshot_v1.artifact_receipt e ON (v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
            =(e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)
          WHERE (a.tenant_id,a.job_subject,a.job_key,a.receipt_id,a.digest,a.actor_id)=(%s,%s,%s,%s,%s,%s)
          AND a.kind='A06_fact_checked_copy' AND a.actor_role='A06' AND a.provenance='AGENT_ARTIFACT'
          AND (v.receipt_id,v.digest,v.actor_id,v.actor_role,v.kind,v.provenance,v.verdict)=(%s,%s,%s,'A15','A15_exact_artifact_verdict','INDEPENDENT_VERDICT','PASS')
          AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE'
          AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id)
          AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id""",
          (t,s,child,copy["copy_id"],cd,copy["producer"],copy["verdict_id"],vd,copy["reviewer"])).fetchone()
        if receipts!=(1,):raise ValueError("actual copy exact A15 proof")
    descriptors=(_desc("A06_fact_checked_copy",copy["copy_id"],cd,"A06",copy["producer"]),
                 _desc("A15_exact_artifact_verdict",copy["verdict_id"],vd,"A15",copy["producer"],copy["reviewer"],cd))
    return descriptors,{copy["copy_id"]:raw,copy["verdict_id"]:verdict}

def build(ctx,role,worker,contract,policy):
    """Prepare actual role refs + binding rows; hydrate(key) after canonical claim.

    Output is fixture-local trusted state only. No provider, raw logging,
    new owner permission, fake accepted record or external data access.
    """
    _guard(role,worker,ctx)
    if contract.role!=role or policy.contract!=contract:raise ValueError("exact specialist contract")
    t,s=ctx["tenant"],ctx["subject"]
    parent=parent_custody.candidates(role)
    expected_parent={"GM_strategy_brief"} if role=="A03" else {"GM_strategy","A13_budget_evidence","A15_exact_artifact_verdict"}
    if len(parent)!=len(expected_parent) or {d["kind"] for d in parent}!=expected_parent:
        raise ValueError("exact protected parent descriptors")
    descriptors=list(parent);contents={}
    if role=="A03":
        actual,copy_bytes=_copy(ctx);descriptors.extend(actual);contents.update(copy_bytes)
    source_by_kind={d["kind"]:d for d in descriptors}
    if len(source_by_kind)!=len(descriptors):raise ValueError("duplicate source kind")
    inputs=[];rows=[]
    for item in policy.job.inputs:
        if item.kind=="owner_approved_cap_if_any":continue # no paid acquisition permission
        d=source_by_kind.get(item.kind)
        if d is not None:
            if (item.provenance,item.producer_role)!=(d["provenance"],d["producer_role"]):
                raise ValueError("exact role provenance")
            item=replace(item,tenant=t,id=d["id"],digest=d["digest"],producer_id=d["producer_actor"],
                         reviewer_id=d["reviewer_actor"],target_sha256=d["target_sha"],verdict=d["verdict"])
            inputs.append(item);rows.append(dict(d));continue
        # Only approved synthetic aggregate input in the A11 fixture. No
        # impersonation of a real Apple Ads account or ad-spending authority.
        if role!="A11" or item.kind!="authorized_apple_ads_aggregate" or item.producer_role is not None:
            raise ValueError("unexpected dependent specialist input")
        item=replace(item,tenant=t);raw=item.kind.encode();source_ref="fixture-actual-A11-"+item.kind
        if pin(raw)!=item.digest:raise ValueError("fixture aggregate digest")
        with ctx["admin"]() as c:
            c.execute("INSERT INTO snapshot_v1.source VALUES(%s,%s,'verified')",(t,source_ref))
            c.execute("INSERT INTO snapshot_v1.read_grant VALUES(%s,%s,%s,ARRAY['snapshot:read'],true,floor(extract(epoch FROM clock_timestamp()+interval '10 minutes'))::bigint)",(t,s,source_ref))
        inputs.append(item);contents[item.id]=raw
        rows.append(dict(kind=item.kind,id=item.id,digest=item.digest,provenance=item.provenance,producer_role=None,producer_actor=None,
                         reviewer_actor=None,target_sha=None,verdict=None,source_ref=source_ref,receipt_id=None))
    if {i.kind for i in inputs if i.kind in source_by_kind}!=set(source_by_kind):
        raise ValueError("all exact protected sources required")
    def hydrate(key):
        if (key.tenant,key.subject,key.job_id,key.worker_actor,key.lease_generation)!=(t,s,ctx["jobs"][role],worker,1):
            raise ValueError("exact current claim required")
        with parent_custody.approved_fds(ctx["admin"],ctx["db"],key,role) as fds:
            if set(fds)!={d["id"] for d in parent}:raise ValueError("exact approved source FDs")
            for d in parent:
                raw=os.pread(fds[d["id"]],65537,0)
                if not 0<len(raw)<=65536 or pin(raw)!=d["digest"]:
                    raise ValueError("independent protected source checksum")
                contents[d["id"]]=raw
        if set(contents)!={i.id for i in inputs}:raise ValueError("complete protected source custody")
        if any(pin(contents[i.id])!=i.digest for i in inputs):raise ValueError("exact bound content")
        return dict(contents)
    return tuple(inputs),rows,hydrate
