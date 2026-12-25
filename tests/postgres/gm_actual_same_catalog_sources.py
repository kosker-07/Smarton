"""Dormant same-catalog GM source projection for the actual managed upstream fixture.

No source rows are inserted and no synthetic artifact/profile is generated here.
Call only after actual A14 ACCEPTED and after independent canonical GM bundle /
profile enrollment. The protected custody callback has already captured each
actual accepted output. Missing sources, malformed identities, absent snapshots,
wrong bytes or profile/bundle drift stop before enrollment. No send or grant.
"""
from hashlib import sha256
import os,stat,time
from psycopg.types.json import Jsonb
import w07_service_harness as pg
import openai_actual_upstream_custody_case as custody

KINDS={'A01':'A01_competitor_profile','A02':'A02_market_matrix',
       'A13':'A13_attribution_evidence','A14':'A14_performance_report'}
def accepted_bytes(admin,t,s,root):
    assert os.getenv('GITHUB_ACTIONS')=='true'
    assert os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    with admin() as c:
        accepted=c.execute("""SELECT a.stage,q.request_key,q.generation,q.draft_sha256,q.producer,q.reviewer
          FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job q
          ON (a.tenant_id,a.subject,a.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (a.tenant_id,a.subject,a.request_key)=(%s,%s,%s)
          AND q.state='ACCEPTED' AND a.stage IN ('A01','A02','A13','A14')
          ORDER BY a.stage""",(t,s,root)).fetchall()
        if [x[0] for x in accepted]!=list(KINDS):return None
        if c.execute("""SELECT q.state,q.generation FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job q
          ON (a.tenant_id,a.subject,a.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (a.tenant_id,a.subject,a.request_key,a.stage,a.job_key)=(%s,%s,%s,'GM',%s)""",
          (t,s,root,root)).fetchone()!=('PLANNED',0):return None
    return _read_accepted(admin,t,s,root,accepted)

def _read_accepted(admin,t,s,root,accepted):
    # No partial, missing or counterfeit private fixture input; actual retained
    # protected source bytes are checked by device/inode/digest after commit.
    def exact(n,a,b):
        if a!=b:raise ValueError('protected source custody mismatch:'+n)
    try:store,captured=custody.verify(admin,exact,roles=tuple(KINDS))
    except (AssertionError,ValueError,KeyError):return None
    rows=[];raw={}
    for role,j,g,digest,producer,reviewer in accepted:
        k,d,request,dev,ino=captured[role]
        if (k.tenant,k.subject,k.job_id,k.lease_generation,k.worker_actor,d,request)!=(t,s,j,g,producer,digest,root) or producer==reviewer:return None
        try:
            fd=os.open(store._name(k,digest),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=store._dir)
            try:
                st=os.fstat(fd)
                if (st.st_dev,st.st_ino,st.st_uid,stat.S_IMODE(st.st_mode),st.st_nlink)!=(dev,ino,os.geteuid(),0o600,1) or not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=65536:return None
                data=os.read(fd,65537)
                after=os.fstat(fd)
                if (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns) or len(data)!=st.st_size:return None
            finally:os.close(fd)
        except OSError:return None
        if sha256(data).hexdigest()!=digest:return None
        rows.append([KINDS[role],'draft-'+digest,digest,j,g,producer]);raw[KINDS[role]]=data
    return rows,store,raw

def _response_phase(admin,t,s,root,key,lease,scope):
    from internal.skills.role_execution import ExecutionKey
    if type(key) is not ExecutionKey or (key.tenant,key.subject,key.job_id,key.lease_generation)!=(t,s,root,1) or type(lease) is not int or lease<=time.time() or type(scope) is not str or len(scope)!=64:return False
    with admin() as c:
        row=c.execute("""SELECT q.state,q.generation,q.lease_owner,floor(extract(epoch FROM q.lease_until))::bigint,o.claimed,o.lease_until,
          a.state,a.attempt_id,i.attempt_id,a.request_sha256,i.request_sha,d.request_sha256,d.payload_sha256,v.payload_sha,
          i.dispatch_sha=encode(sha256(convert_to((to_jsonb(d)-'dispatched_at')::text,'UTF8')),'hex'),w.backend_pid=i.backend_pid,w.source_xid<>i.source_xid,v.expiry
          FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job q ON (x.tenant_id,x.subject,x.job_key)=(q.tenant_id,q.subject,q.request_key)
          JOIN gm_openai_commitment_v1.commitment v ON (v.tenant,v.subject,v.job,v.generation,v.scope_sha)=(q.tenant_id,q.subject,q.request_key,q.generation,%s)
          JOIN gm_openai_claim_only_v1.opened o ON (o.scope_sha,o.tenant,o.subject,o.job,o.generation)=(v.scope_sha,v.tenant,v.subject,v.job,v.generation)
          JOIN gm_openai_actual_launch_v1.issued i ON i.scope_sha=v.scope_sha JOIN gm_openai_actual_launch_v1.wire_started w ON w.scope_sha=v.scope_sha
          JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(v.tenant,v.subject,v.job,v.generation)
          JOIN snapshot_v1.production_dispatch d ON (d.tenant_id,d.subject,d.job_id)=(v.tenant,v.subject,v.job)
          WHERE (x.tenant_id,x.subject,x.request_key,x.stage,x.job_key)=(%s,%s,%s,'GM',%s) AND d.provider='openai'""",(scope,t,s,root,root)).fetchone()
        if row is None:return False
        phase,g,worker,until,claimed,claim_until,state,aid,issued_aid,req,ireq,dreq,payload,cpayload,dispatch_exact,backend_exact,wire_tx,expiry=row
        return (phase,g,worker,until,claimed,claim_until,state,aid,req,dreq,payload,dispatch_exact,backend_exact,wire_tx,expiry)==('RUNNING',1,key.worker_actor,lease,True,lease,'PRESEND',issued_aid,ireq,ireq,cpayload,True,True,True,lease) and lease>time.time()

def accepted_bytes_for_response(admin,t,s,root,key,lease,scope):
    """Separate exact actual RUNNING/PRESEND reread, never preclaim enrollment."""
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    if not _response_phase(admin,t,s,root,key,lease,scope):return None
    with admin() as c:
        accepted=c.execute("""SELECT a.stage,q.request_key,q.generation,q.draft_sha256,q.producer,q.reviewer
          FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job q ON (a.tenant_id,a.subject,a.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (a.tenant_id,a.subject,a.request_key)=(%s,%s,%s) AND q.state='ACCEPTED' AND a.stage IN ('A01','A02','A13','A14') ORDER BY a.stage""",(t,s,root)).fetchall()
        if [x[0] for x in accepted]!=list(KINDS):return None
    return _read_accepted(admin,t,s,root,accepted)

def project(admin,t,s,root):
    return _project_from_bytes(admin,t,s,root,accepted_bytes(admin,t,s,root))

def project_for_response(admin,t,s,root,key,lease,scope):
    out=_project_from_bytes(admin,t,s,root,accepted_bytes_for_response(admin,t,s,root,key,lease,scope))
    if out is None or not _response_phase(admin,t,s,root,key,lease,scope):return None
    with admin() as c:
        exact=c.execute("SELECT source_tuple_sha FROM gm_openai_commitment_v1.commitment WHERE (scope_sha,tenant,subject,job,generation,expiry)=(%s,%s,%s,%s,1,%s)",(scope,t,s,root,lease)).fetchone()
        if exact!=(out[1],):return None
    return out

def _final_phase(admin,t,s,root,key,parent,scope):
    from internal.skills.role_execution import ExecutionKey
    if type(key) is not ExecutionKey or (key.tenant,key.subject,key.job_id,key.lease_generation)!=(t,s,root,1) or type(parent) is not str or len(parent)!=64:return False
    with admin() as c:
        row=c.execute("""SELECT q.state,q.generation,q.producer,q.draft_sha256,a.state,a.output_sha256,p.digest,p.source_tuple,
         (SELECT count(*) FROM snapshot_v1.gm_output_source x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.artifact_receipt_id,x.source_tuple_sha256,x.seal_sha256)=(p.tenant,p.subject,p.job,p.generation,'draft-'||p.digest,p.source_tuple,p.seal)),
         (SELECT count(*) FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.job_subject,x.job_key,x.generation,x.receipt_id,x.digest,x.actor_id,x.kind,x.provenance)=(p.tenant,p.subject,p.job,p.generation,'draft-'||p.digest,p.digest,p.worker,'GM_strategy','AGENT_ARTIFACT'))
         FROM gm_openai_actual_promotion_v1.promoted p JOIN snapshot_v1.queue_job q ON (p.tenant,p.subject,p.job,p.generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
         JOIN snapshot_v1.role_attempt a ON (p.tenant,p.subject,p.job,p.generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
         WHERE (p.scope_sha,p.tenant,p.subject,p.job,p.generation)=(%s,%s,%s,%s,1)""",(scope,t,s,root)).fetchone()
        return row is not None and row[:7]==('REVIEW_PENDING',1,key.worker_actor,parent,'REVIEW_PENDING',parent,parent) and row[8:]==(6,1)

def project_for_final_review(admin,t,s,root,key,parent,scope):
    """Separate immutable promoted draft review; not an execution lease."""
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    if not _final_phase(admin,t,s,root,key,parent,scope):return None
    with admin() as c:
        accepted=c.execute("""SELECT a.stage,q.request_key,q.generation,q.draft_sha256,q.producer,q.reviewer
          FROM snapshot_v1.customer_strategy_run_job a JOIN snapshot_v1.queue_job q ON (a.tenant_id,a.subject,a.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (a.tenant_id,a.subject,a.request_key)=(%s,%s,%s) AND q.state='ACCEPTED' AND a.stage IN ('A01','A02','A13','A14') ORDER BY a.stage""",(t,s,root)).fetchall()
        if [x[0] for x in accepted]!=list(KINDS):return None
    out=_project_from_bytes(admin,t,s,root,_read_accepted(admin,t,s,root,accepted))
    if out is None or not _final_phase(admin,t,s,root,key,parent,scope):return None
    with admin() as c:
        actual=c.execute("SELECT source_kind,source_id,source_sha256 FROM snapshot_v1.gm_output_source WHERE (tenant_id,subject,job_id,generation,source_tuple_sha256)=(%s,%s,%s,1,%s) ORDER BY source_kind COLLATE \"C\"",(t,s,root,out[1])).fetchall()
        if actual!=[tuple(x[:3]) for x in out[0]]:return None
    return out

def _project_from_bytes(admin,t,s,root,out):
    if out is None:return None
    rows,store,raw=out
    with admin() as c:
        # Root run must be bound to the actual canonical GM bundle with exactly
        # the same 4 accepted receipt identities (not a parallel historical run).
        handoffs=c.execute("""SELECT h.kind,h.receipt_id,h.output_sha256,h.source_job,h.source_generation,r.actor_id
          FROM snapshot_v1.gm_evidence_handoff h JOIN snapshot_v1.artifact_receipt r
          ON (h.tenant_id,h.subject,h.source_job,h.source_generation,h.receipt_id,h.output_sha256)=(r.tenant_id,r.job_subject,r.job_key,r.generation,r.receipt_id,r.digest)
          WHERE (h.tenant_id,h.subject,h.job_id)=(%s,%s,%s) ORDER BY h.kind COLLATE "C" """,(t,s,root)).fetchall()
        if [list(x) for x in handoffs]!=rows:return None
        profiles=c.execute("""SELECT b.brand_version,b.brand_sha256,b.goal_version,b.goal_sha256,
          convert_to(br.payload::text,'UTF8'),convert_to(go.payload::text,'UTF8'),
          convert_to(jsonb_build_object('goals',go.payload,'currency','USD','owner_cap_minor',b.owner_cap_minor,'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',o.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),'goal_version',b.goal_version)::text,'UTF8')
          FROM snapshot_v1.gm_evidence_bundle b
          JOIN profile_v1.profile br ON (br.tenant_id,br.kind,br.version)=(b.tenant_id,'brand',b.brand_version)
          JOIN profile_v1.profile go ON (go.tenant_id,go.kind,go.version)=(b.tenant_id,'goal',b.goal_version)
          JOIN snapshot_v1.owner_monthly_spend_policy o ON o.period_start=b.period_start
          WHERE (b.tenant_id,b.subject,b.job_id)=(%s,%s,%s) AND b.active AND b.model_input_authorized""",(t,s,root)).fetchone()
        if profiles is None:return None
        bv,bd,gv,gd,br,go,gc=profiles
        br,go,gc=bytes(br),bytes(go),bytes(gc)
        if sha256(br).hexdigest()!=bd or sha256(go).hexdigest()!=gd:return None
        combined=sha256(gc).hexdigest()
        rows.extend([['approved_goals_caps','goals-v'+str(gv)+'-'+combined,combined,None,None,None],
                     ['versioned_brand_facts','brand-v'+str(bv)+'-'+bd,bd,None,None,None]])
        raw.update(versioned_brand_facts=br,approved_goals_caps=gc)
        rows.sort(key=lambda x:x[0])
        source=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb([r[:3] for r in rows]),)).fetchone()[0]
    if len(rows)!=6 or len(raw)!=6:return None
    return rows,source,store,raw

def enrollment_candidate(admin,t,s,root,authority,planned):
    """Offline candidate metadata only; no INSERT, decision, hold or claim.

    The caller must already have independently established the canonical
    PLANNED GM proof and constructed the exact reviewed authority. The actual
    four accepted bytes and both genuine profile snapshots must already be
    present; no stand-in fixture artifact or lease extension is possible.
    No output is a permit. Continue only through reviewed independent
    enrollment, current source proofs, custody approvals, late owner
    refinement, and the later raw/materialization/hold/claim boundaries.
    """
    from internal.skills.role_attempts import _digest
    from internal.skills.role_execution import Authority
    from internal.runtime.gm_preclaim import GMScopedProof
    out=project(admin,t,s,root)
    if out is None:return None
    rows,source,store,raw=out
    if type(authority) is not Authority:return None
    k=authority.key
    if (k.tenant,k.subject,k.job_id,authority.role,authority.provider,authority.route)!=(t,s,root,'GM','openai','gpt-primary') or k.lease_generation!=1:return None
    if type(planned) is not GMScopedProof or (planned.key,planned.scope_grant_id,planned.phase,planned.source_tuple_sha256)!=(k,authority.scope_grant_id,'PLANNED',source):return None
    inputs=sorted(authority.role_job.inputs,key=lambda x:x.kind)
    if [(x.kind,x.id,x.digest,x.producer_id) for x in inputs]!=[(x[0],x[1],x[2],x[5]) for x in rows]:return None
    role_rows={x[0]:x for x in rows}
    a01,a02,a13,a14=[role_rows[KINDS[x]] for x in KINDS]
    now=int(time.time())
    # The caller's original lease cannot be shortened, replaced or extended
    # to overcome expiring source, run, seal, key or reservation boundaries.
    lease=authority.lease_until
    if type(lease) is not int or lease<=now:return None
    with admin() as c:
        m=c.execute("""SELECT m.envelope->'GM',floor(extract(epoch FROM m.expires_at))::bigint,
          encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',m.tenant_id,m.subject,m.request_key,'GM')::text,'UTF8')),'hex'),
          floor(extract(epoch FROM q.deadline))::bigint,floor(extract(epoch FROM r.deadline))::bigint
          FROM snapshot_v1.customer_strategy_manifest m
          JOIN snapshot_v1.customer_strategy_run r USING(tenant_id,subject,request_key)
          JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(m.tenant_id,m.subject,m.request_key)
          WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) AND q.state='PLANNED' AND q.generation=0
          AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(m.tenant_id,m.subject,m.request_key))
          AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(m.tenant_id,m.subject,m.request_key))""",(t,s,root)).fetchone()
        if m is None:return None
        desc,manifest_until,marker,queue_until,run_until=m
        if (desc.get('provider'),desc.get('model'),desc.get('source_version_sha'),desc.get('purpose'))!=('openai',authority.model,marker,'strategy-draft:GM') or not 0<authority.reserved_microusd<=desc['cap_micro']:return None
        bounds=c.execute("""SELECT
          (SELECT min(floor(extract(epoch FROM deadline))::bigint) FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=ANY(%s::text[])),
          (SELECT min(consent_until) FROM snapshot_v1.a01_public_approval WHERE (tenant_id,subject,job_id,generation)=(%s,%s,%s,%s)),
          (SELECT min(consent_until) FROM snapshot_v1.a02_source_approval WHERE (tenant_id,subject,job_id,generation)=(%s,%s,%s,%s)),
          (SELECT min(consent_until) FROM snapshot_v1.a13_provider_consent WHERE (tenant_id,subject,job_id,generation)=(%s,%s,%s,%s)),
          (SELECT min(consent_until) FROM snapshot_v1.a14_history_approval WHERE (tenant_id,subject,job_id,generation)=(%s,%s,%s,%s)),
          (SELECT min(expires_epoch) FROM snapshot_v1.a01_public_derived_consent WHERE (tenant_id,subject,target_job,target_generation)=(%s,%s,%s,%s)),
          (SELECT min(floor(extract(epoch FROM expires_at))::bigint) FROM snapshot_v1.a14_aggregate_handoff WHERE (tenant_id,subject,target_job)=(%s,%s,%s))""",
          (t,s,[a01[3],a02[3],a13[3],a14[3]],t,s,a01[3],a01[4],t,s,a02[3],a02[4],t,s,a13[3],a13[4],t,s,a14[3],a14[4],t,s,a02[3],a02[4],t,s,a14[3])).fetchone()
        all_bounds=(planned.expires_at,manifest_until,queue_until,run_until,authority.grant_expires_at,authority.reservation_expires_at,*bounds)
        if any(type(x) is not int or x<lease for x in all_bounds):return None
    effective=dict(desc);effective['source_version_sha']=source
    # Exact original lease is used verbatim. The independent owner may only
    # refine source_version_sha; cap/config/model/key/purpose remain unchanged.
    return dict(tenant=t,subject=s,job=root,worker=k.worker_actor,generation=k.lease_generation,
                scope=authority.scope_grant_id,provider=authority.provider,model=authority.model,
                seal=planned.seal_sha256,source_tuple=source,authority_sha=_digest(authority),
                expiry=lease,sources=rows,gm_descriptor=effective,
                source_access_authorized=False,storage_read_authorized=False,execution_authorized=False)
