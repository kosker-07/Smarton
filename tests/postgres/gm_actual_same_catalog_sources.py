"""Dormant same-catalog GM source projection for the actual managed upstream fixture.

No source rows are inserted and no synthetic artifact/profile is generated here.
Call only after actual A14 ACCEPTED and after independent canonical GM bundle /
profile enrollment. The protected custody callback has already captured each
actual accepted output. Missing sources, malformed identities, absent snapshots,
wrong bytes or profile/bundle drift stop before enrollment. No send or grant.
"""
from hashlib import sha256
from pathlib import Path
import os
from psycopg.types.json import Jsonb
import w07_service_harness as pg
import openai_actual_upstream_custody_case as custody

KINDS={'A01':'A01_competitor_profile','A02':'A02_market_matrix',
       'A13':'A13_attribution_evidence','A14':'A14_performance_report'}
def project(admin,t,s,root):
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
        name=store._name(k,digest);data=(Path(store.path)/name).read_bytes()
        if sha256(data).hexdigest()!=digest:return None
        rows.append([KINDS[role],'draft-'+digest,digest,j,g,producer]);raw[KINDS[role]]=data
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
    assert len(rows)==len(raw)==6
    return rows,source,store,raw
