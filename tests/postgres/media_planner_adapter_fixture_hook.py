"""CI-only compatibility hook: stop actual mixed media fixture before any media launch."""
from pathlib import Path
from hashlib import sha1

def patch():
    p=Path(__file__).with_name("customer_strategy_media_execution_case.py")
    raw=p.read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()=="54a0b212152be2944b109391d12480e25e1099c4"
    s=raw.decode()
    mark='    check("owner_media_opt_in",call(base.ROLE_OWNER,"SELECT snapshot_v1.approve_customer_strategy_media(%s,%s,%s)",(s,k,until)))'
    assert s.count(mark)==1
    s=s.replace(mark,"""    assert actual_parent
    from internal.runtime.customer_strategy_media_planner import CustomerStrategyMediaPlanner
    def make(sub=s,enabled=True):
        return CustomerStrategyMediaPlanner(lambda:conn(base.ROLE_START),expected_database=database,subject=sub,enabled=enabled)
    planner=make()
    check("media_adapter_default_off",make(enabled=False).plan(k),"REFUSED")
    check("media_adapter_missing_media_optin",planner.plan(k),"REFUSED")
"""+mark)
    mark='    check("canonical_media_plan",call(base.ROLE_START,"SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(s,k)),"PLANNED")'
    assert s.count(mark)==1
    s=s.replace(mark,'''    check("media_adapter_wrong_subject",make("nonexistent-media-subject").plan(k),"REFUSED")
    check("media_adapter_unknown_request",planner.plan("0"*48),"REFUSED")
    with admin() as c:
        ref=c.execute("""SELECT g.source_ref FROM snapshot_v1.specialist_source_binding b CROSS JOIN LATERAL jsonb_array_elements(b.inputs) i
          JOIN snapshot_v1.read_grant g ON (g.tenant_id,g.subject,g.source_ref)=(b.tenant_id,b.subject,i->>'source_ref')
          WHERE (b.tenant_id,b.subject,b.job_id,b.role)=(%s,%s,%s,'A06') AND g.active ORDER BY g.source_ref LIMIT 1""",(t,s,ctx["jobs"]["A06"])).fetchone()[0]
        assert c.execute("UPDATE snapshot_v1.read_grant SET active=false WHERE (tenant_id,subject,source_ref)=(%s,%s,%s) AND active RETURNING 1",(t,s,ref)).fetchall()==[(1,)]
        c.commit()
    try:
        check("media_adapter_stale_A06_read_grant",planner.plan(k),"REFUSED")
        with admin() as c:check("media_adapter_negatives_no_mapping",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_media_job").fetchone(),(0,))
    finally:
        with admin() as c:
            assert c.execute("UPDATE snapshot_v1.read_grant SET active=true WHERE (tenant_id,subject,source_ref)=(%s,%s,%s) AND NOT active RETURNING 1",(t,s,ref)).fetchall()==[(1,)]
            c.commit()
    check("canonical_media_plan",planner.plan(k),"PLANNED")
    check("media_adapter_replay_no_duplicate",planner.plan(k),"ALREADY")
    with admin() as c:
        rows=c.execute("""SELECT m.role,q.request_key,q.predecessor,q.state,q.generation,
          q.deadline=(SELECT deadline FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s))
          FROM snapshot_v1.customer_strategy_media_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key)
          WHERE (m.tenant_id,m.subject,m.request_key)=(%s,%s,%s) ORDER BY m.role""",(t,s,k,t,s,k)).fetchall()
        check("media_adapter_exact_two_predecessors_original_window",rows,[("A04","md1-"+k+"-A04",child,"PLANNED",0,True),("A05","md1-"+k+"-A05","md1-"+k+"-A04","PLANNED",0,True)])
        check("media_adapter_original_GM_copy_rows_unchanged",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q WHERE (tenant_id,subject)=(%s,%s) AND request_key=ANY(%s) ORDER BY request_key",(t,s,[k,ctx["jobs"]["A06"],child])).fetchall(),before_parent)
        check("media_adapter_no_account_key_launch_operation_asset",c.execute("""SELECT (SELECT count(*) FROM media_v1.account),(SELECT count(*) FROM media_v1.credential),(SELECT count(*) FROM media_v1.launch),(SELECT count(*) FROM media_v1.operation),(SELECT count(*) FROM media_v1.canonical_asset)""").fetchone(),(0,0,0,0,0))
        check("media_adapter_no_claim_attempt_dispatch_usage",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id LIKE 'md1-%'),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id LIKE 'md1-%'),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id LIKE 'md1-%')""").fetchone(),(0,0,0))
    result=dict(MEDIA_EXECUTION_RESULT="PLANNER_ONLY",actual_parent_same_catalog=True,external=0,paid=0,actual_customer=False,production=False,unique=len(checks),checks=checks,media_claimed=0,media_dispatch=0,media_usage=0)
    print(json.dumps(result),flush=True)
    return result
''')
    p.write_text(s)
    p=Path(__file__).with_name('specialist_actual_gm_a06_claim_case.py')
    raw=p.read_bytes()
    assert sha1(b'blob '+str(len(raw)).encode()+b'\x00'+raw).hexdigest()=='d8ac008567e016cf3b0d4eecddd47a60b0b1228c'
    s=raw.decode()
    mark='            for next_role in ("A03","A11"):\n'
    assert s.count(mark)==1
    s=s.replace(mark,'''            # The exact actual A06 child already exists; A03/A11 are unrelated
            # consumers and must not run for this isolated planner-only test.
            from customer_strategy_media_execution_case import run_on_accepted_parent
            media=run_on_accepted_parent(a,db,ctx["gm_authority"])
            assert media.get("actual_parent_same_catalog") is True and media.get("external")==media.get("paid")==0
            return
'''+mark)
    p.write_text(s)

if __name__=="__main__":
    import os
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_MEDIA_PLANNER_ADAPTER_ONLY")=="yes"
    patch()
