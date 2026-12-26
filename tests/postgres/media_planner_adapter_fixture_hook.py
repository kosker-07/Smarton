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
    plan_result=planner.plan(k)
    if plan_result!="PLANNED":
        # Catalog-only diagnostics; no credentials, customer values or data.
        from internal.runtime.customer_strategy_media_planner import _PINS,_RPC,_ROLE
        with conn(base.ROLE_START) as c:
            identity=c.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
              rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
              NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
              NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY')
              FROM pg_roles r WHERE rolname=current_user""").fetchone()
            print("MEDIA_PROFILE_DIAGNOSTIC "+json.dumps(dict(result=plan_result,identity=identity)),flush=True)
            for signature,digest,volatility,definer,roles in _PINS:
                actual=c.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.provolatile::text,p.prosecdef,pg_get_userbyid(p.proowner),p.proconfig,
                    has_function_privilege(current_user,p.oid,'EXECUTE'),
                    (SELECT coalesce(array_agg(r.rolname::text ORDER BY r.rolname::text),ARRAY[]::text[])
                     FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                     JOIN pg_roles r ON r.oid=a.grantee WHERE a.grantee<>p.proowner),
                    NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND (a.grantee=0 OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
                    FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                expected=(digest,volatility,definer,"snapshot_owner",["search_path=pg_catalog, pg_temp"],_ROLE in roles,sorted(roles),True)
                if actual!=expected:print("MEDIA_PROFILE_DIAGNOSTIC "+json.dumps(dict(signature=signature,actual=actual,expected=expected)),flush=True)
            print("MEDIA_PROFILE_DIAGNOSTIC "+json.dumps(dict(accessible=c.execute("""SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN('snapshot_v1','profile_v1','media_v1') AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1""").fetchall(),tables=c.execute("""SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN('snapshot_v1','profile_v1','media_v1') AND c.relkind IN('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')) ORDER BY 1,2""").fetchall())),flush=True)
    check("canonical_media_plan",plan_result,"PLANNED")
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
    mark='        elif line.startswith("MEDIA_PARENT_BLOCKED "):print(line,flush=True)'
    assert s.count(mark)==1
    s=s.replace(mark,mark+'\n        elif line.startswith("MEDIA_PROFILE_DIAGNOSTIC "):print(line,flush=True)')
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
