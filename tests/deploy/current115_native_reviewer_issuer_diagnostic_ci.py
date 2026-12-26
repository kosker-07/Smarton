"""Actual issuer-only diagnostic on independently approved fresh native parent.
No business reviewer role, metadata scope, decision, claim, epoch, transport.
"""
import ast,inspect,json,os
from pathlib import Path
from hashlib import sha1
import current115_native_reviewer_e2e_host as host
import customer_current115_native_metadata_review_e2e_ci as base
ROOT=Path(__file__).resolve().parents[2]
def require_issuer_diagnostic():
    host.require_reviewed_e2e()
    assert os.getenv("SMARTON_CURRENT115_NATIVE_REVIEWER_ISSUER_DIAGNOSTIC_ONLY")=="yes"
def issuer_prepare_source():
    fn=ast.parse(inspect.getsource(host.ReviewerEnvironment.prepare).lstrip()).body[0]
    body=[]
    for n in fn.body:
        body.append(n)
        if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Attribute) and n.value.func.attr=="check" and n.value.args and isinstance(n.value.args[0],ast.Constant) and n.value.args[0].value=="actual_dedicated_native_reviewer_fixture_issuer_private_jwks":break
    assert body and isinstance(body[-1],ast.Expr)
    marker=body[-1].value
    assert isinstance(marker,ast.Call) and marker.args[0].value=="actual_dedicated_native_reviewer_fixture_issuer_private_jwks"
    fn.body=body;fn.name="run_issuer_prepare"
    tree=ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[]));source=ast.unparse(tree)
    assert "operator_process(" in source and "approval_from_fds(" in source and "prepare_protected_issuer_mount(" in source and "issuer_readiness_diagnostic(" in source
    assert "p.issue(" not in source and "prepare_browser(" not in source and "registered_scope(" not in source
    return tree
def run_issuer_probe(panel,key,request_sha,work,check):
    require_issuer_diagnostic()
    e=host.ReviewerEnvironment(panel,key,request_sha,work,check)
    try:
        # Real exact prefix: original independent operator and native parent,
        # stopped before business service role/cert, app, browser or claim.
        ns=dict(vars(host));exec(compile(issuer_prepare_source(),"<reviewed-issuer-prefix-only>","exec"),ns)
        ns["run_issuer_prepare"](e)
        check("issuer_diagnostic_actual_private_issuer_only_no_browser",e.browser is None and e.operator_setup is None and e.expected_scope_sha is None)
    finally:
        try:
            actual=panel.admin("""SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL,
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.role_attempt),
          (SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope),
          (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
          (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
          (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
          (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")
            check("issuer_diagnostic_no_business_role_claim_scope_or_epoch",actual==[(True,0,0,0,0,0,0,0,0)])
            print(json.dumps({"issuer_diagnostic_no_authority_actual":True,"reviewer_role_absent":actual[0][0],"attempt_grant":actual[0][1],"attempt":actual[0][2],"scope":actual[0][3],"decision":actual[0][4],"enrollment":actual[0][5],"broker_binding":actual[0][6],"dispatch":actual[0][7],"usage":actual[0][8],"production":False}),flush=True)
        finally:
            e.close()
            print(json.dumps({"issuer_diagnostic_owned_resources_retired":True,"metadata_scope":False,"reviewer_login":False,"production":False}),flush=True)
def helper_source():
    source=base.launch_helper_source()
    anchor='    ns={"__name__":"current115_native_prospective_launch_clone"'
    cut=r'''    start='        with reviewer_environment(panel,key,request_sha,work,check) as reviewer:\n'
    end='    finally:\n        actions=[]'
    assert code.count(start)==code.count(end)==1
    i=code.index(start);j=code.index(end,i)
    code=code[:i]+"""        try:
            run_issuer_probe(panel,key,request_sha,work,check)
            check("issuer_diagnostic_all_five_still_planned",panel.admin("SELECT x.stage,q.state,q.generation FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key) WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.stage",(panel.tenant,panel.subject,key))==[(n,"PLANNED",0) for n in ("A01","A02","A13","A14","GM")])
        finally:
            panel.retire()
        cmd("docker","stop",target)
        check("issuer_diagnostic_target_stopped_exact_cluster",stopped_cluster(origin["Image"],target_volume)==approvals[1])
        check("issuer_diagnostic_original_source_still_offline_unchanged_archive",all(not inspect(cmd,i)["State"]["Running"] for i in ids) and archive_digest(custody)==digest)
        print(json.dumps({"actual_native_reviewer_issuer_diagnostic":True,"actual_native_request_parent":True,"metadata_scope":False,"reviewer_login":False,"claim":False,"enrollment":False,"epoch":False,"transport":False,"provider_calls":0,"production":False}),flush=True)
"""+code[j:]
    code=swap(code,'        cleanup_steps(actions)\n','        cleanup_steps(actions)\n        print(json.dumps({"issuer_diagnostic_clone_cleanup_verified":True,"source_unchanged":True,"production":False}),flush=True)\n')
'''
    source=base.swap(source,anchor,cut+anchor)
    source=base.swap(source,'"inspect_resource":inspect_resource}\n    exec(compile(code','"inspect_resource":inspect_resource,"run_issuer_probe":run_issuer_probe}\n    exec(compile(code')
    return source
def bridge(**kwargs):
    require_issuer_diagnostic()
    src=helper_source()
    ns={"__name__":"current115_native_issuer_diagnostic_helper","__file__":str(ROOT/base.LAUNCH),
        "capture_metadata_review":base.capture_metadata_review,"prepare_operator_before_claim":base.prepare_operator_before_claim,
        "install_metadata_overlay":base.install_metadata_overlay,"reviewer_environment":host.reviewer_environment,
        "cleanup_steps":host.cleanup_steps,"remove_labeled":host.remove_labeled,"remove_reserved_dir":host.remove_reserved_dir,"inspect_resource":host.inspect_resource,"run_issuer_probe":run_issuer_probe}
    exec(compile(src,ns["__file__"],"exec"),ns);ns["bridge"](**kwargs)
def main():
    require_issuer_diagnostic()
    src=ROOT/"tests/deploy/customer_current115_native_stack_ci.py";raw=src.read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="a47f2ae0bd2615c3345e9e25dfec3c24daeefc75"
    old="from customer_current115_native_prospective_manifest_ci import bridge as prospective_bridge"
    new="from current115_native_reviewer_issuer_diagnostic_ci import bridge as prospective_bridge"
    exec(compile(base.swap(raw.decode(),old,new),str(src),"exec"),{"__file__":str(src),"__name__":"__main__"})
if __name__=="__main__":main()
