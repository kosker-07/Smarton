"""Fresh native synthetic reviewer initial-login preparation only.

Exact original issuer/operator/app/browser preparation; stops at preclaim
READY_FOR_NATIVE_CLAIM without ack/claim, no business reviewer role or scope.
"""
import json,os
from pathlib import Path
from hashlib import sha1
import current115_native_reviewer_e2e_host as host
import customer_current115_native_metadata_review_e2e_ci as base
import current115_native_reviewer_issuer_diagnostic_ci as issuer
ROOT=Path(__file__).resolve().parents[2]
def require_browser_preparation():
    host.require_reviewed_e2e()
    assert os.getenv("SMARTON_CURRENT115_NATIVE_REVIEWER_BROWSER_PREPARATION_ONLY")=="yes"
def run_browser_probe(panel,key,request_sha,work,check):
    require_browser_preparation()
    e=host.ReviewerEnvironment(panel,key,request_sha,work,check)
    try:
        e.prepare()
        # Exact initial native authentication and fresh OTP boundary passed.
        # Browser is now waiting for the supervisor's READY ack; never send it
        # in this probe, never claim or create a metadata scope.
        check("browser_preparation_initial_native_login_and_preclaim_wait",
              e.ready is True and e.browser.poll() is None and e.operator_setup is None and e.expected_scope_sha is None
              and not (e.acks/"READY_FOR_NATIVE_CLAIM").exists() and e.counts()==[(0,0,0,0,0,0,0)])
        print(json.dumps({"actual_browser_preparation_initial_login":True,"preclaim_ack":False,"reviewer_decision":False,"production":False}),flush=True)
    finally:
        try:
            actual=panel.admin("""SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL,
              (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.role_attempt),
              (SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope),
              (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
              (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
              (SELECT count(*) FROM snapshot_v1.manifest_broker_binding),
              (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")
            check("browser_preparation_no_business_role_claim_scope_or_epoch",actual==[(True,0,0,0,0,0,0,0,0)])
            print(json.dumps({"browser_preparation_no_authority_actual":True,"reviewer_role_absent":actual[0][0],"attempt_grant":actual[0][1],"attempt":actual[0][2],"scope":actual[0][3],"decision":actual[0][4],"enrollment":actual[0][5],"broker_binding":actual[0][6],"dispatch":actual[0][7],"usage":actual[0][8],"production":False}),flush=True)
        finally:
            e.close()
            print(json.dumps({"browser_preparation_owned_resources_retired":True,"metadata_scope":False,"production":False}),flush=True)
def helper_source():
    source=issuer.helper_source()
    assert source.count("run_issuer_probe")==3
    source=source.replace("run_issuer_probe","run_browser_probe").replace("issuer_diagnostic_","browser_preparation_")
    source=base.swap(source,'"actual_native_reviewer_issuer_diagnostic":True,"actual_native_request_parent":True,"metadata_scope":False,"reviewer_login":False','"actual_native_reviewer_browser_preparation":True,"actual_native_request_parent":True,"metadata_scope":False,"reviewer_login":True')
    return source
def bridge(**kwargs):
    require_browser_preparation()
    src=helper_source()
    ns={"__name__":"current115_native_reviewer_browser_preparation_helper","__file__":str(ROOT/base.LAUNCH),
        "capture_metadata_review":base.capture_metadata_review,"prepare_operator_before_claim":base.prepare_operator_before_claim,
        "install_metadata_overlay":base.install_metadata_overlay,"reviewer_environment":host.reviewer_environment,
        "cleanup_steps":host.cleanup_steps,"remove_labeled":host.remove_labeled,"remove_reserved_dir":host.remove_reserved_dir,"inspect_resource":host.inspect_resource,"run_browser_probe":run_browser_probe}
    exec(compile(src,ns["__file__"],"exec"),ns);ns["bridge"](**kwargs)
def main():
    require_browser_preparation()
    src=ROOT/"tests/deploy/customer_current115_native_stack_ci.py";raw=src.read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="a47f2ae0bd2615c3345e9e25dfec3c24daeefc75"
    old="from customer_current115_native_prospective_manifest_ci import bridge as prospective_bridge"
    new="from current115_native_reviewer_browser_preparation_ci import bridge as prospective_bridge"
    exec(compile(base.swap(raw.decode(),old,new),str(src),"exec"),{"__file__":str(src),"__name__":"__main__"})
if __name__=="__main__":main()
