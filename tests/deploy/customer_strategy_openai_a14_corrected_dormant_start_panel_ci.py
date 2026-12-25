"""Fresh corrected 115-phase signed TR/EN + native local GA4 + five PLANNED jobs.
Exact existing product fixtures are retained; only the fresh schema selector changes.
All customer/Google identities are synthetic; no provider, spending or production.
"""
from hashlib import sha1
from pathlib import Path
import os,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/deploy"))
from customer_strategy_signed_a01_bridge_review_ci import exact,swap
import customer_strategy_openai_v4_start_panel_ci as v4
PROFILE="a14-corrected-dormant"
INSTALLER="customer_strategy_openai_a14_corrected_dormant_install_review"
INSTALLER_BLOB="5ff02140932bcbb24686684ad2d4387d61236964"
ENABLE="SMARTON_OPENAI_A14_CORRECTED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"

def extra_checks(panel,prior_check,cmd):
    from deploy.smarton import customer_strategy_openai_a14_corrected_dormant_install_review as profile
    def proof(label):
        def check(name,query,args=(),expected=[(True,)]):
            prior_check(label+"_"+name,panel.admin(query,args),expected)
        check("exact_journal_corrected_route","SELECT source_sha256 FROM "+profile.core.SCHEMA+".journal WHERE phase='proposal-customer_strategy_manifest_openai_a14_dispatch_route' AND event='complete'",expected=[(profile.ROUTE_SHA256,)])
        check("no_historical_profile_marker","SELECT to_regnamespace('smarton_openai_a14_response_dormant_prospective_boundary') IS NULL")
        for sig, (digest,*_) in sorted(profile.ROUTE_PINS.items()):
            check("exact_route_"+sig,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')=%s FROM pg_proc WHERE oid=to_regprocedure(%s)",(digest,sig))
        check("exact_A14_helper_worker_hold","SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')=%s FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')",(profile.HELPER_A14,))
        check("exact_A02_routed_pin","SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')=%s FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.manifest_a02_runtime_pins()')",(profile.ROUTED_RUNTIME_PINS,))
        check("exact_A13_routed_pin","SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')=%s FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.manifest_a13_runtime_pins()')",(profile.A13_V8_PINS,))
        check("worker_identity_helper_no_execute","SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_identity(text,text,text)','EXECUTE')")
        for sig in sorted(set(profile.WIRE_PRIVATE)):
            check("private_"+sig,"SELECT NOT has_function_privilege('role_attempt_runtime',%s,'EXECUTE') AND NOT has_function_privilege('production_usage_reviewer',%s,'EXECUTE')",(sig,sig))
        for rel in sorted(set(profile.WIRE_TABLES+profile.GM_TABLES+profile.BROKER_TABLES+profile.A14_TABLES)):
            check("empty_"+rel,"SELECT count(*) FROM "+rel,expected=[(0,)])
        roles=profile.NEW_ROLES|{"role_attempt_runtime","production_usage_reviewer","vault_writer","deepseek_vault_writer"}
        check("no_provider_network","SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(roles),),[(len(roles),)])
    proof("corrected115_before_strategy")
    v4.run_strategy(panel,prior_check,cmd)
    proof("corrected115_after_strategy")

def main():
    if len(sys.argv)!=4 or sys.argv[1]!=PROFILE or (os.environ.get("GITHUB_ACTIONS"),os.environ.get("GITHUB_REPOSITORY"),os.environ.get("SMARTON_OPENAI_GA4_PANEL_FIXTURE_ONLY"))!=("true","kosker-07/Smarton","yes"):
        raise RuntimeError("disposable corrected 115-profile fixture only")
    exact("tests/deploy/customer_strategy_openai_v4_start_panel_ci.py","89ed3e3778ca6a6a80e8a9a38cafc8a1a307beda")
    v4.pin(v4.OPERATOR,v4.OPERATOR_BLOB)
    code=v4.pin(v4.PRIOR,v4.PRIOR_BLOB)
    code=swap(code,"CHECKS=[]",f'PROFILES[{PROFILE!r}]=({INSTALLER!r},{INSTALLER_BLOB!r},{ENABLE!r},115)\nCHECKS=[]')
    anchor='    ns={"__name__":"alternate_existing_combined_panel"'
    code=swap(code,anchor,'    code=extend_panel(code)\n'+anchor)
    a='"alternate_passwords":passwords,"alternate_admin":admin,'
    code=swap(code,a,'"run_strategy":run_strategy,'+a)
    ns={"__name__":"corrected115_prior_exact_alternate","__file__":str(ROOT/v4.PRIOR),"extend_panel":v4.extend_panel,"run_strategy":extra_checks}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["main"]()
if __name__=="__main__":main()
