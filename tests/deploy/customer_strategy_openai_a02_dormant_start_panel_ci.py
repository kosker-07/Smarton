"""Additive CI-only 95-phase product proof, exact prior 89 fixture retained.
Actual signed TR/EN reader and synthetic native GA4 on the same scratch
catalog, actual independent policy/START/round, no production or provider.
Do not repin the dormant V4 worker or grant any A02 callbacks.
"""
from hashlib import sha1
from pathlib import Path
import os,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/deploy"))
V4="tests/deploy/customer_strategy_openai_v4_start_panel_ci.py"
V4_BLOB="89ed3e3778ca6a6a80e8a9a38cafc8a1a307beda"
raw=(ROOT/V4).read_bytes()
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=V4_BLOB:
    raise RuntimeError("exact unchanged V4 product fixture required")
import customer_strategy_openai_v4_start_panel_ci as v4
PROFILE="a02-dormant"
def extra_checks(panel,prior_check,cmd):
    from deploy.smarton import customer_strategy_openai_a02_dormant_install_review as profile
    def proof(label):
        prior_check(label+"_exact_routed_pin_worker_hold",panel.admin("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s
            AND EXISTS(SELECT FROM pg_proc w WHERE w.oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')
            AND strpos(w.prosrc,%s)>0 AND strpos(w.prosrc,%s)=0 AND encode(sha256(convert_to(w.prosrc,'UTF8')),'hex')=%s)
            FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a02_runtime_pins()')""",
            (profile.ROUTED_RUNTIME_PINS,profile.OLD_RUNTIME_PINS,profile.ROUTED_RUNTIME_PINS,profile.HELPER_V4)),[(True,)])
        for sig in profile.WIRE_PRIVATE:
            prior_check(label+"_private_"+sig,panel.admin("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
                FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)),[(True,)])
        for rel in profile.WIRE_TABLES+profile.GM_TABLES+profile.BROKER_TABLES:
            prior_check(label+"_empty_"+rel,panel.admin("SELECT count(*) FROM "+rel),[(0,)])
        prior_check(label+"_no_provider_network",panel.admin("""SELECT count(*) FROM pg_authid
            WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')""",
            (sorted(profile.NEW_ROLES|{"role_attempt_runtime","production_usage_reviewer","vault_writer","deepseek_vault_writer"}),)),
            [(len(profile.NEW_ROLES|{"role_attempt_runtime","production_usage_reviewer","vault_writer","deepseek_vault_writer"}),)])
    proof("a02_dormant_before_strategy")
    v4.run_strategy(panel,prior_check,cmd)
    proof("a02_dormant_after_strategy")
def main():
    if len(sys.argv)!=4 or sys.argv[1]!=PROFILE or (os.environ.get("GITHUB_ACTIONS"),os.environ.get("GITHUB_REPOSITORY"),os.environ.get("SMARTON_OPENAI_GA4_PANEL_FIXTURE_ONLY"))!=("true","kosker-07/Smarton","yes"):
        raise RuntimeError("disposable 95-profile fixture only")
    v4.pin(v4.OPERATOR,v4.OPERATOR_BLOB);code=v4.pin(v4.PRIOR,v4.PRIOR_BLOB)
    def swap(a,b):
        nonlocal code
        if code.count(a)!=1:raise AssertionError("exact pinned prior hook")
        code=code.replace(a,b,1)
    swap("CHECKS=[]",'''PROFILES["a02-dormant"]=("customer_strategy_openai_a02_dormant_install_review","c2a9d7a05b9cfc942a62e2685b5e1dc24cbbd697","SMARTON_OPENAI_A02_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED",95)
CHECKS=[]''')
    anchor='    ns={"__name__":"alternate_existing_combined_panel"'
    swap(anchor,'    code=extend_panel(code)\n'+anchor)
    a='"alternate_passwords":passwords,"alternate_admin":admin,'
    swap(a,'"run_strategy":run_strategy,'+a)
    ns={"__name__":"a02_dormant_prior_exact_alternate","__file__":str(ROOT/v4.PRIOR),"extend_panel":v4.extend_panel,"run_strategy":extra_checks}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["main"]()
if __name__=="__main__":main()
