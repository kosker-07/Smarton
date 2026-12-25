#!/usr/bin/env python3
"""Distinct fresh-only default-private GM claim metadata + A13 response catalog."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_a13_dormant_install_review.py"
PRIOR_BLOB="623332bb7d3a750c7ad4c37f0f76cc076fda310b"
if sha1(b"blob "+str(len(BASE.read_bytes())).encode()+b"\0"+BASE.read_bytes()).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact prior 102-phase A13 profile required")
spec=importlib.util.spec_from_file_location("_smarton_current_dormant_prior",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core
V4=prior.V4
ADDED=frozenset(("gm_openai_commit_reviewer","gm_openai_claim_reviewer"))
EXTRA_ROLES=prior.EXTRA_ROLES|ADDED
NEW_ROLES=prior.NEW_ROLES|ADDED
if ADDED & core.FINAL:raise RuntimeError("GM reviewer role overlap")
core.FINAL=core.FINAL|ADDED;core.EXTRA=core.EXTRA|ADDED
core.SCOPE="SMARTON_FRESH_OPENAI_CURRENT_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_current_dormant_prospective_boundary"
# Verify the exact expected historical pin replacements; do not modify the old profile.
for path,before in {
 "internal/runtime/gm_commitment_broker_proposal.py":"e6ab0a6ed004b4c4719c11ec49da8e70bc23d3d9",
 "internal/runtime/gm_openai_materialize_review.py":"9b9099035773688a3804a2a2998845fe53a07d26",
}.items():
    if core.PINS[path]!=before:raise RuntimeError("historical GM pin mismatch")
core.PINS=dict(core.PINS,**{'deploy/smarton/customer_strategy_openai_a13_dormant_install_review.py': '623332bb7d3a750c7ad4c37f0f76cc076fda310b', 'internal/db/customer_strategy_manifest_openai_a13_response_review.proposal.sql': 'f02e47a12b7609da15401b124a5ab486a2dec3c9', 'internal/db/gm_openai_commit_hold_v1.proposal.sql': 'ac41b253a312f5cea00635fe2804fae879914a7e', 'internal/db/gm_openai_payload_custody_v1.proposal.sql': '7c55ff43aab84c8e03d1072d16e73590c316c339', 'internal/db/gm_openai_phase_current_v1.proposal.sql': 'c15aba580fe79502df8ccb2581ba7d009523e311', 'internal/db/gm_openai_claim_only_v1.proposal.sql': '061162b81908a6f99b4b58d31cba467eb8a5ba63', 'internal/runtime/gm_commitment_broker_proposal.py': '8cf1222618330c0a85bccde2dc409b9f183a0d78', 'internal/runtime/gm_openai_materialize_review.py': 'bbeb6f6cb48565fd18b3eaa0510d29e9ca382442', 'internal/runtime/gm_openai_payload_vault_review.py': '6dce38fa6683056da5a930c2040f6643d51018f9', 'internal/runtime/gm_openai_claim_broker_review.py': 'e3552d576d4837142652546e91c16c79756d5674'})
PAIRS=(('customer_strategy_manifest_openai_a13_response_review.proposal.sql', 'customer_strategy_manifest_openai_a13_response_dormant.proposal.sql'), ('gm_openai_commit_hold_v1.proposal.sql', 'gm_openai_commit_hold_v1_dormant.proposal.sql'), ('gm_openai_payload_custody_v1.proposal.sql', 'gm_openai_payload_custody_v1_dormant.proposal.sql'), ('gm_openai_phase_current_v1.proposal.sql', 'gm_openai_phase_current_v1_dormant.proposal.sql'), ('gm_openai_claim_only_v1.proposal.sql', 'gm_openai_claim_only_v1_dormant.proposal.sql'))
p=list(core.PROPOSALS)
i=next(i for i,x in enumerate(p) if x[0]=="customer_strategy_manifest_openai_a13_dispatch_route.proposal.sql")+1
p[i:i]=[
    ('customer_strategy_manifest_openai_a13_response_dormant.proposal.sql', 'fb826863fa2b1fe7762c682b450a17e97d5e6678b078d56fa086125e0353c3de',core.ADMIN),
    ('gm_openai_commit_hold_v1_dormant.proposal.sql', 'f0c01362f2ee0a051c77886ab2bba21da8bd54646a101caf7660158d91fa1bd0',core.ADMIN),
    ('gm_openai_payload_custody_v1_dormant.proposal.sql', 'b52884a07dd27b62fbc8d15b048e7051184e158e33bd2949a1c0e1c6d9722dd3',core.ADMIN),
    ('gm_openai_phase_current_v1_dormant.proposal.sql', 'c2e46dd94e9e97a5809b1c2a7d576663c870f74ff4d8ba01a913ae2418b2e495',core.ADMIN),
    ('gm_openai_claim_only_v1_dormant.proposal.sql', '953378d65225ae4ea0905d47302a3dfae6e59627d977b80d23dc5f2e563ef0ca',core.ADMIN),
]
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
    "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
    "currentDormantInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_current_dormant_install_review.py")).hexdigest()})
_old_source_check=core.source_check
def source_check():
    _old_source_check()
    for i,(src,dst) in enumerate(PAIRS):
        text=core.read_regular(ROOT,"internal/db/"+src).decode("utf-8")
        if i==0:
            core.need(text.count("a7c8299702b22582e51ccec57d946dbf36769218f8eb300fadc2fd96d77fb366")==1,"exact A13 private prerequisite")
            text=text.replace("a7c8299702b22582e51ccec57d946dbf36769218f8eb300fadc2fd96d77fb366","406da0bb2e4b1188cd6186a67f368b891afea48ee61b4d185e172b081adf4668")
            for role in ("role_attempt_runtime","production_usage_reviewer"):
                text,n=re.subn(r"('snapshot_v1\.[^\n]*?','[0-9a-f]{64}',true,'v',)"+repr(role)+r"\)",r"\g<1>'none')",text)
                core.need(n==1,"exact A13 no callback grant allowance")
        else:
            core.need(2<=sum(x.startswith("GRANT ") for x in text.splitlines())<=3,"exact GM default-private transform")
            text="".join(x for x in text.splitlines(keepends=True) if not x.startswith("GRANT "))
        core.need(text.encode()==core.read_regular(ROOT,"internal/db/"+dst),"exact private transform")
core.source_check=source_check
GUARDS=prior.GUARDS+("snapshot_v1.managed_a13_response_prereqs()",)
# The composed A13 response is the only expected guard replacement.
EXACT_PINS=tuple((sig,"b6a7317ea465eb9fe1b39060eb5c55b2f80eb8a88df8de54fae255f0c628a27d" if sig=="snapshot_v1.managed_a01_response_prereqs()" else h,d,v,r) for sig,h,d,v,r in prior.EXACT_PINS)+(
 ("snapshot_v1.managed_a13_response_prereqs()","ae8b4f883e0bd896cfda9c6a32f49e57a3d6dddadfb7404202ca2d9ed717b8c6",False,"s",None),)
A13_V6_PINS=prior.A13_V6_PINS;A13_V8_PINS=prior.A13_V8_PINS;ROUTED_RUNTIME_PINS=prior.ROUTED_RUNTIME_PINS
A02_V4=prior.A02_V4;OLD_A02=prior.OLD_A02;HELPER_V6=prior.HELPER_V6
helper=prior.helper
GM_TABLES=prior.GM_TABLES+tuple("gm_openai_hold_review_v1."+n for n in ("binding","approved","revoked"))+tuple("gm_openai_payload_custody_v1."+n for n in ("binding","receipt"))+tuple("gm_openai_claim_only_v1."+n for n in ("binding","decision","opened"))
BROKER_TABLES=prior.BROKER_TABLES;BROKER_RPCS=prior.BROKER_RPCS;CONSUME=prior.CONSUME;GM_RECORD=prior.GM_RECORD
WIRE_TABLES=prior.WIRE_TABLES+("snapshot_v1.manifest_stage_a13_response_observed","snapshot_v1.manifest_stage_a13_response_reviewed")
WIRE_PRIVATE=prior.WIRE_PRIVATE+(
 "snapshot_v1.broker_observe_openai_a13_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)",
 "snapshot_v1.confirm_managed_a13_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)")
GM_SCHEMAS=("gm_openai_hold_review_v1","gm_openai_payload_custody_v1","gm_openai_phase_review_v1","gm_openai_claim_only_v1")
def terminal(db,pw):
    # Exact inherited metadata terminal, then the full A02 terminal invariants
    # with the separately verified V6 helper and exact A13 route pins.
    prior.prior._original_terminal(db,pw)
    for g in GUARDS:core.need(db.execute("SELECT "+g).fetchone()==(True,),"A13 dormant guard "+g)
    for pin in EXACT_PINS:core.need(V4.exact_pin(db,pin),"exact composed route guard "+pin[0])
    for sig in WIRE_PRIVATE:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()==(True,),"wire or worker callback stays private")
    for rel in WIRE_TABLES+GM_TABLES:
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty composed authority")
        core.need(db.execute("""SELECT c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          FROM pg_class c WHERE c.oid=to_regclass(%s)""",(rel,)).fetchone()==(True,),"private composed table ACL")
    core.need(db.execute("""SELECT strpos(p.prosrc,%s)>0 AND strpos(p.prosrc,%s)=0 AND strpos(p.prosrc,%s)>0
        FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(A13_V6_PINS,A13_V8_PINS,ROUTED_RUNTIME_PINS,helper)).fetchone()==(True,),"A13 worker HOLD until separately verified current repin")
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
        AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(ADDED),)).fetchone()==(len(ADDED),),"A13 principals dormant")
    for schema in GM_SCHEMAS:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
             AND NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace=n.oid AND a.grantee<>p.proowner)
             FROM pg_namespace n WHERE n.nspname=%s AND pg_get_userbyid(n.nspowner)='snapshot_owner' """,(schema,)).fetchone()==(True,),"all new GM schema and RPC ACL owner-only")
    core.need(db.execute("""SELECT count(*)=3 FROM pg_trigger WHERE tgname IN ('zz_gm_openai_grant_stopped','zz_gm_openai_dispatch_stopped','zz_gm_openai_deepseek_stopped')
         AND tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()') AND tgenabled='O' AND NOT tgisinternal""").fetchone()==(True,),"GM execution hard stops")
    core.need(db.execute("SELECT NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_job','UPDATE') AND NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_event','INSERT')").fetchone()==(True,),"GM broker no direct queue write")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_CURRENT_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI current dormant prospective approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI current dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
