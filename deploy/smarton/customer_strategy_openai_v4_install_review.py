#!/usr/bin/env python3
"""Separate fresh-only V4 alternate review schema, no production authority."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_install_review.py"
raw=BASE.read_bytes()
PRIOR_BLOB="213b7e9674265b8a77c60b824714405e919c828a"
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact prior OpenAI schema profile required")
spec=importlib.util.spec_from_file_location("_smarton_openai_v4_prior_profile",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core
EXTRA_ROLES=frozenset(("customer_strategy_stage_launch_reviewer","gm_openai_raw_owner_approver","gm_openai_raw_source_approver","gm_openai_raw_storage_approver"))
NEW_ROLES=prior.NEW_ROLES|EXTRA_ROLES
if EXTRA_ROLES & core.FINAL:raise RuntimeError("extra V4 role overlap")
GUARDS=prior.GUARDS+("snapshot_v1.stage_launch_prereqs()","gm_raw_openai_purpose_v1.plan_pinned()")
V4_SQL="managed_openai_four_late_attempt_worker_current_v4.proposal.sql"
LATE_SQL="customer_strategy_manifest_a02_openai_late_current.proposal.sql"
LAUNCH_SQL="customer_strategy_manifest_openai_a02_stage_launch.proposal.sql"
GM_RAW_SQL="gm_raw_openai_purpose_v1.proposal.sql"
A02_V4="a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67"
HELPER_V4="c6a27e083551550ab401ca152514dd2d32d6f21971be994630c0631f0c91d092"
OLD_A02="c6ba7579fd3c799d1841e267a583621969720fd53372856fee17825a17f4a78d"
core.SCOPE="SMARTON_FRESH_OPENAI_V4_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_v4_prospective_boundary"
core.EXTRA=core.EXTRA|EXTRA_ROLES;core.FINAL=core.FINAL|EXTRA_ROLES
core.PINS=dict(core.PINS,**{
    "deploy/smarton/customer_strategy_openai_install_review.py":PRIOR_BLOB,
    "deploy/smarton/customer_strategy_openai_late_install_review.py":"12fac76eb7a13af52117a887613c1d71958857db",
    "internal/runtime/managed_openai_four_late_attempt_worker_rpc.py":"98d2ce55925121400722c2004725d729107e5181"})
p=list(core.PROPOSALS)
def pos(n):return next(i for i,x in enumerate(p) if x[0]==n)
p[pos("managed_openai_four_attempt_worker_current_v3.proposal.sql")]=(V4_SQL,"3017daf5e3616c07a9263be93a55c9822c3a3f03a0af58c162175f725554f499",core.ADMIN)
p.insert(pos("gm_managed_openai_plan_v1.proposal.sql")+1,(GM_RAW_SQL,"629573b06212a3030fff3a046dc3c666b3b7f60dc5ed3757afcc29cce19607ec",core.ADMIN))
i=pos("customer_strategy_manifest_a02_openai_late_source.proposal.sql")+1
p[i:i]=[(LATE_SQL,"4a2ed135408ea0ffab09d505efad293b83b4831533c526f77c9397697ddb5073",core.ADMIN),
       (LAUNCH_SQL,"aa9c5285bcda1e36b9415dce84f26b57bb7803de4fcb718eab14eb5fedb721e2",core.ADMIN)]
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
    "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
    "v4InstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_v4_install_review.py")).hexdigest()})
_original_terminal=core.terminal
EXACT_PINS=(
 ("snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)",HELPER_V4,False,"v",None),
 ("snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)",A02_V4,False,"v",None),
 ("snapshot_v1.manifest_a02_effective_descriptor(text,text,text,text,jsonb)","b850d687b0b66de149654ec92b9a4be743c0612bc48e412b787b88d8b692af79",False,"v",None),
 ("snapshot_v1.manifest_a02_runtime_pins()","e21e1b1ed9127851da13219a4e5487336b458989f37ee2b7a1d2255c624f7c49",False,"s",None),
 ("snapshot_v1.role_attempt_current(text,text,text,text,bigint)","fec8107d8f6126218e15a7680400b78cc6f149025f74c4b87f7b7e60b921f3b2",True,"v","role_attempt_runtime"),
)
def exact_pin(db,pin):
    sig,body,definer,vol,role=pin
    return db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=%s AND p.prosecdef=%s
        AND p.provolatile::text=%s AND pg_get_userbyid(p.proowner)='snapshot_owner'
        AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
          AND NOT(coalesce(a.grantee=to_regrole(%s)::oid,false) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
        AND CASE WHEN %s::text IS NULL THEN true ELSE has_function_privilege(%s,p.oid,'EXECUTE') END
        FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(body,definer,vol,role,role,role,sig)).fetchone()==(True,)
def terminal(db,pw):
    _original_terminal(db,pw)
    for g in GUARDS[len(prior.GUARDS):]:core.need(db.execute("SELECT "+g).fetchone()==(True,),"V4 extra terminal guard "+g)
    for pin in EXACT_PINS:core.need(exact_pin(db,pin),"V4 exact function body and ACL")
    core.need(db.execute("""SELECT strpos(p.prosrc,%s)>0 AND strpos(p.prosrc,%s)=0 FROM pg_proc p
        WHERE p.oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')""",
       (A02_V4,OLD_A02)).fetchone()==(True,),"V4 current A02 pin not V3")
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
        AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(EXTRA_ROLES),)).fetchone()==(len(EXTRA_ROLES),),"extra V4 authorities dormant")
    for rel in ("snapshot_v1.manifest_stage_launch_binding","snapshot_v1.manifest_stage_launch_approval",
        "snapshot_v1.manifest_stage_launch_revoked","snapshot_v1.manifest_stage_launch_observed",
        "gm_raw_openai_purpose_v1.enrollment","gm_raw_openai_purpose_v1.decision"):
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty V4 authority")
    core.need(db.execute("""SELECT count(*)=2 FROM pg_trigger WHERE tgname='zz_gm_managed_openai_hold_stopped'
        AND tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_hold_stopped()') AND tgenabled='O' AND NOT tgisinternal""").fetchone()==(True,),"GM managed hold remains stopped")
    core.need(db.execute("""SELECT count(*)=2 FROM pg_class c WHERE c.oid IN
        ('gm_raw_openai_purpose_v1.enrollment'::regclass,'gm_raw_openai_purpose_v1.decision'::regclass)
        AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)""").fetchone()==(True,),"GM raw ledger no direct table access")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_V4_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI V4 prospective review approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI V4 schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
