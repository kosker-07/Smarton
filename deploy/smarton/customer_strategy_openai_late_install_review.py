#!/usr/bin/env python3
"""Distinct late-current OpenAI prospective schema profile; no activation.

Fresh-only separate marker/plan, exact prior 86-phase profile and later
coordinated A02 current SQL. The prior four-stage V3 broker A02 exact body
pin remains deliberately incompatible: no V3 A02 worker admission or send.
"""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_install_review.py"
raw=BASE.read_bytes()
PRIOR_BLOB="213b7e9674265b8a77c60b824714405e919c828a"
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact prior OpenAI schema profile required")
spec=importlib.util.spec_from_file_location("_smarton_openai_prior_profile",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core
GUARDS=prior.GUARDS;NEW_ROLES=prior.NEW_ROLES
LATE_SQL="customer_strategy_manifest_a02_openai_late_current.proposal.sql"
LATE_SHA="4a2ed135408ea0ffab09d505efad293b83b4831533c526f77c9397697ddb5073"
ORIGINAL_A02="c6ba7579fd3c799d1841e267a583621969720fd53372856fee17825a17f4a78d"
LATE_A02="a3163367aab6669df63a1b16839a2d7740aaf941c8e891cb200eb0f9cb7fac67"
core.SCOPE="SMARTON_FRESH_OPENAI_LATE_CURRENT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_late_prospective_boundary"
core.PINS=dict(core.PINS,**{"deploy/smarton/customer_strategy_openai_install_review.py":PRIOR_BLOB})
p=list(core.PROPOSALS)
index=next(i for i,x in enumerate(p) if x[0]=="customer_strategy_manifest_a02_openai_late_source.proposal.sql")
p.insert(index+1,(LATE_SQL,LATE_SHA,core.ADMIN))
core.PROPOSALS=tuple(p)
core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
  "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,"priorOpenAIInstallerBlob":PRIOR_BLOB,
  "lateInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_late_install_review.py")).hexdigest()})
_original_terminal=core.terminal
def terminal(db,pw):
    _original_terminal(db,pw)
    actual=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p
      WHERE p.oid=to_regprocedure('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)')""").fetchone()
    core.need(actual==(LATE_A02,) and actual!=(ORIGINAL_A02,),"late-current exact A02 body")
    # The V3's fixed source/body identity has not been repinned by this
    # later phase. Its A02 stage must HOLD; no false mixed worker profile.
    core.need(db.execute("""SELECT strpos(p.prosrc,%s)>0 AND strpos(p.prosrc,%s)=0 FROM pg_proc p
      WHERE p.oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')""",
      (ORIGINAL_A02,LATE_A02)).fetchone()==(True,),"V3 A02 prior body pin remains HOLD")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_LATE_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI late-current prospective review approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI late-current schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
