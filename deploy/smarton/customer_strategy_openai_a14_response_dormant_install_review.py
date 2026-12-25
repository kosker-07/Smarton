#!/usr/bin/env python3
"""Fresh-only 115-phase A14 metadata response successor; no private callback grants."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_a14_composed_dormant_install_review.py";PRIOR_BLOB="c54128f2ea0e3a3b9819126bcc1151df1374ac50"
if sha1(b"blob "+str(len(BASE.read_bytes())).encode()+b"\0"+BASE.read_bytes()).hexdigest()!=PRIOR_BLOB:raise RuntimeError("exact 114-phase source required")
spec=importlib.util.spec_from_file_location("_smarton_a14_response_dormant_prior",BASE)
a14=importlib.util.module_from_spec(spec);sys.modules[spec.name]=a14;spec.loader.exec_module(a14)
core=a14.core
# Reuse the exact prior terminal with narrowly extended function/table pins.
for name in ("V4","EXTRA_ROLES","NEW_ROLES","ADDED","GM_TABLES","BROKER_TABLES","BROKER_RPCS","CONSUME","GM_RECORD","A02_V4","OLD_A02","HELPER_A14","A13_V8_PINS","ROUTED_RUNTIME_PINS","helper"):globals()[name]=getattr(a14,name)
prior=a14.prior
core.SCOPE="SMARTON_FRESH_OPENAI_A14_RESPONSE_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_a14_response_dormant_prospective_boundary"
core.PINS=dict(core.PINS,**{'deploy/smarton/customer_strategy_openai_a14_composed_dormant_install_review.py': 'c54128f2ea0e3a3b9819126bcc1151df1374ac50', 'internal/db/customer_strategy_manifest_openai_a14_response_review.proposal.sql': '91cc5d95657d9419dcefc8c6464a25ad6ad659df', 'internal/db/customer_strategy_manifest_openai_a14_response_dormant.proposal.sql': 'b557eef61f0c1f5310f2d06fa0091878452b5a87'})
p=list(core.PROPOSALS);i=next(i for i,x in enumerate(p) if x[0]=="customer_strategy_manifest_openai_a14_dispatch_route.proposal.sql")+1
p.insert(i,('customer_strategy_manifest_openai_a14_response_dormant.proposal.sql','3f593dac06f4ccc0b94049f230452722b5cbdd82cf6303018853c84454640769',core.ADMIN))
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),"final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
 "a14ResponseInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_a14_response_dormant_install_review.py")).hexdigest()})
_old_source_check=core.source_check
def source_check():
    _old_source_check()
    text=core.read_regular(ROOT,"internal/db/customer_strategy_manifest_openai_a14_response_review.proposal.sql").decode()
    old="9ad0dacc6fb07c6f9d5e255ab8ca974b25a5e01c267da94706c49ab0bde44fd4"
    core.need(text.count(old)==1,"exact private A13 prerequisite")
    text=text.replace(old,"ae8b4f883e0bd896cfda9c6a32f49e57a3d6dddadfb7404202ca2d9ed717b8c6")
    for role in ("role_attempt_runtime","production_usage_reviewer"):
        text,n=re.subn(r"('snapshot_v1\.[^\n]*?','[0-9a-f]{64}',true,'v',)"+repr(role)+r"\)",r"\g<1>'none')",text)
        core.need(n==1,"exact A14 no callback grant allowance")
    core.need(text.encode()==core.read_regular(ROOT,"internal/db/customer_strategy_manifest_openai_a14_response_dormant.proposal.sql"),"exact A14 default-private response transform")
core.source_check=source_check
GUARDS=a14.GUARDS+("snapshot_v1.managed_a14_response_prereqs()",)
EXACT_PINS=tuple((sig,"538cf650c2cbf4d593c1829ae6f8b6c06535f66f5b21a09e0d72a1ff74649d13" if sig=="snapshot_v1.managed_a01_response_prereqs()" else h,d,w,r) for sig,h,d,w,r in a14.EXACT_PINS)+(
 ("snapshot_v1.managed_a14_response_prereqs()","1faf1f3586a463445022cf739a9df034c6be06a5b703e24386533943d215ea3c",False,"s",None),)
A14_PRIVATE=a14.A14_PRIVATE+("snapshot_v1.broker_observe_openai_a14_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)","snapshot_v1.confirm_managed_a14_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)")
A14_TABLES=a14.A14_TABLES+("snapshot_v1.manifest_stage_a14_response_observed","snapshot_v1.manifest_stage_a14_response_reviewed")
WIRE_PRIVATE=a14.WIRE_PRIVATE+A14_PRIVATE[-2:]
WIRE_TABLES=a14.WIRE_TABLES+A14_TABLES[-2:]
a14.GUARDS=GUARDS;a14.EXACT_PINS=EXACT_PINS;a14.WIRE_PRIVATE=WIRE_PRIVATE;a14.WIRE_TABLES=WIRE_TABLES
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_A14_RESPONSE_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI A14 response dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
