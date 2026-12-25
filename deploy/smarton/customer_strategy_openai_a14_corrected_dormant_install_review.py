#!/usr/bin/env python3
"""Fresh-only corrected 115-phase A14 dormant catalog; no callback or worker authority."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_a14_response_dormant_install_review.py"
PRIOR_BLOB="99165a772a0696f56a81290e4566f396567ea19a"
if sha1(b"blob "+str(len(BASE.read_bytes())).encode()+b"\0"+BASE.read_bytes()).hexdigest()!=PRIOR_BLOB:raise RuntimeError("exact historical 115-phase installer required")
spec=importlib.util.spec_from_file_location("_smarton_a14_corrected_dormant_prior",BASE)
old=importlib.util.module_from_spec(spec);sys.modules[spec.name]=old;spec.loader.exec_module(old)
core=old.core;a14=old.a14;prior=old.prior
for n in ("V4","EXTRA_ROLES","NEW_ROLES","ADDED","GM_TABLES","BROKER_TABLES","BROKER_RPCS","CONSUME","GM_RECORD","A02_V4","OLD_A02","HELPER_A14","A13_V8_PINS","ROUTED_RUNTIME_PINS","helper","GUARDS","A14_PRIVATE","A14_TABLES","WIRE_PRIVATE","WIRE_TABLES"):globals()[n]=getattr(old,n)
ROUTE="customer_strategy_manifest_openai_a14_dispatch_route.proposal.sql"
ROUTE_PATH="internal/db/"+ROUTE
OLD_ROUTE_SHA256="108ca003d8a1b1d7ebf9cac2085ff8d79bad27254d85a06bf73a9cdbba079dbe"
ROUTE_SHA256="6265f433cc1201c14df4a089a37a0e07fccc8c1e4f40d72dbc33e62b77a8e121"
OLD_ROUTE_BLOB="df0d6f90e1c3a803afe64003d6daf949b16402b8"
ROUTE_BLOB="8bcb40995c4453d68bd3972a35a8f51184708290"
HISTORICAL_ROUTE="tests/deploy/fixtures/a14_dispatch_route_historical_115.sql"
if core.PINS.get(ROUTE_PATH)!=OLD_ROUTE_BLOB or len(core.STEPS)!=115 or sum(n==ROUTE and h==OLD_ROUTE_SHA256 and a==core.ADMIN for n,h,a in core.PROPOSALS)!=1:raise RuntimeError("exact historical 115 route pin required")
core.SCOPE="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_a14_corrected_dormant_prospective_boundary"
core.PINS=dict(core.PINS,**{ROUTE_PATH:ROUTE_BLOB,HISTORICAL_ROUTE:OLD_ROUTE_BLOB,"deploy/smarton/customer_strategy_openai_a14_response_dormant_install_review.py":PRIOR_BLOB})
core.PROPOSALS=tuple((n,ROUTE_SHA256 if n==ROUTE else h,a) for n,h,a in core.PROPOSALS)
core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),"final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
 "correctedA14InstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_a14_corrected_dormant_install_review.py")).hexdigest()})
# The corrected route replaces precisely these installed function bodies.
ROUTE_PINS={
 "snapshot_v1.manifest_transport_identity(text,text,text)":("e8b6f8f83124612d1d674f3d5cb78fe6d09aab115dd9f4fb74a8937c68d98511",False,"v",None),
 "snapshot_v1.manifest_transport_catalog()":("e5b02e670dae09f91cb1c271e3c763e93400b9489b2107fc322d8f60451b3524",False,"s",None),
 "snapshot_v1.manifest_launch_prerequisites()":("09b553d4af5a71afae9106a5b66eedac2bfc37e8a658faab237319763f5296fd",False,"s",None),
 "snapshot_v1.broker_metadata_prerequisites()":("2f4f8619f9bc6ff7dffb7692438aecb2f9056e1ae82254a85ea47c8e69efe51e",False,"s",None),
}
expected_old={"snapshot_v1.manifest_transport_catalog()":"5b86336896081dfb38ac24832c26b6aa78d987fb6cebae02f295931ea70831b3","snapshot_v1.manifest_launch_prerequisites()":"35650e9198408b2ef5ca42a6182eb923f330a1dd7ff6ba3a66cb9a06e7110d6e","snapshot_v1.broker_metadata_prerequisites()":"7dd2503bd4ce73812ab78c0723827e16644f91e6cbec7dacaf5180a4e876c544"}
if any(sum(sig==s and h==p for sig,h,*_ in old.EXACT_PINS)!=1 for s,p in expected_old.items()):raise RuntimeError("exact historical terminal route pins required")
EXACT_PINS=tuple((sig,*ROUTE_PINS[sig]) if sig in ROUTE_PINS else (sig,h,d,w,r) for sig,h,d,w,r in old.EXACT_PINS)
if not any(sig=="snapshot_v1.manifest_transport_identity(text,text,text)" for sig,*_ in EXACT_PINS):EXACT_PINS+=(("snapshot_v1.manifest_transport_identity(text,text,text)",*ROUTE_PINS["snapshot_v1.manifest_transport_identity(text,text,text)"]),)
a14.EXACT_PINS=EXACT_PINS
# The prior response precondition bodies don't embed the changed route hashes;
# keep the complete historical response SQL and exact body pins. The inherited
# terminal still verifies the response guard plus all callback/table ACLs.
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_A14_CORRECTED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI A14 corrected dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
