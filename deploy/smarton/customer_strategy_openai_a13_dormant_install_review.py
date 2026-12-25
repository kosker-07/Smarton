#!/usr/bin/env python3
"""Fresh-only distinct A02 receipt + A13 route/draft catalog. No wire grants."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_a02_dormant_install_review.py"
PRIOR_BLOB="c2a9d7a05b9cfc942a62e2685b5e1dc24cbbd697"
raw=BASE.read_bytes()
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact prior A02 dormant review profile required")
spec=importlib.util.spec_from_file_location("_smarton_a13_prior_a02_dormant",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core
V4=prior.V4
EXTRA_ROLES=prior.EXTRA_ROLES|frozenset(("customer_strategy_a13_stage_launch_reviewer","customer_strategy_a13_stage_transport_broker"))
ADDED=EXTRA_ROLES-prior.EXTRA_ROLES
NEW_ROLES=prior.NEW_ROLES|ADDED
if ADDED & core.FINAL:raise RuntimeError("A13 role overlap")
core.FINAL=core.FINAL|ADDED;core.EXTRA=core.EXTRA|ADDED
core.SCOPE="SMARTON_FRESH_OPENAI_A13_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_a13_dormant_prospective_boundary"
core.PINS=dict(core.PINS,**{
    "deploy/smarton/customer_strategy_openai_a02_dormant_install_review.py":PRIOR_BLOB,
    "internal/db/customer_strategy_manifest_a13_openai_late_source.proposal.sql":"1ab848f2e5bb15e32faf74be4d89731239329214",
    "internal/db/managed_openai_a13_late_current_v5_a02_route.proposal.sql":"281cf1c73bf0839a9db63b68b3f7b9d06a6a17e7",
    "internal/db/customer_strategy_manifest_openai_a13_stage_launch.proposal.sql":"2263392b9c6a382723da63a0bee78eeba0c96826",
    "internal/db/managed_openai_four_late_v6_a02_route_current_repin.proposal.sql":"2ca1c21941a40f905e577c518b19667e4a2ba3ac",
    "internal/db/customer_strategy_manifest_openai_a13_stage_broker.proposal.sql":"00d2c073ce821dede1dd5916d64f91896d3ddb28",
    "internal/db/customer_strategy_manifest_openai_a13_stage_wire_draft.proposal.sql":"c48b367fabaaa9264d76f38d2c40722a3eb28040",
    "internal/db/customer_strategy_manifest_openai_a13_dispatch_route.proposal.sql":"5e0e279ca09a0c8c7a8d6aa316c3f63904b579a6",
    "internal/runtime/managed_openai_four_late_v5_a02_route_worker_rpc.py":"20741e62b3d49306467506472feb9ae16b194c72",
    "internal/runtime/managed_openai_four_late_v6_a02_route_worker_rpc.py":"d2350230f0a9c5f94f3811fff08bc0042ebb1419",
    "internal/runtime/managed_openai_four_late_v7_attempt_worker_rpc.py":"71751a616616eea7fef726411d0ad9b3929ac918",
    "internal/runtime/managed_openai_four_late_v8_a02_a13_route_worker_rpc.py":"b545bf9e496c8f9c42f3d9259760600895c70011",
})
p=list(core.PROPOSALS)
i=next(i for i,x in enumerate(p) if x[0]=="customer_strategy_manifest_openai_a02_response_dormant.proposal.sql")+1
p[i:i]=[
    ("customer_strategy_manifest_a13_openai_late_source.proposal.sql","891ed8087e1b96480dd916b3f46ad073aef4dc153a36f0150020c82f8672dc6c",core.ADMIN),
    ("managed_openai_a13_late_current_v5_a02_route.proposal.sql","f9a884e707866e1c29ad5118b41b1bccfd91f12223640fd26af6d3383c0e5c3b",core.ADMIN),
    ("customer_strategy_manifest_openai_a13_stage_launch.proposal.sql","821f3b500873d5ff76faa7c18f3c9e26f7c585879cbfc1e8a34f27d2caebd9d9",core.ADMIN),
    ("managed_openai_four_late_v6_a02_route_current_repin.proposal.sql","1e5880978b9732b03355c88bed73b4a9d6d478d36b1763f7f9d78550f49ae439",core.ADMIN),
    ("customer_strategy_manifest_openai_a13_stage_broker.proposal.sql","b93728ea98f2ec293d63e2afe51422c22d265d17b1772b6c59b532f8f5aa0e09",core.ADMIN),
    ("customer_strategy_manifest_openai_a13_stage_wire_draft.proposal.sql","14f88b974d3e922a613f84314c5f3b2427e18fe2034696c625a4a5b00c571dee",core.ADMIN),
    ("customer_strategy_manifest_openai_a13_dispatch_route.proposal.sql","97ec0b136202bf3160aafbacbfb491dc19786b5486f60aaab8348b8ea55ed3da",core.ADMIN),
]
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
    "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
    "a13DormantInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_a13_dormant_install_review.py")).hexdigest()})
GUARDS=prior.GUARDS+("snapshot_v1.a13_stage_launch_prereqs()","snapshot_v1.a13_stage_broker_prereqs()","snapshot_v1.stage_a13_wire_prereqs()")
A02_V4=prior.A02_V4;OLD_A02=prior.OLD_A02;ROUTED_RUNTIME_PINS=prior.ROUTED_RUNTIME_PINS
HELPER_V6="246515941cf25c955d019561b309e35f0b02e59c909875a1d8eff1e6a5c930c1"
A13_V6_PINS="2ca9d3410a7f8ea9fb5ca582f6588cdbc286feca4b8c7da9ac243b6cccd05d8d"
A13_V8_PINS="ff9fb2957b469f674d0efcf82accdc9fec9527898c7d4d35c720a92885007bb9"
helper="snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)"
if sum(sig==helper and digest==prior.HELPER_V4 for sig,digest,_,_,_ in V4.EXACT_PINS)!=1:
    raise RuntimeError("exact prior V4 helper required")
V4.EXACT_PINS=tuple((sig,HELPER_V6,d,v,r) if sig==helper else (sig,h,d,v,r) for sig,h,d,v,r in V4.EXACT_PINS)
# New exact catalog pins are from the independently verified SQL bodies. The V6
# helper is not silently repinned to the new A13 route: A13 current stays HOLD.
REPLACED={"snapshot_v1.manifest_transport_catalog()":"69051a92042660880fa3f2c05a7d366dd7b9f4073b6bed03e3d35dcd102a5d58",
    "snapshot_v1.manifest_launch_prerequisites()":"6af769ffa8b47c2bdfc43b9cb45a0efc61bdfbdf5ab6ecf0f89c599990f7a0eb",
    "snapshot_v1.broker_metadata_prerequisites()":"a7b4a6d46d75356c45661d6729bf5f6ce7613c559ab333ac87936bcd42897914"}
if not set(REPLACED)<=set(x[0] for x in prior.NEW_PINS):raise RuntimeError("prior route pins")
EXACT_PINS=tuple((sig,REPLACED.get(sig,h),d,v,r) for sig,h,d,v,r in prior.NEW_PINS)+(
    ("snapshot_v1.manifest_a13_runtime_pins()",A13_V8_PINS,False,"s",None),
    ("snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)","ac93eb900c41c6be6cde48d643545b495bb14ae299d42140048ec9ee5f10d05f",False,"v",None),
    ("snapshot_v1.manifest_a13_effective_descriptor(text,text,text,text,jsonb)","e855340cc7303f293fc636bce2051e964a816bbfd0ce2f5313c9abc35e62ae77",False,"v",None),
    ("snapshot_v1.a13_stage_launch_prereqs()","f9f3af6bde6f540af10ad9007d5550b309486a3918bcd15158e98d1a2c675949",False,"s",None),
    ("snapshot_v1.a13_stage_broker_prereqs()","34ffd2ef90aba9b112c754c6b1e621795aa8e997e8cc47f54ecd59a2e630af21",False,"s",None),
    ("snapshot_v1.stage_a13_wire_prereqs()","406da0bb2e4b1188cd6186a67f368b891afea48ee61b4d185e172b081adf4668",False,"s",None))
GM_TABLES=prior.GM_TABLES;BROKER_TABLES=prior.BROKER_TABLES;BROKER_RPCS=prior.BROKER_RPCS;CONSUME=prior.CONSUME;GM_RECORD=prior.GM_RECORD
A13_PRIVATE=("snapshot_v1.observe_stage_a13_launch(text,text,text,text,bigint,text,text)",
    "snapshot_v1.consume_stage_a13_broker(text,text,text,text,bigint,bigint,bytea)")+tuple(
    "snapshot_v1.stage_a13_"+n+"(text,text,text,text,bigint,bigint,bytea,text,text,text)"
    for n in ("arm_dispatch","admit_wire","committed_wire_current","finish_wire_unknown","wire_authority"))
WIRE_PRIVATE=prior.WIRE_PRIVATE+A13_PRIVATE
A13_TABLES=("snapshot_v1.manifest_a13_late_source","snapshot_v1.manifest_a13_late_source_revoked")+tuple(
    "snapshot_v1.manifest_a13_stage_launch_"+n for n in ("binding","approval","revoked","observed"))+tuple(
    "snapshot_v1.manifest_a13_stage_broker_"+n for n in ("binding","disabled","request","consumed"))+tuple(
    "snapshot_v1.manifest_stage_a13_"+n for n in ("send_enable","dispatch_scope","wire_admission"))
WIRE_TABLES=prior.WIRE_TABLES+A13_TABLES
def terminal(db,pw):
    # Exact inherited metadata terminal, then the full A02 terminal invariants
    # with the separately verified V6 helper and exact A13 route pins.
    prior._original_terminal(db,pw)
    for g in GUARDS:core.need(db.execute("SELECT "+g).fetchone()==(True,),"A13 dormant guard "+g)
    for pin in EXACT_PINS:core.need(V4.exact_pin(db,pin),"exact composed route guard "+pin[0])
    for sig in WIRE_PRIVATE:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()==(True,),"wire or worker callback stays private")
    for rel in WIRE_TABLES:
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty composed authority")
        core.need(db.execute("""SELECT c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          FROM pg_class c WHERE c.oid=to_regclass(%s)""",(rel,)).fetchone()==(True,),"private composed table ACL")
    core.need(db.execute("""SELECT strpos(p.prosrc,%s)>0 AND strpos(p.prosrc,%s)=0 AND strpos(p.prosrc,%s)>0
        FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(A13_V6_PINS,A13_V8_PINS,ROUTED_RUNTIME_PINS,helper)).fetchone()==(True,),"A13 worker HOLD until separately verified current repin")
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
        AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(ADDED),)).fetchone()==(len(ADDED),),"A13 principals dormant")
    core.need(db.execute("SELECT to_regprocedure('snapshot_v1.broker_observe_openai_a13_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)') IS NULL").fetchone()==(True,),"unverified A13 response excluded")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_A13_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI A13 dormant prospective approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI A13 dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
