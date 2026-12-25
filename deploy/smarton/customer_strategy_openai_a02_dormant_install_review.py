#!/usr/bin/env python3
"""Distinct fresh V4 metadata plus canonical A02/response with no wire grants."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_metadata_install_review.py"
raw=BASE.read_bytes()
PRIOR_BLOB="86e519c50ae5e6d6625b97bef6bd803ae283e3af"
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact prior metadata schema profile required")
spec=importlib.util.spec_from_file_location("_smarton_openai_a02_dormant_prior_profile",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core
NEW_ROLES=prior.NEW_ROLES;EXTRA_ROLES=prior.EXTRA_ROLES
GUARDS=prior.GUARDS+("snapshot_v1.stage_a02_wire_prereqs()","snapshot_v1.managed_a02_response_prereqs()")
A02_V4=prior.A02_V4;HELPER_V4=prior.HELPER_V4;OLD_A02=prior.OLD_A02
GM_TABLES=prior.GM_TABLES;BROKER_TABLES=prior.BROKER_TABLES;BROKER_RPCS=prior.BROKER_RPCS;CONSUME=prior.CONSUME;GM_RECORD=prior.GM_RECORD
core.SCOPE="SMARTON_FRESH_OPENAI_A02_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_a02_dormant_prospective_boundary"
UPSTREAM="internal/db/customer_strategy_manifest_openai_a02_response_review.proposal.sql"
DORMANT="internal/db/customer_strategy_manifest_openai_a02_response_dormant.proposal.sql"
core.PINS=dict(core.PINS,**{
    "deploy/smarton/customer_strategy_openai_metadata_install_review.py":PRIOR_BLOB,
    UPSTREAM:"0a35172573364ba36c8858d1f75d06b888895722",
    "internal/runtime/provider_openai_a02_composed_receipt_reviewer_process.py":"3b9d3aba196b22d5bf3fc93aed79ee34351f6b43",
    "internal/runtime/provider_openai_a02_positive_packet_review.py":"272cabf24009221d02eda481d95c80827abc6e42",
    "internal/runtime/provider_openai_a02_stage_positive_review.py":"edf60646faee958e50b32dc4dace3f864013e020"})
p=list(core.PROPOSALS)
i=next(i for i,x in enumerate(p) if x[0]=="customer_strategy_manifest_openai_a02_stage_broker.proposal.sql")+1
p[i:i]=[
    ("customer_strategy_manifest_openai_a02_stage_wire_draft.proposal.sql","33af23daf338437843109d26d2be7f2eac6bbeedeabe6567d82a40f43d57e90d",core.ADMIN),
    ("customer_strategy_manifest_openai_a02_dispatch_route.proposal.sql","f438a47db7dbb3923fff955bf4f74209de519fd5e00847882e3949f5e4725d41",core.ADMIN),
    ("customer_strategy_manifest_openai_a02_response_dormant.proposal.sql","9d67d9a5af76c6908b8e96d3e4771d8684260e1ed114e43f2e21777d2bcdda68",core.ADMIN)]
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
    "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
    "a02DormantInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_a02_dormant_install_review.py")).hexdigest()})
CALLBACKS=("stage_a02_arm_dispatch","stage_a02_admit_wire","stage_a02_committed_wire_current","stage_a02_finish_wire_unknown")
_old_source_check=core.source_check
def source_check():
    _old_source_check()
    text=core.read_regular(ROOT,UPSTREAM).decode("utf-8")
    text=text.replace("-- Requires exact already-reviewed A01, stage metadata and isolated private A02 stage-wire callback profile.",
        "-- Distinct dormant variant: exact A01, stage metadata and no-grant A02 stage-wire draft.").replace(
        "664ef18beb8f4f98198ead0bced194fb0e9ddd13f3324d9635d150ceb92e2fe3",
        "0b838abf330060bfbbf2c5919ed8f5cfbd5c5ba194ab09749496929b57f35d7a")
    for name in CALLBACKS:
        pattern=r"('snapshot_v1\."+name+r"\([^\n]+?','[0-9a-f]{64}',true,'v',)true\)"
        text,n=re.subn(pattern,r"\g<1>false)",text);core.need(n==1,"exact no-grant transform")
    core.need(text.encode()==core.read_regular(ROOT,DORMANT),"composed dormant variant exact transform")
core.source_check=source_check
# Route proposal intentionally replaced the A02 runtime guard body. Keep the
# prior worker helper untouched: its old literal must HOLD until its exact
# independent composed worker profile is selected. Repin only the installer
# terminal catalog check inside the isolated prior module instance.
V4=prior.prior
OLD_RUNTIME_PINS="e21e1b1ed9127851da13219a4e5487336b458989f37ee2b7a1d2255c624f7c49"
ROUTED_RUNTIME_PINS="88950566e1b2866aa2efbdd240a8c7f5ec6fd1aa68e5bd6ce9f3688e5283debe"
if sum(p[0]=="snapshot_v1.manifest_a02_runtime_pins()" and p[1]==OLD_RUNTIME_PINS for p in V4.EXACT_PINS)!=1:
    raise RuntimeError("exact prior installer runtime pin")
V4.EXACT_PINS=tuple((sig,ROUTED_RUNTIME_PINS,d,v,r) if sig=="snapshot_v1.manifest_a02_runtime_pins()" else (sig,h,d,v,r)
    for sig,h,d,v,r in V4.EXACT_PINS)
NEW_PINS=(
 ("snapshot_v1.manifest_transport_catalog()","bf02b0164a599da351f4b7eb29aafdd5ec3d9f89a7738ae8fe4a86f499cad349",False,"s",None),
 ("snapshot_v1.manifest_launch_prerequisites()","2c0ee832ed53ee8a26f06a9d5a0791f2ed3de90eee20c8a2df9684cd5330a6fa",False,"s",None),
 ("snapshot_v1.broker_metadata_prerequisites()","f5c5681a7471c265a708e8905b45ff3ca5b859c21366a39288386a2bf4f880c7",False,"s",None),
 ("snapshot_v1.stage_a02_wire_prereqs()","388788cc473f678a3708986fc5d419d373d740cd97818dca1bbca5770e365e69",False,"s",None),
 ("snapshot_v1.managed_a02_response_prereqs()","4ddec9a31d7da2760c30e67c0fb42d554307a24efac67400147946d8822411b9",False,"s",None),
 ("snapshot_v1.managed_a01_response_prereqs()","0c07cf9aa5e217253769a8948ea3995f6d681cb798bf163b06b17720c559d70c",False,"s",None),
 ("snapshot_v1.stage_broker_prereqs()","e62904bd45920427a2855140daa1ddf68de9781f26fe6373f4365cb55e0310fe",False,"s",None),
)
WIRE_PRIVATE=tuple("snapshot_v1."+n+"(text,text,text,text,bigint,bigint,bytea,text,text,text)" for n in CALLBACKS)+(
    "snapshot_v1.broker_observe_openai_a02_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)",
    "snapshot_v1.confirm_managed_a02_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)")
WIRE_TABLES=tuple("snapshot_v1.manifest_stage_a02_"+n for n in ("send_enable","dispatch_scope","wire_admission","response_observed","response_reviewed"))
_original_terminal=core.terminal
def terminal(db,pw):
    _original_terminal(db,pw)
    for g in GUARDS[len(prior.GUARDS):]:core.need(db.execute("SELECT "+g).fetchone()==(True,),"dormant route response guard "+g)
    for pin in NEW_PINS:core.need(V4.exact_pin(db,pin),"exact composed no-grant route guard")
    for sig in WIRE_PRIVATE:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()==(True,),"all wire and receipt callbacks remain private")
    for rel in WIRE_TABLES:
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty stage wire and response tables")
        core.need(db.execute("""SELECT c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          FROM pg_class c WHERE c.oid=to_regclass(%s)""",(rel,)).fetchone()==(True,),"private stage wire/response table ACL")
    core.need(db.execute("""SELECT strpos(p.prosrc,%s)>0 AND strpos(p.prosrc,%s)=0 FROM pg_proc p
        WHERE p.oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')""",
       (OLD_RUNTIME_PINS,ROUTED_RUNTIME_PINS)).fetchone()==(True,),"V4 worker guard HOLD on routed A02 pin")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_A02_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI A02 dormant prospective approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI A02 dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
