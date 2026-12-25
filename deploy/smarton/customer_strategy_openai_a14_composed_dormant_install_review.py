#!/usr/bin/env python3
"""Fresh-only 114-phase A14 composed dormant review. No worker/owner send activation."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_v8_composed_dormant_install_review.py"
PRIOR_BLOB="bfd6ef97b9425c8139d912e1067f2c819173cb29"
if sha1(b"blob "+str(len(BASE.read_bytes())).encode()+b"\0"+BASE.read_bytes()).hexdigest()!=PRIOR_BLOB:raise RuntimeError("exact 108-phase source required")
spec=importlib.util.spec_from_file_location("_smarton_a14_composed_prior",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core;V4=prior.V4
ADDED=frozenset(("customer_strategy_a14_stage_launch_reviewer","customer_strategy_a14_stage_transport_broker"))
EXTRA_ROLES=prior.EXTRA_ROLES|ADDED;NEW_ROLES=prior.NEW_ROLES|ADDED
if ADDED & core.FINAL:raise RuntimeError("A14 role overlap")
core.FINAL=core.FINAL|ADDED;core.EXTRA=core.EXTRA|ADDED
core.SCOPE="SMARTON_FRESH_OPENAI_A14_COMPOSED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_a14_composed_dormant_prospective_boundary"
core.PINS=dict(core.PINS,**{'deploy/smarton/customer_strategy_openai_v8_composed_dormant_install_review.py': 'bfd6ef97b9425c8139d912e1067f2c819173cb29', 'internal/db/customer_strategy_manifest_a14_openai_late_source.proposal.sql': 'b10dab689e1933dd83009d02067bbfe3e29f2b47', 'internal/db/managed_openai_a14_late_current_v9_composed_dormant.proposal.sql': 'b1ae60a9bbea4a74937c50d6ef23ff9c28784742', 'internal/db/customer_strategy_manifest_openai_a14_stage_launch.proposal.sql': '10e2b8c7883bb33abecc466e11cc663e3d776bcf', 'internal/db/customer_strategy_manifest_openai_a14_stage_broker.proposal.sql': 'de4c76f2c7aca0831bb173e864c0fd86808d10e3', 'internal/db/customer_strategy_manifest_openai_a14_stage_wire_draft.proposal.sql': 'c419e9be4a058b473915d51816f62adc4f941acd', 'internal/db/customer_strategy_manifest_openai_a14_dispatch_route.proposal.sql': 'df0d6f90e1c3a803afe64003d6daf949b16402b8', 'internal/db/managed_openai_a14_late_current_v9.proposal.sql': 'a58b49f3e56385eeb442b25856882fdebcfc2590', 'internal/runtime/managed_openai_four_late_v9_a14_claim_worker_rpc.py': '90a5113bb1ceae9d68b1913004332b507de20b38'})
p=list(core.PROPOSALS);i=next(i for i,x in enumerate(p) if x[0]=="gm_openai_claim_only_v1_dormant.proposal.sql")+1
p[i:i]=[
    ('customer_strategy_manifest_a14_openai_late_source.proposal.sql','d9140aa3c3612912ce72b2fda42d9bf98e61f49ea5444ca60f096c6561bcdd1f',core.ADMIN),
    ('managed_openai_a14_late_current_v9_composed_dormant.proposal.sql','0137cf5e0522f363c3ed7614bd87324452d54b49673a1a9b31f88f14061c0e2b',core.ADMIN),
    ('customer_strategy_manifest_openai_a14_stage_launch.proposal.sql','5b8211a4631a8216cf180627533eaf217a296c7eeb69af5020bf1d268d7772db',core.ADMIN),
    ('customer_strategy_manifest_openai_a14_stage_broker.proposal.sql','7ee5505f30b2c00702619b900715b5df5101dc1db30dd4e54ef7f9a835925609',core.ADMIN),
    ('customer_strategy_manifest_openai_a14_stage_wire_draft.proposal.sql','acdf29872efdbf6ea5389b9012346b62cde340d1c5e91dd56209e68310ae0550',core.ADMIN),
    ('customer_strategy_manifest_openai_a14_dispatch_route.proposal.sql','108ca003d8a1b1d7ebf9cac2085ff8d79bad27254d85a06bf73a9cdbba079dbe',core.ADMIN),
]
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),"final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
  "a14ComposedInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_a14_composed_dormant_install_review.py")).hexdigest()})
_old_source_check=core.source_check
def source_check():
    _old_source_check()
    old=core.read_regular(ROOT,"internal/db/managed_openai_a14_late_current_v9.proposal.sql").decode()
    core.need(old.count("ac447c00e2ee0a8f8af8b46464d230b4350c97546c89cd272073cc12f520b8ec")==1,"exact V9 source seam")
    core.need(old.replace("ac447c00e2ee0a8f8af8b46464d230b4350c97546c89cd272073cc12f520b8ec",prior.HELPER_V8).encode()==core.read_regular(ROOT,"internal/db/managed_openai_a14_late_current_v9_composed_dormant.proposal.sql"),"exact V9 precondition composition only")
core.source_check=source_check
HELPER_A14="b731a4983b80b7c90fa95912c2de13bbdd33b289c6ffa2160b262923957dbbb7";helper=prior.helper;A02_V4=prior.A02_V4;OLD_A02=prior.OLD_A02;A13_V8_PINS=prior.A13_V8_PINS;ROUTED_RUNTIME_PINS=prior.ROUTED_RUNTIME_PINS
if sum(sig==helper and h==prior.HELPER_V8 for sig,h,_,_,_ in V4.EXACT_PINS)!=1:raise RuntimeError("exact V8 helper required")
V4.EXACT_PINS=tuple((sig,HELPER_A14 if sig==helper else h,d,w,r) for sig,h,d,w,r in V4.EXACT_PINS)
REPLACED={'snapshot_v1.manifest_transport_catalog()': '5b86336896081dfb38ac24832c26b6aa78d987fb6cebae02f295931ea70831b3', 'snapshot_v1.manifest_launch_prerequisites()': '35650e9198408b2ef5ca42a6182eb923f330a1dd7ff6ba3a66cb9a06e7110d6e', 'snapshot_v1.broker_metadata_prerequisites()': '7dd2503bd4ce73812ab78c0723827e16644f91e6cbec7dacaf5180a4e876c544'}
EXACT_PINS=tuple((sig,REPLACED.get(sig,h),d,w,r) for sig,h,d,w,r in prior.EXACT_PINS)+(
 ("snapshot_v1.manifest_a14_derivation_pins()","7b975503a2b3cae5a7202a72a0e8b5351903ab1e39c1cac6cb7adacc2cc50519",False,"s",None),
 ("snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)","7823b71d999367de8838e857e4571f11d50b0723728facc2d4a59f42aef1c4df",False,"v",None),)
GUARDS=prior.GUARDS+("snapshot_v1.a14_stage_launch_prereqs()","snapshot_v1.a14_stage_broker_prereqs()","snapshot_v1.stage_a14_wire_prereqs()")
A14_PRIVATE=("snapshot_v1.observe_stage_a14_launch(text,text,text,text,bigint,text,text)","snapshot_v1.consume_stage_a14_broker(text,text,text,text,bigint,bigint,bytea)")+tuple("snapshot_v1.stage_a14_"+n+"(text,text,text,text,bigint,bigint,bytea,text,text,text)" for n in ("arm_dispatch","admit_wire","committed_wire_current","finish_wire_unknown","wire_authority"))
WIRE_PRIVATE=prior.WIRE_PRIVATE+A14_PRIVATE
A14_TABLES=("snapshot_v1.manifest_a14_late_source","snapshot_v1.manifest_a14_late_source_revoked")+tuple("snapshot_v1.manifest_a14_stage_launch_"+n for n in ("binding","approval","revoked","observed"))+tuple("snapshot_v1.manifest_a14_stage_broker_"+n for n in ("binding","disabled","request","consumed"))+tuple("snapshot_v1.manifest_stage_a14_"+n for n in ("send_enable","dispatch_scope","wire_admission"))
WIRE_TABLES=prior.WIRE_TABLES+A14_TABLES
GM_TABLES=prior.GM_TABLES;GM_SCHEMAS=prior.GM_SCHEMAS;BROKER_TABLES=prior.BROKER_TABLES;BROKER_RPCS=prior.BROKER_RPCS;CONSUME=prior.CONSUME;GM_RECORD=prior.GM_RECORD
def terminal(db,pw):
    # Exact inherited metadata terminal, then the full A02 terminal invariants
    # with the separately verified V6 helper and exact A13 route pins.
    prior.prior.prior.prior._original_terminal(db,pw)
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
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
        AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(ADDED),)).fetchone()==(len(ADDED),),"A13 principals dormant")
    for schema in GM_SCHEMAS:
        core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
             AND NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace=n.oid AND a.grantee<>p.proowner)
             FROM pg_namespace n WHERE n.nspname=%s AND pg_get_userbyid(n.nspowner)='snapshot_owner' """,(schema,)).fetchone()==(True,),"all new GM schema and RPC ACL owner-only")
    core.need(db.execute("""SELECT count(*)=3 FROM pg_trigger WHERE tgname IN ('zz_gm_openai_grant_stopped','zz_gm_openai_dispatch_stopped','zz_gm_openai_deepseek_stopped')
         AND tgfoid=to_regprocedure('snapshot_v1.gm_managed_openai_attempt_stopped()') AND tgenabled='O' AND NOT tgisinternal""").fetchone()==(True,),"GM execution hard stops")
    core.need(db.execute("SELECT NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_job','UPDATE') AND NOT has_table_privilege('gm_hold_writer','snapshot_v1.queue_event','INSERT')").fetchone()==(True,),"GM broker no direct queue write")


    # Both inherited V8 and V9 claim worker startup pins mismatch the final route by design.
    from internal.runtime import managed_openai_four_late_v9_a14_claim_worker_rpc as v9
    for w in (prior.worker,v9):
        for stage in ("A01","A02","A13","A14"):
            matches=[h for sig,h,_,_,_ in w.pin_specs(stage) if sig==helper]
            core.need(len(matches)==1 and matches[0]!=HELPER_A14,"known incompatible worker HOLD")
    core.need(db.execute("SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname='role_attempt_runtime'").fetchone()==(True,),"worker runtime dormant")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_A14_COMPOSED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI A14 composed dormant schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
