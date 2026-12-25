#!/usr/bin/env python3
"""Fresh distinct V4 plus A02 broker metadata and GM durable ledger; no launch."""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_openai_v4_install_review.py"
raw=BASE.read_bytes()
PRIOR_BLOB="deb21d251a1ea2b2b543b6475a3bfde8bcfc6d2c"
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=PRIOR_BLOB:
    raise RuntimeError("exact prior V4 profile required")
spec=importlib.util.spec_from_file_location("_smarton_openai_metadata_v4_profile",BASE)
prior=importlib.util.module_from_spec(spec);sys.modules[spec.name]=prior;spec.loader.exec_module(prior)
core=prior.core
EXTRA_ROLES=frozenset(("customer_strategy_stage_transport_broker","gm_openai_storage_reader"))
NEW_ROLES=prior.NEW_ROLES|EXTRA_ROLES
if EXTRA_ROLES & core.FINAL:raise RuntimeError("metadata role overlap")
GUARDS=prior.GUARDS+("snapshot_v1.stage_broker_prereqs()","gm_openai_materialize_v1.pins()",
    "gm_openai_materialize_v1.role_exact('gm_plan_projector')","gm_openai_materialize_v1.role_exact('gm_openai_storage_reader')")
A02_V4=prior.A02_V4;HELPER_V4=prior.HELPER_V4;OLD_A02=prior.OLD_A02
core.SCOPE="SMARTON_FRESH_OPENAI_METADATA_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_metadata_prospective_boundary"
core.EXTRA=core.EXTRA|EXTRA_ROLES;core.FINAL=core.FINAL|EXTRA_ROLES
core.PINS=dict(core.PINS,**{
    "deploy/smarton/customer_strategy_openai_v4_install_review.py":PRIOR_BLOB,
    "internal/runtime/provider_openai_a02_stage_broker_review.py":"3e53cc77958b0c8ec895f08537af057337021ebc",
    "internal/runtime/gm_commitment_broker_proposal.py":"e6ab0a6ed004b4c4719c11ec49da8e70bc23d3d9",
    "internal/runtime/gm_openai_materialize_review.py":"9b9099035773688a3804a2a2998845fe53a07d26"})
p=list(core.PROPOSALS)
def pos(n):return next(i for i,x in enumerate(p) if x[0]==n)
i=pos(prior.GM_RAW_SQL)+1
p[i:i]=[
    ("gm_openai_materialize_v1.proposal.sql","7db862ac7e8beb615c789781a90c2ee2373d046df4d982b62c1a225021e12382",core.ADMIN),
    ("gm_openai_commitment_record_v1.proposal.sql","9a8e59dc7d82ebc1ed9df3946dd65619940ece2466e83cbc41967273d22ab320",core.ADMIN)]
p.insert(pos(prior.LAUNCH_SQL)+1,("customer_strategy_manifest_openai_a02_stage_broker.proposal.sql","2ec988cdd76668554891569fc2aa32c85b0172e250f8a522d3ae6d98a10b0340",core.ADMIN))
core.PROPOSALS=tuple(p);core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],"initial":sorted(core.INITIAL),
    "final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),"pins":core.PINS,
    "metadataInstallerSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_metadata_install_review.py")).hexdigest()})
_original_terminal=core.terminal
BROKER_RPCS=("snapshot_v1.request_stage_a02_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)",
    "snapshot_v1.mark_stage_a02_broker_unknown(text,text,text,bigint,text)")
CONSUME="snapshot_v1.consume_stage_a02_broker(text,text,text,text,bigint,bigint,bytea)"
GM_RECORD="gm_openai_commitment_v1.record_exact(text,text,text,text,text,bigint)"
GM_TABLES=("gm_openai_materialize_v1.source_marker","gm_openai_materialize_v1.registration",
    "gm_openai_materialize_v1.profile_emission","gm_openai_materialize_v1.file_receipt","gm_openai_commitment_v1.commitment")
BROKER_TABLES=tuple("snapshot_v1.manifest_stage_broker_"+n for n in ("binding","disabled","request","consumed","unknown"))
def terminal(db,pw):
    _original_terminal(db,pw)
    for g in GUARDS[len(prior.GUARDS):]:core.need(db.execute("SELECT "+g).fetchone()==(True,),"metadata terminal guard "+g)
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
        AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(EXTRA_ROLES),)).fetchone()==(len(EXTRA_ROLES),),"metadata extra authority dormant")
    for rel in GM_TABLES+BROKER_TABLES:
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty materialization or metadata ledger")
        core.need(db.execute("""SELECT c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          FROM pg_class c WHERE c.oid=to_regclass(%s)""",(rel,)).fetchone()==(True,),"metadata and GM ledger exact private table ACL")
    core.need(db.execute("""SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','gm_raw_openai_purpose_v1','gm_openai_materialize_v1','gm_openai_commitment_v1')
        AND has_function_privilege('customer_strategy_stage_transport_broker',p.oid,'EXECUTE')""").fetchone()==(2,),"exactly two dormant stage metadata RPCs")
    for sig in BROKER_RPCS:
        core.need(db.execute("SELECT has_function_privilege('customer_strategy_stage_transport_broker',to_regprocedure(%s),'EXECUTE')",(sig,)).fetchone()==(True,),"exact stage broker metadata grant")
    core.need(db.execute("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
        FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(CONSUME,)).fetchone()==(True,),"stage consume stays private until wire")
    core.need(db.execute("""SELECT p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
       AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
       AND has_function_privilege('gm_plan_projector',p.oid,'EXECUTE')
       AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
        AND NOT(a.grantee=to_regrole('gm_plan_projector')::oid AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
       FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(GM_RECORD,)).fetchone()==(True,),"GM record exact scoped projector only")
core.terminal=terminal
if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_METADATA_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI metadata prospective review approval required",file=sys.stderr);raise SystemExit(1)
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI metadata schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
