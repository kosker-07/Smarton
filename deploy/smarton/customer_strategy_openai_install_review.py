#!/usr/bin/env python3
"""Fixed DISTINCT prospective OpenAI schema installer review.

Reuses the exact separately verified local-peer journal engine in a private
module instance. Never imports or modifies the live/base module state. The
OpenAI profile has its own marker/schema/plan digest and cannot adopt or
co-install the base managed DeepSeek runtime profile. No send, key, worker,
reviewer login or production activation granted.
"""
from hashlib import sha1,sha256
import importlib.util,os,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
BASE=ROOT/"deploy/smarton/customer_strategy_ga4_install_review.py"
raw=BASE.read_bytes()
BASE_BLOB="f3c9b17ac6c7d4c410d33101d01e371a735882b1"
if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=BASE_BLOB:
    raise RuntimeError("exact base local-peer journal engine required")
spec=importlib.util.spec_from_file_location("_smarton_openai_prospective_install_engine",BASE)
core=importlib.util.module_from_spec(spec);sys.modules[spec.name]=core;spec.loader.exec_module(core)
SHA={
    "customer_strategy_manifest_openai_metadata_v1.proposal.sql": "c67e6ada240d987455feb8c6e9e7a223865d758daeae49e36522c589b3f8c64e",
    "customer_strategy_manifest_a13_openai_derivation.proposal.sql": "2c4003fbec53677cd12a7007e66e097fed7751de22e00b403eb8ff979bf83536",
    "customer_strategy_manifest_a13_openai_runtime.proposal.sql": "ae16c0392ff0e199e3e2ef055b25533c50a8f028d46e2cc0255d40fca7484b46",
    "customer_strategy_manifest_a01_openai_derivation.proposal.sql": "cb545f8d1e2646249f4e3c3fd86b5883d3786f286ac30525b52a9030e8d9383c",
    "customer_strategy_manifest_a01_openai_runtime.proposal.sql": "7e441a525e3bbc639ae6aac529feb5a470894bb8106229b1bf5e7c62bfa574c7",
    "customer_strategy_manifest_a02_openai_derivation.proposal.sql": "3474e2eff7c5f26b7cf78c871bf1b03b47a25742727dcedc4e4553e475700b68",
    "customer_strategy_manifest_a02_openai_runtime.proposal.sql": "27d326957bf064b39a0c715369e8599c4e3184330fd2de6db1cdecf26fc1f3d3",
    "customer_strategy_manifest_a14_openai_hold_bridge.proposal.sql": "ea83801459f98275626da94c67daf2ed6d819bc83cd8fa6d58dcf83fdd661171",
    "customer_strategy_manifest_a14_form2.proposal.sql": "2110dcc0ed5756ed93e8e36bb6b4ba1f788abd58169bbd29c802ac567886d4f2",
    "customer_strategy_manifest_a14_openai_derivation.proposal.sql": "6cf145a169a02e7f823d44086ef41c944017c7e364a7f2c87f70ab656dacb563",
    "gm_commitment_form2_current_v1.proposal.sql": "1d0e690caa38e20cee1e9ef367739ea733ee8f63ed9a82a2417bffeb149787bc",
    "gm_managed_openai_plan_v1.proposal.sql": "f440bd7dc6e9ca96c6dcfa9083558c9c0a6537863e6ba1787703e8b138c92862",
    "attempt_worker_rpc_current_fence.proposal.sql": "78adc3a9252fad40639b9c3e72bb014b2c001ba5efa141fb7f71329d429767a2",
    "managed_openai_four_attempt_worker_current_v3.proposal.sql": "69734a008ced662c1ddff3a682d8aa539bce5e9d8b6947a1f62f9300d07bade1",
    "customer_strategy_manifest_openai_transport_deny.proposal.sql": "8d7b8338e07b549e350b9f96d372e00b8112d7f56138ada9848155d433a7285d",
    "customer_strategy_manifest_openai_launch_observation.proposal.sql": "063e59466ca0ccaba489a8c7b5d3e87a5cd2078c4ae02926034df4960d0778c5",
    "customer_strategy_manifest_openai_broker_capability.proposal.sql": "cb969e93099815c1bf10dbe79da1130e947f9f016ed565ea6ec2c30fe8ef9b5a",
    "customer_strategy_manifest_openai_broker_consumed_current.proposal.sql": "bfdc5327f4bad9b0d3f2c75c89ba7be3232d5fb6cd5d5e6bdb1e11bb2fd88f3d",
    "customer_strategy_manifest_openai_broker_dispatch_scope.proposal.sql": "cde5b495b0c758ee3ff22fd1a85bfbc274bb96299321f515d64b6ccb442b445c",
    "customer_strategy_manifest_openai_broker_wire_admission.proposal.sql": "e7b40b251c89a8d76dbcb96627c20c14a5adc07ad8e3387b475175e59e12f81f",
    "customer_strategy_manifest_openai_a01_response_review.proposal.sql": "2edd99ac154ce0eda395c6dd0988434163d0e94d102578be2cafb07bd8bb6610",
    "customer_strategy_manifest_a02_openai_late_source.proposal.sql": "44f79ff527aaf1528055d522b0f45c62f01798dc759c4782db0ba00cf5296161",
    "customer_strategy_broker_status_v1.proposal.sql": "371f1b0247120c839b00a6184642b9d8896c6e5c5dea175b8eae323d7de55bab",
    "gm_commitment_enrollment_v1.proposal.sql": "723a7e1e3f8a0ddeb63bef3e9a4ab0b88c528c5844b2812e9e43a39739bbbbb2",
    "gm_custody_enrollment_v1.proposal.sql": "63bbeebcc94817841f3b97d82c6c6658e948c0ea6c1a5cdb8fa5d1b0547b7890",
    "gm_commitment_profile_parity_v1.proposal.sql": "4806be71d9f265fd9e066e0b7de7e008935f36d8a42f405395385470b00dfafa",
    "gm_commitment_tx_witness_v1.proposal.sql": "c85e69bcc7968fb271304141d57157224988c38808a45a4b000498818e7b0cb3",
    "gm_commitment_full_source_parity_v1.proposal.sql": "ceaf972708c7f4283a5bad45cc0aadfb822ca5c23d175db7990041f6c2264db2"
}
EXCLUDE=frozenset((
 "customer_strategy_manifest_a01_derivation.proposal.sql",
 "customer_strategy_manifest_a02_derivation.proposal.sql",
 "customer_strategy_manifest_a13_derivation.proposal.sql",
 "customer_strategy_manifest_a14_hold_bridge.proposal.sql",
 "customer_strategy_manifest_a14_form2.proposal.sql",
 "customer_strategy_manifest_a14_derivation.proposal.sql",
 "customer_strategy_manifest_a01_runtime.proposal.sql",
 "customer_strategy_manifest_a02_runtime.proposal.sql",
 "customer_strategy_manifest_a13_runtime.proposal.sql",
 "customer_strategy_manifest_transport_deny.proposal.sql",
))
COMMON=tuple(x for x in core.PROPOSALS if x[0] not in EXCLUDE)
if {x[0] for x in core.PROPOSALS}-EXCLUDE!={x[0] for x in COMMON} or len(core.PROPOSALS)-len(COMMON)!=10:
    raise RuntimeError("exact managed profile replacement list")
# Common canonical union includes legacy DeepSeek primitives because the exact
# OpenAI fixtures also use them. Excluded are the original managed-stage
# derivation/current/transport proposals (and the old A14 form2 position).
GM_SOURCE=(
 "gm_commitment_enrollment_v1.proposal.sql","gm_custody_enrollment_v1.proposal.sql",
 "gm_commitment_profile_parity_v1.proposal.sql","gm_commitment_tx_witness_v1.proposal.sql",
 "gm_commitment_full_source_parity_v1.proposal.sql",
)
OPENAI_STAGES=(
 "customer_strategy_manifest_openai_metadata_v1.proposal.sql",
 "customer_strategy_manifest_a13_openai_derivation.proposal.sql",
 "customer_strategy_manifest_a13_openai_runtime.proposal.sql",
 "customer_strategy_manifest_a01_openai_derivation.proposal.sql",
 "customer_strategy_manifest_a01_openai_runtime.proposal.sql",
 "customer_strategy_manifest_a02_openai_derivation.proposal.sql",
 "customer_strategy_manifest_a02_openai_runtime.proposal.sql",
 "customer_strategy_manifest_a14_openai_hold_bridge.proposal.sql",
 "customer_strategy_manifest_a14_form2.proposal.sql",
 "customer_strategy_manifest_a14_openai_derivation.proposal.sql",
)
GM_META=("gm_commitment_form2_current_v1.proposal.sql","gm_managed_openai_plan_v1.proposal.sql")
BROKER=(
 "managed_openai_four_attempt_worker_current_v3.proposal.sql",
 "customer_strategy_manifest_openai_transport_deny.proposal.sql",
 "customer_strategy_manifest_openai_launch_observation.proposal.sql",
 "customer_strategy_manifest_openai_broker_capability.proposal.sql",
 "customer_strategy_manifest_openai_broker_consumed_current.proposal.sql",
 "customer_strategy_manifest_openai_broker_dispatch_scope.proposal.sql",
 "customer_strategy_manifest_openai_broker_wire_admission.proposal.sql",
 "customer_strategy_manifest_openai_a01_response_review.proposal.sql",
 "customer_strategy_manifest_a02_openai_late_source.proposal.sql",
 "customer_strategy_broker_status_v1.proposal.sql",
)
NEW_ROLES=frozenset(("customer_strategy_openai_metadata_reader","customer_strategy_launch_reviewer","customer_strategy_transport_broker",
 "gm_plan_projector","gm_plan_owner_approver","gm_plan_source_approver","customer_strategy_gm_custody_approver","customer_strategy_gm_custody_reader"))
if NEW_ROLES & core.FINAL:raise RuntimeError("alternate role overlap")
core.SCOPE="SMARTON_FRESH_OPENAI_STRATEGY_GA4_SCHEMA_REVIEW_V1"
core.SCHEMA="smarton_openai_prospective_boundary"
core.EXTRA=core.EXTRA|NEW_ROLES
core.FINAL=core.FINAL|NEW_ROLES
core.PINS=dict(core.PINS,**{"deploy/smarton/customer_strategy_ga4_install_review.py":BASE_BLOB})
core.PROPOSALS=COMMON+tuple((n,SHA[n],core.ADMIN) for n in (*GM_SOURCE,*OPENAI_STAGES,*GM_META,*BROKER))
core.STEPS=core.plan()
core.PLAN_SHA=core.digest({"scope":core.SCOPE,"steps":[s.__dict__ for s in core.STEPS],
    "initial":sorted(core.INITIAL),"final":sorted(core.FINAL),"credentials":sorted(core.CREDENTIAL_ROLES),
    "pins":core.PINS,"baseInstallerBlob":BASE_BLOB,"alternateInstallerSourceSha256":sha256(core.read_regular(ROOT,"deploy/smarton/customer_strategy_openai_install_review.py")).hexdigest()})

_original_terminal=core.terminal
GUARDS=(
 "snapshot_v1.manifest_a01_runtime_pins()","snapshot_v1.manifest_a01_runtime_seams()",
 "snapshot_v1.manifest_a02_runtime_pins()","snapshot_v1.manifest_a02_runtime_seams()",
 "snapshot_v1.manifest_a13_runtime_pins()","snapshot_v1.manifest_a13_runtime_seams()",
 "snapshot_v1.manifest_a14_derivation_pins()","snapshot_v1.manifest_a14_derivation_seams()",
 "snapshot_v1.manifest_transport_catalog()","snapshot_v1.manifest_launch_prerequisites()",
 "snapshot_v1.broker_metadata_prerequisites()","snapshot_v1.broker_wire_prereqs()",
 "snapshot_v1.managed_a01_response_prereqs()","gm_managed_openai_v1.pins()",
)
PRIVATE_RPCS=(
 "snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)",
 "snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)",
 "snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)",
 "snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)",
)
def diagnostic(label):
    if os.environ.get("SMARTON_OPENAI_SCHEMA_DIAGNOSTIC_FIXTURE_ONLY")=="yes":
        print("OPENAI_DIAGNOSTIC "+label,file=sys.stderr,flush=True)
def terminal(db,pw):
    _original_terminal(db,pw)
    diagnostic("base-terminal-pass")
    for guard in GUARDS:
        result=db.execute("SELECT "+guard).fetchone()==(True,)
        diagnostic(guard+"="+str(result))
        core.need(result,"alternate terminal guard "+guard)
    diagnostic("all-guard-functions-pass")
    core.need(db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
         FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.role_attempt_current(text,text,text,text,bigint)')""").fetchone()==
         ("fec8107d8f6126218e15a7680400b78cc6f149025f74c4b87f7b7e60b921f3b2",),"four-stage exact current body")
    diagnostic("four-stage-body-pass")
    for sig in PRIVATE_RPCS:
        diagnostic("private "+sig)
        core.need(db.execute("""SELECT p.oid IS NOT NULL AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
            FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(sig,)).fetchone()==(True,),"private broker/receipt RPC ungranted")
    diagnostic("private-rpcs-pass")
    core.need(db.execute("""SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL
       AND NOT has_database_privilege(oid,'smarton','CONNECT')""",(sorted(NEW_ROLES),)).fetchone()==(len(NEW_ROLES),),"alternate authorities all dormant")
    # Metadata existence never becomes provider/output/customer authority.
    relations=("snapshot_v1.managed_openai_review_binding","snapshot_v1.manifest_launch_approval",
        "snapshot_v1.manifest_broker_binding","snapshot_v1.manifest_broker_request","snapshot_v1.manifest_broker_consumed",
        "snapshot_v1.manifest_broker_send_enable","snapshot_v1.manifest_broker_dispatch_scope",
        "snapshot_v1.manifest_broker_wire_admission","snapshot_v1.manifest_broker_response_observed",
        "snapshot_v1.manifest_broker_response_reviewed","gm_commitment_v1.enrollment","snapshot_v1.manifest_a02_late_source")
    for rel in relations:
        diagnostic("empty "+rel)
        core.need(db.execute("SELECT count(*) FROM "+rel).fetchone()==(0,),"empty alternate authority")
core.terminal=terminal

_exact_execute=core.execute_step
def tracked_execute(db,i,nonce,pw):
    try:return _exact_execute(db,i,nonce,pw)
    except BaseException as exc:
        # Bounded redacted phase identity only, no SQL/credentials/raw rows.
        print("OPENAI_PHASE_HOLD "+core.STEPS[i].name, file=sys.stderr,flush=True)
        diagnostic("exception "+type(exc).__name__+" SQLSTATE="+str(getattr(exc,"sqlstate",None)))
        if isinstance(exc,core.Rejected):diagnostic("rejected "+str(exc))
        primary=getattr(getattr(exc,"diag",None),"message_primary",None)
        if type(primary) is str and re.fullmatch(r"[a-zA-Z0-9 _().,:-]{1,160}",primary) and any(x in primary.lower() for x in ("does not exist","column","function","relation","prerequisite","exact","permission denied")):
            diagnostic("sql "+primary)
        raise
core.execute_step=tracked_execute

if __name__=="__main__":
    if os.environ.get("SMARTON_OPENAI_PROSPECTIVE_SCHEMA_REVIEW_APPROVED")!="1":
        print("OpenAI prospective review approval required",file=sys.stderr);raise SystemExit(1)
    # Internal reuse only after explicit distinct alternate-profile approval.
    os.environ["SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED"]="1"
    try:core.main()
    except BaseException as exc:
        reason=str(exc) if isinstance(exc,core.Rejected) and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",str(exc)) else getattr(exc,"sqlstate",None)
        print("SMARTon prospective OpenAI schema operator rejected"+(" ("+reason+")" if type(reason) is str and re.fullmatch(r"[a-zA-Z0-9 _().-]{1,100}",reason) else ""),file=sys.stderr)
        raise SystemExit(1)
