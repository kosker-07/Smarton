"""Read-only marketing role coverage inventory; never a role runner or release gate.

Checks the actual reviewed skill loader, exact role envelopes, existing startup
registry, strategy SQL mappings, canonical artifact receipt producer whitelist,
and separate engineering queue. Does not load credentials or construct provider
clients, queue jobs, use network, generate artifacts, or claim active workers.
"""
from __future__ import annotations
from hashlib import sha256
from pathlib import Path
import json,re,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from internal.skills.loader import ReviewedSkillLoader,ContractDenied
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.role_rules import ROLE_RULES
from internal.skills.role_envelope import RoleJob
from internal.skills.model_output import OutputPolicy
from internal.runtime.worker_authority import _reviewed
from internal.runtime.role_process_preflight import PROCESS_ROLES,REVIEW_MANIFEST_SHA,StartupBlocked,manifest_roles,read_plan

ORDER=("GM",*(f"A{i:02d}" for i in range(1,16)))
STAGES=frozenset(("A01","A02","A13","A14","GM"))
PACKAGED=frozenset(("A01","A02","A14","GM"))
DRAFT_PRODUCERS=STAGES|{"A06"}

def exact_bytes(path):
    return (ROOT/path).read_bytes()

def verify():
    checks=[]
    def check(name,actual,expected=True):
        if actual!=expected or name in checks:raise AssertionError(name)
        checks.append(name)
    def denied(name,fn,kind,reason):
        try:fn()
        except kind as exc:check(name,str(exc),reason)
        else:raise AssertionError(name+" did not deny")
    docs=exact_bytes("docs/P04_AGENT_SKILL_PACK.md").decode()
    roster=dict(re.findall(r"^### (GM|A\d\d) — ([^\n]+)$",docs,re.M))
    check("documented_marketing_roster_exact",tuple(roster),ORDER)
    check("role_rules_exact_roster",set(ROLE_RULES),set(ORDER))
    engineering=json.loads(exact_bytes("docs/MVP_WORKER_QUEUE.json"))
    engineer_ids=[w["id"] for w in engineering["workers"]]
    check("engineering_roster_exact",engineer_ids,[f"D{i:02d}" for i in range(1,13)])
    check("engineering_count_separate",engineering["worker_count"],12)
    check("engineering_marketing_no_overlap",set(engineer_ids).isdisjoint(ORDER))
    check("engineering_queue_does_not_establish_running","do not mark ack or running from assignment" in engineering["rule"].lower())

    manifest,content=_reviewed()
    check("actual_runtime_manifest_pin",sha256(manifest).hexdigest(),REVIEWED_MANIFEST)
    entries=json.loads(manifest)["skills"]
    by_role={e["roles"][0]:e for e in entries}
    check("exact_one_reviewed_skill_per_role",(len(entries),set(by_role)),(16,set(ORDER)))
    audit=[]
    loader=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda event:audit.append(event) or True)

    dispatch=exact_bytes("internal/db/customer_strategy_dispatch_v1.proposal.sql").decode()
    strategy_manifest=exact_bytes("internal/db/customer_strategy_manifest_v1.proposal.sql").decode()
    def sql_stages(sql):return [frozenset(re.findall(r"'(GM|A\d\d)'",v)) for v in re.findall(r"stage text NOT NULL CHECK\(stage IN \(([^)]+)\)\)",sql)]
    check("canonical_dispatch_mapping_stages",sql_stages(dispatch),[STAGES])
    check("exact_manifest_mapping_stages",sql_stages(strategy_manifest),[STAGES])
    loop=re.search(r"FROM \(VALUES(.*?)\) x\(n,stage,before\)",dispatch,re.S)
    check("strategy_dispatch_emits_exact_five_stages",frozenset(re.findall(r"\(\d+,'(GM|A\d\d)'",loop.group(1))),STAGES)

    worker_processes={p.removesuffix("_WORKER") for p in PROCESS_ROLES if p.endswith("_WORKER")}
    check("exact_packaged_worker_processes",worker_processes,PACKAGED)
    review_manifest=exact_bytes("deploy/smarton/role-release-049.review.json")
    check("actual_startup_release_review_pin",sha256(review_manifest).hexdigest(),REVIEW_MANIFEST_SHA)
    check("actual_release_approval_absent",json.loads(review_manifest)["approvedReleaseCommit"],None)
    role_db_config=manifest_roles(review_manifest)
    check("actual_review_only_db_role_inventory",isinstance(role_db_config,dict))
    a13source=exact_bytes("internal/runtime/worker_authority.py").decode()
    check("canonical_a13_separate_specific_worker","authority.role!=\"A13\"" in a13source and "require_source_lineage=True" in a13source)

    receipts=exact_bytes("internal/db/009_artifact_receipts_up.sql").decode()
    beginning=receipts.index("IF NOT ((role_value='GM'")
    gate=receipts[beginning:receipts.index("THEN",beginning)]
    producer_kinds={}
    for role,choices,one in re.findall(r"role_value='(GM|A\d\d)' AND k\s*(?:IN \(([^)]*)\)|='([^']+)')",gate):
        producer_kinds[role]=sorted(re.findall(r"'([^']+)'",choices) if choices else [one])
    check("canonical_artifact_draft_producer_roles",set(producer_kinds),set(DRAFT_PRODUCERS))
    check("canonical_independent_verdict_is_separate","session_user='artifact_reviewer' AND op='review' AND role_value='A15'" in receipts)
    check("canonical_nine_missing_receipt_kinds",set(ORDER)-set(producer_kinds)-{"A15"},{"A03","A04","A05","A07","A08","A09","A10","A11","A12"})

    result=[]
    for i,role in enumerate(ORDER):
        e=by_role[role]
        contract=loader.load(role,e["skill"],e["version"],e["digest"])
        check(role+"_exact_reviewed_skill_role",(contract.role,contract.digest,contract.envelope.digest),(role,e["digest"],e["role_envelope_sha256"]))
        check(role+"_loader_allow_audit",(audit[-1]["decision"],audit[-1]["manifest_sha256"],audit[-1]["reviewer"]),("ALLOW",REVIEWED_MANIFEST,e["review"]["reviewer"]))
        wrong=ORDER[(i+1)%len(ORDER)]
        denied(role+"_cross_role_skill_denied",lambda:loader.load(wrong,e["skill"],e["version"],e["digest"]),ContractDenied,"skill_scope")
        check(role+"_loader_deny_audit",audit[-1]["decision"],"DENY")
        # No invented verified evidence: all 16 fail when their required
        # repository inputs are absent. This is a contract denial, not a run.
        denied(role+"_missing_required_evidence_denied",lambda:OutputPolicy(contract,frozenset(),frozenset(),frozenset(),frozenset({"gpt-primary"}),RoleJob("fixture",(),(),"fixture-actor")),ContractDenied,"required_artifact")
        process=dict(process=role+"_WORKER",tenant="fixture",subject="fixture-subject",actor="fixture-actor",database="scratch",
            job="fixture-job",generation=1,scopeGrant="fixture-scope",scopeGeneration=1,roleJobSHA256="a"*64,sourceManifestSHA256=REVIEW_MANIFEST_SHA)
        encoded=json.dumps(process).encode()
        if role in PACKAGED:
            check(role+"_review_only_process_plan_accepted",read_plan(encoded).process,role+"_WORKER")
        else:
            denied(role+"_not_registered_in_052_worker",lambda:read_plan(encoded),StartupBlocked,"unknown_process")
        scope=("managed_strategy_stage_local_chain_evidence" if role in STAGES else
               "five_language_copy_component_receipt_not_agent_run" if role=="A06" else
               "independent_review_receipt_not_autonomous_agent_run" if role=="A15" else
               "canonical_copy_and_verdict_consumer_only_missing_gm_input" if role=="A03" else
               "contract_only_for_this_managed_role_path")
        result.append({"role":role,"name":roster[role],"skill":e["skill"],"skill_sha256":contract.digest,
            "role_envelope_sha256":contract.envelope.digest,"required_inputs":[k for k,_,_,required in contract.envelope.inputs if required],
            "allowed_proposals":sorted(contract.allowed_proposals),"managed_strategy_stage":role in STAGES,
            "worker_startup_path":"canonical_A13_separate" if role=="A13" else "review_only_052" if role in PACKAGED else None,
            "canonical_draft_receipt_kinds":producer_kinds.get(role,[]),"review_receipt_only":role=="A15",
            "known_scoped_evidence":scope,"active_execution_verified":False})
    check("all_contract_loads_trace_audited",len(audit),2*len(ORDER))
    check("skill_proposal_counts_not_worker_activity",sum(r["managed_strategy_stage"] for r in result),5)
    check("role_worker_paths_do_not_imply_activation",all(not r["active_execution_verified"] for r in result))
    return {"scope":"exact read-only source inventory and reviewed contract checks, not role execution",
        "passed":len(checks),"checks":checks,"failed":0,"marketing_specialists":15,"marketing_gm":1,
        "engineering_configured_workers":12,"engineering_active_verified":False,"reviewed_role_contracts":16,
        "managed_strategy_stages":sorted(STAGES),"managed_strategy_specialists":4,"missing_managed_specialists":11,
        "canonical_draft_producer_roles":sorted(producer_kinds),"canonical_missing_specialist_draft_roles":sorted(set(ORDER)-set(producer_kinds)-{"A15"}),
        "actual_role_runs_this_check":0,"external_calls":0,"provider_calls":0,"production":False,
        "review_manifest_sha256":REVIEWED_MANIFEST,"roles":result}
if __name__=="__main__":print(json.dumps(verify(),sort_keys=True,ensure_ascii=True))
