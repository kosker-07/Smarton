"""Exact offline prospective host inventory/rejection proof; no runtime access."""
from copy import deepcopy
import importlib.util,json,os
from pathlib import Path
import subprocess,sys,tempfile

ROOT=Path(__file__).resolve().parents[2]
SCRIPT=ROOT/"deploy/smarton/customer_strategy_ga4_host_review.py"
spec=importlib.util.spec_from_file_location("host_review",SCRIPT)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
CHECKS=[]
def check(name,condition):
    if name in CHECKS or not condition:raise AssertionError(name)
    CHECKS.append(name)

def rejected(name,call):
    try:call()
    except (m.Rejected,OSError,ValueError,TypeError):check(name,True)
    else:raise AssertionError(name+" unexpectedly admitted")

def main():
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("GITHUB_REPOSITORY")!="kosker-07/Smarton":
        raise RuntimeError("exact disposable checkout only")
    doc=m.manifest_load(ROOT);res=m.validate(doc,ROOT)
    check("exact_prospective_inventory_pins",res=={"reviewValid":True,"services":14,"directSourcePins":75,
        "transitiveSchemaPins":69,"readerRoles":19,"ga4Roles":6,"runtimeEvidenceVerified":False,
        "activationAuthorized":False,"productionReady":False})
    svc=doc["services"]
    check("all19_reader_no_writer_authority",svc["customer-reader"]["databaseRoles"]==m.READER_ROLES and
          len(svc["customer-reader"]["protectedVariableNames"])==62 and "vault_writer" not in m.READER_ROLES)
    check("new_split_gateway_not_old_v4",svc["openai-key-enrollment"]["dockerfile"]=="Dockerfile.strategy-customer-key-enrollment" and
          svc["openai-key-enrollment"]["databaseRoles"]==["vault_writer"])
    check("exact_six_ga4_roles",sorted(r for k,v in svc.items() if k.startswith("ga4-") for r in v["databaseRoles"])==m.GA4_ROLES)
    check("three_distinct_role_processes",[(svc["ga4-"+k]["runtimeUser"],svc["ga4-"+k]["supplementaryGroups"]) for k in ("source","audit","append")]
          ==[("1185:1185",[1188]),("1186:1186",[1188]),("1187:1187",[1188])])
    check("only_source_google_mount",["google-service.json" in svc["ga4-"+k]["protectedMounts"][0]["files"] for k in ("source","audit","append")]==[True,False,False])
    check("no_guessed_production_consent_images",all(svc[k]["dockerfile"] is None for k in
          ("business-db","ga4-consent-identity-db","ga4-consent-issuer","ga4-consent-surface-operator","identity-edge")))
    check("no_public_or_auto_activation",all(not s["automaticDeployment"] and not s["publicPorts"] and not s["activationAuthorized"] for s in svc.values()))
    check("startup_hba_old_profile_hold",doc["hostSupervision"]["old020Ga4ProductInstallerReusable"] is False and
          doc["hostSupervision"]["strategyAlternateProfileCoInstall"] is False)
    check("distinct_fresh_volume_slots",len({s["freshPersistentVolumeSlot"] for s in svc.values() if s["freshPersistentVolumeSlot"]})==3)
    check("read_only_source_ipc",svc["ga4-source"]["sharedIPC"]["readOnly"] is True and
          svc["ga4-audit"]["sharedIPC"]["readOnly"] is False and svc["ga4-append"]["sharedIPC"]["readOnly"] is False)
    def mutation(name,fn):
        copy=deepcopy(doc);fn(copy);rejected(name,lambda:m.validate(copy,ROOT))
    def field(name,*path_value):
        *path,value=path_value
        def change(x):
            for p in path[:-1]:x=x[p]
            x[path[-1]]=value
        mutation(name,change)
    field("production_ready_denied","productionReady",True)
    field("activation_denied","activationAuthorized",True)
    field("boolean_number_alias_denied","reviewOnly",1)
    field("owner_db_reuse_denied","hostSupervision","ownerDatabaseReuse",True)
    field("old_volume_adoption_denied","hostSupervision","oldProductVolumeReuse",True)
    field("reader_role_truncation_denied","services","customer-reader","databaseRoles",m.READER_ROLES[:14])
    field("reader_writer_credential_denied","services","customer-reader","databaseRoles",m.READER_ROLES+["vault_writer"])
    field("old_key_gateway_denied","services","openai-key-enrollment","dockerfile","Dockerfile.customer-key-enrollment")
    field("shared_deepseek_writer_denied","services","openai-key-enrollment","databaseRoles",["vault_writer","deepseek_vault_writer"])
    field("raw_provider_enable_denied","services","customer-reader","candidateNonsecretEnvAfterIndependentApproval","SMARTON_DELIVERY_AUTHORIZED","1")
    field("source_wrong_uid_denied","services","ga4-source","runtimeUser","1186:1186")
    field("audit_excess_group_denied","services","ga4-audit","supplementaryGroups",[1188,0])
    field("audit_google_key_denied","services","ga4-audit","protectedMounts",[{**svc["ga4-audit"]["protectedMounts"][0],"files":m.SOURCE_FILES}])
    field("audit_external_egress_denied","services","ga4-audit","onlyAllowedUpstreams",m.SOURCE_EGRESS)
    field("writable_source_secret_denied","services","ga4-source","protectedMounts",[{**svc["ga4-source"]["protectedMounts"][0],"readOnly":False}])
    field("source_writable_ipc_denied","services","ga4-source","sharedIPC","readOnly",False)
    field("automatic_restart_denied","services","ga4-source","restartPolicy","always")
    field("public_database_denied","services","business-db","publicPorts",[5432])
    field("host_network_denied","hostSupervision","hostNetworkForbidden",False)
    field("arbitrary_egress_denied","hostSupervision","allowedSourceEgressAfterActualReadOnlyApproval",["*:443"])
    field("native_generic_realm_denied","services","ga4-consent-issuer","separateRealm","smarton-customers")
    field("native_public_admin_denied","hostSupervision","hostRouting","identity","publicAdmin",True)
    field("wildcard_identity_route_denied","hostSupervision","hostRouting","identity","wildcardRealm",True)
    field("old_schema_installer_denied","hostSupervision","old020Ga4ProductInstallerReusable",True)
    field("alternate_schema_coinstall_denied","hostSupervision","strategyAlternateProfileCoInstall",True)
    field("wrong_migration_order_denied","hostSupervision","businessDbPhaseOrder",list(reversed(doc["hostSupervision"]["businessDbPhaseOrder"])))
    field("broker_send_denied","dormantAuthority","managedWorkerAndBroker","providerSend",True)
    field("automatic_deployment_denied","services","customer-reader","automaticDeployment",True)
    field("mutable_image_guess_denied","services","ga4-source","immutableImageId","latest")
    field("stale_source_digest_denied","sourcePins","internal/runtime/ga4_core_peer.py","0"*40)
    # Read the exact reviewed checkout into a disposable minimal tree and
    # mutate only that copy; no shared checkout modification.
    with tempfile.TemporaryDirectory(prefix="host-review-negative-") as td:
        r=Path(td)
        paths=set(m.PINS)
        for v in m.literal(m.read_regular(ROOT,"internal/db/migration_authority.py"),"_PLAN"):paths.add("internal/db/"+v[1])
        for v in m.literal(m.read_regular(ROOT,"deploy/smarton/customer_strategy_schema_plan.py"),"STAGES"):paths.add("internal/db/"+v[0])
        paths.add(m.MANIFEST)
        for path in paths:
            f=r/path;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(m.read_regular(ROOT,path,262144 if path==m.MANIFEST else 2<<20))
        check("isolated_minimal_exact_source",m.validate(m.manifest_load(r),r)==res)
        f=r/m.MANIFEST;original=f.read_bytes()
        f.write_text('{"reviewOnly":true,"reviewOnly":true}')
        rejected("duplicate_json_field_denied",lambda:m.manifest_load(r));f.write_bytes(original)
        f=r/"internal/runtime/ga4_core_peer.py";original=f.read_bytes();f.write_bytes(original+b"\n")
        rejected("changed_boundary_blob_denied",lambda:m.validate(doc,r));f.write_bytes(original)
        f=r/"internal/db/002_snapshot_v1_up.sql";original=f.read_bytes();f.write_bytes(original+b"\n")
        rejected("changed_canonical_sql_denied",lambda:m.validate(doc,r));f.write_bytes(original)
        f=r/"internal/db/025_gm_evidence_readiness.proposal.sql";original=f.read_bytes();f.write_bytes(original+b"\n")
        rejected("changed_strategy_proposal_denied",lambda:m.validate(doc,r));f.write_bytes(original)
        f=r/"internal/runtime/ga4_core_peer.py";raw=f.read_bytes()
        target=f.with_name("symlink-target");target.write_bytes(raw);f.unlink();f.symlink_to(target)
        rejected("symlink_pin_denied",lambda:m.validate(doc,r));f.unlink();f.write_bytes(raw)
        check("all_mutations_restored_exact",m.validate(doc,r)==res)
    p=subprocess.run([sys.executable,str(SCRIPT),"--source-root",str(ROOT),"--activation"],capture_output=True,timeout=30)
    check("activation_cli_always_hold",p.returncode==78 and json.loads(p.stdout)==res)
    print(json.dumps({"checks":CHECKS,"passed":len(CHECKS),"failed":0,"sourcePins":res["directSourcePins"],
        "transitiveSchemaPins":res["transitiveSchemaPins"],"services":res["services"],"runtimeEvidenceVerified":False,
        "activationAuthorized":False,"productionReady":False,"actualProviderCalls":0},sort_keys=True))
if __name__=="__main__":main()
