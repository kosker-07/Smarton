"""Root-owned synthetic mount metadata + actual read-only reader container check."""
import json,os,stat,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from deploy.smarton.customer_host_protected_mount_review import verify,inventory,Reject
CHECKS=[]
def check(n,v):
    if not v or n in CHECKS:raise AssertionError(n)
    CHECKS.append(n)
def main():
    assert os.geteuid()==0 and (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("SMARTON_HOST_MOUNT_FIXTURE_ONLY"))==("true","kosker-07/Smarton","yes")
    image=sys.argv[1];assert len(sys.argv)==2 and image=="smarton-host-customer-reader:review"
    slots=inventory()
    with tempfile.TemporaryDirectory(prefix="smarton-host-mount-review-") as d:
        root=Path(d);root.chmod(0o700)
        for slot,(gid,mode,files) in slots.items():
            path=root/slot;path.mkdir(mode=0o700);os.chown(path,0,gid)
            for f,(u,g,m) in files.items():
                q=path/f;q.write_bytes(b"synthetic metadata marker only\n");os.chown(q,u,g);q.chmod(m)
            path.chmod(mode)
        result=verify(root)
        check("exact_root_metadata_inventory",result["metadata_reviewed_slots"]==6 and result["metadata_reviewed_files"]==34 and result["secret_values_read"] is False and result["activation_authorized"] is False)
        def rejected(n):
            try:verify(root)
            except Reject:check(n,True)
            else:raise AssertionError(n)
        f=root/"reader-key-route"/"gateway.key";f.chmod(0o444);rejected("wrong_mode_rejected");f.chmod(0o440)
        os.chown(f,0,42042);rejected("wrong_cross_role_gid_rejected");os.chown(f,0,65534)
        (root/"reader-key-route"/"unexpected").touch();rejected("extra_file_rejected");(root/"reader-key-route"/"unexpected").unlink()
        original=f.read_bytes();f.unlink();f.symlink_to(root/"openai-key-service"/"master.key");rejected("symlink_cross_role_rejected");f.unlink();f.write_bytes(original);os.chown(f,0,65534);f.chmod(0o440)
        extra=root/"outside-hardlink";os.link(f,extra);rejected("hardlink_rejected");extra.unlink()
        check("restored_exact_metadata",verify(root)==result)
        p=subprocess.run(["docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
            "--user","65534:65534","--mount","type=bind,source="+str(root/"reader-key-route")+",target=/run/smarton-key-gateway,readonly",
            "--entrypoint","/usr/bin/python3",image,"-I","-c",
            "import os,stat;from pathlib import Path;p=Path('/run/smarton-key-gateway');assert os.geteuid()==65534;assert set(x.name for x in p.iterdir())=={'gateway.key','gateway.pem','route.json','server-ca.pem'};assert all((x.stat().st_uid,x.stat().st_gid,stat.S_IMODE(x.stat().st_mode))==(0,65534,0o440) for x in p.iterdir());assert not os.access(p/'gateway.key',os.W_OK);assert not Path('/run/secrets/smarton-strategy-key-enrollment').exists();assert not Path('/run/smarton-signed-a01-review').exists();print('HOLD_MOUNT_ONLY')"],capture_output=True,timeout=30)
        check("actual_reader_only_mount_no_vault_broker",p.returncode==0 and p.stdout.strip()==b"HOLD_MOUNT_ONLY")
        # Existing six-service review Compose stays unchanged and must never
        # be used as the prospective 115 DB launcher.
        legacy=root/"legacy-compose";legacy.mkdir(mode=0o700)
        for name in ("customer-db-runtime.env","customer-reader.env","key-enrollment.env","identity-db-runtime.env","identity-issuer.env","identity-edge.env","offboard-approver.env","offboard-executor.env","offboard-auditor.env"):
            (legacy/name).write_text("");(legacy/name).chmod(0o400)
        env={**os.environ,"SMARTON_CUSTOMER_SUPERVISOR_ROOT":str(legacy)}
        c=subprocess.run(["docker","compose","-p","smarton-host-legacy-review","-f",str(ROOT/"deploy/smarton/compose.customer-host-review.yaml"),"--profile","*","config","--format","json"],env=env,capture_output=True,timeout=30)
        check("legacy_exact_compose_resolves_offline",c.returncode==0)
        obj=json.loads(c.stdout)
        check("legacy_no_public_ports",all(not v.get("ports") and v.get("network_mode")!="host" for v in obj["services"].values()))
        check("legacy_distinct_business_identity_networks",set(obj["networks"])=={"business","identity"} and all(v["internal"] is True for v in obj["networks"].values()))
        check("legacy_distinct_fresh_business_identity_volumes",set(obj["volumes"])=={"customer-business-data","customer-identity-data","customer-local-peer"} and all(not v.get("external") for v in obj["volumes"].values()))
        check("legacy_db_image_explicit_not_prospective115",obj["services"]["customer-db"]["image"]=="smarton-host-customer-db-offboard:review")
        print(json.dumps({"actual_root_mount_fixture":True,"actual_reader_container":True,"passed":len(CHECKS),"checks":CHECKS,"failed":0,"production":False,"external_provider_calls":0},sort_keys=True),flush=True)
if __name__=="__main__":main()
