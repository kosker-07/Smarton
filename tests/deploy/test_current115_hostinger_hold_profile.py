"""Static and disposable CI validation of the closed Hostinger operator profile."""
import importlib.util,json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
OP=ROOT/"deploy/smarton/customer_current115_hostinger_hold_operator.py"
spec=importlib.util.spec_from_file_location("current115_hold_operator",OP);o=importlib.util.module_from_spec(spec);spec.loader.exec_module(o)
def manifest():return json.loads((ROOT/o.MANIFEST).read_text())
def compose():return json.loads((ROOT/o.TEMPLATE).read_text())
def run(*argv,**kwargs):return subprocess.run(argv,capture_output=True,timeout=30,**kwargs)
class HoldTest(unittest.TestCase):
    def test_exact_source_and_topology(self):
        r=o.validate()
        self.assertEqual((r["slots"],r["externalCustomerStores"],r["requiredPrivateNetworks"],r["futureProtectedBindReferences"]),(8,3,7,10))
        self.assertTrue(r["sourceVerified"] and r["noHostAccess"] and r["noCredentialRead"])
        self.assertEqual(r["state"],"HOLD")
        self.assertFalse(r["productionReady"] or r["activationAuthorized"] or r["deployable"])
    def test_literal_shell_holds_even_ambient_enable(self):
        t=compose()
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"SMARTON_CUSTOMER_IDP_ENABLE":"1","SMARTON_GA4_CONSENT_IDP_ENABLE":"1","SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE":"1","SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE":"1","SMARTON_CUSTOMER_STACK_HTTPS_REVIEW_ENABLE":"1"}
        for name,s in t["services"].items():
            with self.subTest(slot=name):
                p=run(*s["entrypoint"],env=env)
                self.assertEqual(p.returncode,78)
                self.assertEqual(p.stdout,b"")
                self.assertEqual(p.stderr,b"SMARTon current115 Hostinger production profile HOLD\n")
    def test_operator_modes_never_activate(self):
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"SMARTON_HOSTINGER_CURRENT115_ROOT":"/nonexistent/unused-by-source-check","SMARTON_CUSTOMER_IDP_ENABLE":"1","SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE":"1"}
        for mode,code in (("status",78),("activate",78),("check-source",0)):
            with self.subTest(mode=mode):
                p=run(sys.executable,"-B",str(OP),mode,env=env)
                self.assertEqual(p.returncode,code)
                report=json.loads(p.stdout)
                self.assertEqual(report["state"],"HOLD")
                self.assertFalse(report["activationAuthorized"] or report["productionReady"] or report["deployable"])
    def test_tampered_source_manifest_or_ports_rejected(self):
        m=manifest()
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            paths=set(m["sourcePins"])|{o.MANIFEST,o.TEMPLATE}
            for p in paths:
                dst=root/p;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/p,dst)
            self.assertEqual(o.validate(root)["state"],"HOLD")
            f=root/o.TEMPLATE;t=compose()
            t["services"]["stack-customer-https"]["ports"]=["443:443"]
            f.write_text(json.dumps(t))
            with self.assertRaises(o.Rejected):o.validate(root)
            shutil.copyfile(ROOT/o.TEMPLATE,f)
            f=root/o.MANIFEST;m["activationAuthorized"]=True;f.write_text(json.dumps(m))
            with self.assertRaises(o.Rejected):o.validate(root)
            shutil.copyfile(ROOT/o.MANIFEST,f)
            f=root/"Dockerfile.railway-customer-mtls";f.write_bytes(f.read_bytes()+b"\n# altered\n")
            with self.assertRaises(o.Rejected):o.validate(root)

def actual_compose_config():
    """Hosted disposable runner; config only, never run/up/build/pull.
    Synthetic references use .invalid and empty scratch env files, never an
    authorized host or real protected root. No credentials or images loaded.
    """
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.environ.get("SMARTON_CURRENT115_HOSTINGER_HOLD_CONFIG_ONLY")=="yes"
    def state():
        out=[]
        for args in (("ps","-aq","--no-trunc"),("volume","ls","-q"),("network","ls","-q","--no-trunc")):
            p=run("docker",*args);assert p.returncode==0
            out.append(frozenset(p.stdout.splitlines()))
        return tuple(out)
    checks=[]
    def check(label,value):
        assert value is True and label not in checks,label;checks.append(label)
    before=state();m=manifest();top=m["topology"]
    with tempfile.TemporaryDirectory(prefix="smarton-hostinger-hold-config-") as work:
        base=Path(work);fake=base/"no-protected-data";fake.mkdir()
        for name in ("reader.env","customer-issuer.env","consent-issuer.env"):(fake/name).touch(mode=0o600)
        env={k:os.environ[k] for k in ("PATH","HOME") if k in os.environ}
        env["SMARTON_HOSTINGER_CURRENT115_ROOT"]=str(fake)
        for i,var in enumerate(top["images"].values(),1):env[var]="registry.invalid/smarton/hold-"+str(i)+"@sha256:"+str(i)*64
        for var in (*top["volumeVariables"].values(),*top["networkVariables"].values()):env[var]="not-created-hold-"+var.lower().replace("_","-")
        env.update(SMARTON_CURRENT115_STACK_ROOT=str(fake),SMARTON_PROSPECTIVE115_RUNTIME_ROOT=str(fake),SMARTON_PROSPECTIVE115_INSTALLED_VOLUME=env[top["volumeVariables"]["current115-installed"]],SMARTON_PROSPECTIVE115_PRIVATE_NETWORK=env[top["networkVariables"]["current115-private"]])
        def config(files,profiles=(),services=False):
            args=["docker","compose","-p","smarton-current115-hold-config-only"]
            for f in files:args+=["-f",str(ROOT/f)]
            for p in profiles:args+=["--profile",p]
            return run(*args,"config",*(("--services",) if services else ("--format","json")),env=env)
        closed=config([o.TEMPLATE],services=True)
        check("actual_compose_no_default_services",not closed.stdout.strip() and (closed.returncode==0 or (closed.returncode==1 and b"no service selected" in closed.stderr.lower())))
        proposed=config([o.TEMPLATE],("current115-hostinger-hold",))
        check("actual_explicit_hold_profile_config_parses",proposed.returncode==0)
        old=config(["deploy/smarton/compose.customer-prospective115-runtime-review.yaml","deploy/smarton/compose.customer-current115-optimized-native-stack-review.yaml"],("prospective115-tls-review","current115-native-stack-review"))
        check("actual_previous_optimized_topology_reference_parses",old.returncode==0)
        t=json.loads(proposed.stdout);prior=json.loads(old.stdout)
        svc=t["services"];other=prior["services"]
        def network_matrix(services):
            result={}
            for slot,service in services.items():
                entries={}
                for name,raw in service["networks"].items():
                    cfg=raw or {}
                    # Short syntax may normalize to null instead of {}.
                    # Keep exact aliases; refuse static addressing or extra
                    # per-service network authority rather than hiding drift.
                    assert set(cfg)<={"aliases","priority","gw_priority"} and all(cfg.get(k) in (None,0) for k in ("priority","gw_priority"))
                    entries[name]=tuple(sorted(cfg.get("aliases") or []))
                result[slot]=entries
            return result
        left,right=network_matrix(svc),network_matrix(other)
        if left!=right:print(json.dumps({"network_matrix_mismatch_slots":sorted(k for k in set(left)|set(right) if left.get(k)!=right.get(k))}))
        check("actual_same_eight_slots_and_private_network_matrix",set(svc)==set(other)==set(top["slots"]) and left==right==network_matrix({k:{"networks":v} for k,v in top["privateAliases"].items()}))
        check("actual_three_distinct_external_readonly_stores",set(t["volumes"])==set(other["volumes"])==set(top["volumeVariables"]) and all(v["external"] is True for v in t["volumes"].values()) and len({v["name"] for v in t["volumes"].values()})==3 and all(v["read_only"] is True for s in svc.values() for v in s.get("volumes",[]) if v["type"]=="volume"))
        check("actual_seven_external_network_refs_no_create",set(t["networks"])==set(other["networks"])==set(top["networkVariables"]) and all(v["external"] is True for v in t["networks"].values()) and len({v["name"] for v in t["networks"].values()})==7)
        check("actual_hold_entrypoints_no_ports_envfile_or_build",all(s["entrypoint"]==["/bin/sh","-ec",o.HOLD_COMMAND] and not s.get("ports") and not s.get("env_file") and not s.get("build") and s.get("restart")=="no" and s["read_only"] is True for s in svc.values()))
        mounts=[v for s in svc.values() for v in s.get("volumes",[]) if v["type"]=="bind"]
        check("actual_all_protected_bind_refs_readonly_no_implicit_creation",len(mounts)==10 and all(v["read_only"] is True and v.get("bind",{}).get("create_host_path",False) is False for v in mounts))
        check("actual_no_fixture_realm_or_secret_env_loaded",all("fixture-realm" not in v["source"] and v["source"].startswith(str(fake)+"/") for v in mounts) and all(not s.get("env_file") for s in svc.values()))
        check("actual_image_refs_only_synthetic_or_fixed_pg_no_pull",all(s["image"]==o.PG or s["image"].startswith("registry.invalid/") for s in svc.values()))
    check("actual_no_new_container_volume_network_or_workspace",state()==before and not base.exists())
    print(json.dumps({"hostinger_hold_config_preflight":True,"checks":checks,"passed":len(checks),"failed":0,"production":False,"hostAccess":False,"providerCalls":0,"imagesBuilt":0,"servicesStarted":0},sort_keys=True))
if __name__=="__main__":
    if sys.argv[1:]==["--actual-compose-config"]:actual_compose_config()
    else:unittest.main()
