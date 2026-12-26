"""Exact merged review packaging gate; intentionally no activation/deployment.

Build from immutable archived review source and separately pinned installer tree.
No credentials, DB startup, host/DNS or public/provider network from containers.
Only image build registry/dependency retrieval is permitted on disposable CI.
"""
from hashlib import sha1,sha256
from pathlib import Path
import io,json,os,re,secrets,shlex,subprocess,tarfile,tempfile
from fnmatch import fnmatchcase
ROOT=Path(__file__).resolve().parents[2]
BASE_REVIEW="42567d62b3c3a774a57a09c438d9cec05243afb3"
REVIEW="60922370d5267c63f1abb04cb190fd484ae33281"
INSTALLER="09208ea1df3c2ba0ad8792bb3b0e72e74b20c00e"
INSTALLER_TREE="e5c37349c0cb251977e2feaf560e21ae508090b8"
PLAN="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
CHECKS=[]
def check(label,value):
    if value is not True or label in CHECKS:raise AssertionError(label)
    CHECKS.append(label)
def call(*argv,env=None,timeout=600,expected=0):
    result=subprocess.run(argv,env=env,capture_output=True,timeout=timeout)
    if result.returncode!=expected:
        # Redacted operational diagnostics only; no full environment/build log.
        print(json.dumps({"packaging_command_failed":argv[0:2],"exit":result.returncode,"expected":expected,"stderr_sha256":sha256(result.stderr).hexdigest()}),flush=True)
        raise AssertionError("packaging_command_exit")
    return result.stdout
def git(repository,*args):
    return call("git","-c","safe.directory="+str(repository),"-C",str(repository),*args)
def blob(data):
    return sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def archive(repository,commit,target,label,tree_expected=None):
    check(label+"_exact_commit",git(repository,"rev-parse",commit).decode().strip()==commit)
    tree=git(repository,"rev-parse",commit+"^{tree}").decode().strip()
    check(label+"_exact_tree",re.fullmatch(r"[a-f0-9]{40}",tree) is not None and (tree_expected is None or tree==tree_expected))
    tar=git(repository,"archive","--format=tar",commit)
    manifest={}
    for line in git(repository,"ls-tree","-r","-z",commit).split(b"\0"):
        if not line:continue
        head,name=line.split(b"\t",1);mode,kind,digest=head.decode().split()
        path=name.decode("utf-8")
        assert kind=="blob" and mode in ("100644","100755","120000") and not Path(path).is_absolute() and ".." not in Path(path).parts and path not in manifest
        manifest[path]=(mode,digest)
    target.mkdir(mode=0o755)
    with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as t:t.extractall(target,filter="data")
    actual={}
    for p in target.rglob("*"):
        rel=p.relative_to(target).as_posix()
        if p.is_symlink():actual[rel]=("120000",blob(os.readlink(p).encode()))
        elif p.is_file():actual[rel]=("100755" if p.stat().st_mode&0o111 else "100644",blob(p.read_bytes()))
    check(label+"_archive_all_exact_tracked_paths_and_blobs",actual==manifest)
    manifest_sha=sha256(json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return {"commit":commit,"tree":tree,"files":len(manifest),"manifest_sha256":manifest_sha,"archive_sha256":sha256(tar).hexdigest()}

# Actual runtime packages from the accepted optimized eight-service topology.
# Fixed Dockerfiles are reused; no COPY/pin changes or synthetic package.
SPECS={
 "reader":(".","Dockerfile.railway-customer-mtls",["/usr/bin/python3","-I","/deployment/railway-customer-mtls-entry.py"],"65534:65534",1,"SMARTon customer identity entry rejected"),
 "business":("deploy/smarton/customer-prospective115-runtime","Dockerfile",["/usr/local/bin/smarton-prospective115-runtime"],None,78,"SMARTon prospective115 TLS runtime HOLD"),
 "customer_issuer":("deploy/smarton/customer-idp","Dockerfile",["/opt/keycloak/smarton-customer-idp/entry.sh"],"1000:0",78,"SMARTon customer identity startup HOLD"),
 "consent_issuer":("deploy/smarton/ga4-consent-idp","Dockerfile",["/opt/keycloak/smarton-ga4-consent-idp/entry.sh"],"1000:0",78,"SMARTon GA4 consent identity startup HOLD"),
 "identity_edge":("deploy/smarton","customer-two-realm-edge-optimized/Dockerfile",["/usr/local/bin/smarton-two-realm-edge"],"101:101",78,"SMARTon two-realm identity HTTPS edge HOLD"),
 "customer_https":("deploy/smarton/customer-stack-https","Dockerfile",["/usr/local/bin/smarton-stack-https"],"101:101",78,"SMARTon customer stack HTTPS HOLD"),
}
ENABLE={"business":"SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE","customer_issuer":"SMARTON_CUSTOMER_IDP_ENABLE","consent_issuer":"SMARTON_GA4_CONSENT_IDP_ENABLE","identity_edge":"SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE","customer_https":"SMARTON_CUSTOMER_STACK_HTTPS_REVIEW_ENABLE"}
def copied_files(context,dockerfile):
    intended={};excluded=[];included_paths=[]
    # Dockerfile-specific context manifests take precedence over generic ones.
    # This exact tree uses only deny-all then explicit path/glob allowlists.
    ignore=dockerfile.with_name(dockerfile.name+".dockerignore")
    if not ignore.exists():ignore=context/".dockerignore"
    allow=None
    if ignore.is_file():
        patterns=[x.strip() for x in ignore.read_text().splitlines() if x.strip() and not x.strip().startswith("#")]
        assert patterns[0]=="**"
        denies={x for x in patterns[1:] if not x.startswith("!")}
        assert not denies or denies=={"internal/auth/**","internal/contracts/**","internal/queue/**","web/customer/**"}
        assert all(not any(c in x for c in ("**","?","[","]","\\","..")) for x in patterns[1:] if x.startswith("!"))
        allow=[tuple(x[1:].split("/")) for x in patterns[1:] if x.startswith("!") and not x.endswith("/")]
    def included(p):
        if allow is None:return True
        terms=p.relative_to(context).parts
        return any(len(terms)==len(pattern) and all(fnmatchcase(term,rule) for term,rule in zip(terms,pattern)) for pattern in allow)
    for line in dockerfile.read_text().splitlines():
        if not line.startswith("COPY "):continue
        tokens=shlex.split(line)
        if any(x.startswith("--from=") for x in tokens):continue
        args=[x for x in tokens[1:] if not x.startswith("--")]
        dst=args[-1];assert dst.startswith("/") and len(args)>=2
        for raw in args[:-1]:
            src=context/raw
            assert src.exists() and not src.is_symlink() and src.resolve().is_relative_to(context.resolve())
            if src.is_dir():
                assert dst.endswith("/")
                pairs=[(p,dst+p.relative_to(src).as_posix()) for p in src.rglob("*") if p.is_file()]
            else:pairs=[(src,dst+src.name if dst.endswith("/") else dst)]
            for p,out in pairs:
                assert not p.is_symlink() and out not in intended
                if not included(p):excluded.append(p.relative_to(context).as_posix());continue
                intended[out]=sha256(p.read_bytes()).hexdigest();included_paths.append(p)
    assert intended
    return intended,excluded,included_paths
def image_info(tag):
    rows=json.loads(call("docker","image","inspect",tag))
    assert len(rows)==1
    return rows[0]
def state():
    return tuple(frozenset(call("docker",*args).decode().splitlines()) for args in (("ps","-aq","--no-trunc"),("volume","ls","-q"),("network","ls","-q","--no-trunc")))
def cold(tag,code,marker,enable=None):
    args=["docker","run","--rm","--network","none","--read-only","--security-opt","no-new-privileges:true"]
    if enable:args+=["-e",enable+"=1"]
    p=subprocess.run([*args,tag],capture_output=True,timeout=25)
    passed=p.returncode==code and marker.encode() in p.stderr and not p.stdout
    if not passed:print(json.dumps({"cold_entry_mismatch":{"expected":code,"exit":p.returncode,"marker_seen":marker.encode() in p.stderr,"stdout_empty":not p.stdout}}),flush=True)
    return passed

def image_assets(tag,prefix,intended,reader=False):
    # Inspect a stopped disposable container. No shell or package code runs;
    # Docker's file archive API exposes only the declared assets we check.
    cid=call("docker","create","--network","none","--read-only","--label","smarton.package.preflight="+prefix,"--entrypoint","/bin/false",tag).decode().strip()
    assert re.fullmatch(r"[a-f0-9]{64}",cid)
    def info():
        row=json.loads(call("docker","inspect",cid))[0]
        assert row["Config"]["Labels"]["smarton.package.preflight"]==prefix and not row["State"]["Running"] and row["HostConfig"]["NetworkMode"]=="none"
        return row
    def tar_files(path):
        data=call("docker","cp",cid+":"+path,"-",timeout=60)
        files={}
        with tarfile.open(fileobj=io.BytesIO(data),mode="r:*") as t:
            for m in t:
                n=m.name.removeprefix("./").lstrip("/")
                assert not Path(n).is_absolute() and ".." not in Path(n).parts
                if m.isdir():continue
                assert m.isfile() and n not in files
                files[n]=sha256(t.extractfile(m).read()).hexdigest()
        return files
    try:
        info()
        if reader:
            actual={"/"+n:d for path in ("/app","/deployment") for n,d in tar_files(path).items()}
            absent=subprocess.run(["docker","cp",cid+":/tmp/requirements.txt","-"],capture_output=True,timeout=30)
            check("reader_build_only_requirements_removed_from_actual_image",absent.returncode==1 and (b"Could not find the file" in absent.stderr or b"no such file" in absent.stderr.lower()))
        else:
            actual={}
            for path in intended:
                files=tar_files(path)
                assert len(files)==1 and Path(next(iter(files))).name==Path(path).name
                actual[path]=next(iter(files.values()))
        if actual!=intended:
            # Only exact public package asset paths, never file contents.
            print(json.dumps({"image_manifest_mismatch":{"missing":sorted(set(intended)-set(actual)),"unexpected":sorted(set(actual)-set(intended)),"different":sorted(k for k in set(actual)&set(intended) if actual[k]!=intended[k])}},sort_keys=True),flush=True)
        return actual
    finally:
        info();call("docker","rm","-v",cid)

def verify_images(review,prefix,tags):
    reports={}
    for name,(relative,df,entry,user,exitcode,marker) in SPECS.items():
        context=review/relative;dockerfile=context/df
        intended,excluded,included_paths=copied_files(context,dockerfile)
        build_only={}
        if name=="reader":
            # Exact Dockerfile consumes the pinned requirements then removes it
            # from final image; do not mistakenly treat it as a retained asset.
            assert "--require-hashes" in dockerfile.read_text() and "rm -rf /tmp/requirements.txt" in dockerfile.read_text()
            build_only["/tmp/requirements.txt"]=intended.pop("/tmp/requirements.txt")
            # Only inspect selected package sources, not excluded fixture data.
            # Refuse the manifest correction if any excluded file is referenced.
            excluded_names={Path(p).name for p in excluded}
            refs=[(p.relative_to(context).as_posix(),n) for p in included_paths for n in excluded_names if n.encode() in p.read_bytes()]
            if refs:print(json.dumps({"excluded_source_references":sorted(refs)}),flush=True)
            check("reader_excluded_fixture_files_not_referenced_by_selected_source",not refs)
        print(json.dumps({"building_package":name,"declared_included_files":len(intended),"context_excluded_files":len(excluded)}),flush=True)
        tag=prefix+"-"+name.replace("_","-")+":review"
        check(name+"_review_tag_fresh",subprocess.run(["docker","image","inspect",tag],capture_output=True).returncode!=0)
        tags.append(tag)
        call("docker","build","-q","--label","smarton.package.preflight="+prefix,"--file",str(dockerfile),"--tag",tag,str(context),timeout=900)
        meta=image_info(tag)
        check(name+"_actual_entrypoint_identity",meta["Config"]["Entrypoint"]==entry and (user is None or meta["Config"]["User"]==user))
        # Actual built-image package assets, not only filesystem source.
        actual=image_assets(tag,prefix,intended,reader=name=="reader")
        check(name+"_actual_image_all_declared_source_assets",actual==intended)
        check(name+"_credentialless_default_entry_rejected",cold(tag,exitcode,marker))
        if name in ENABLE:check(name+"_enable_without_approval_or_mount_rejected",cold(tag,exitcode,marker,ENABLE[name]))
        if name=="reader":
            check("reader_exact_dockerfile_context_manifest_and_nonruntime_exclusions",blob((context/"Dockerfile.railway-customer-mtls.dockerignore").read_bytes())=="41e5f8d131e89663c27d02205322c2896c51c1da" and len(excluded)>0)
            check("reader_no_omitted_or_undeclared_copied_files",set(actual)==set(intended))
            smoke="import sys;sys.path.insert(0,'/app');import internal.contracts.dry_run,internal.runtime.railway_customer_mtls_main,internal.runtime.railway_mtls_customer,internal.runtime.customer,internal.runtime.public_oidc,internal.runtime.private_oidc_token,internal.runtime.customer_strategy_request,internal.runtime.profile_repository,internal.runtime.ga4_customer_repository,internal.runtime.gm_final_status_repository,internal.runtime.gm_customer_draft_repository;print('PACKAGED_IMPORTS_OK')"
            check("reader_actual_packaged_runtime_imports_no_network",call("docker","run","--rm","--network","none","--read-only","--entrypoint","/usr/bin/python3",tag,"-B","-I","-c",smoke).strip()==b"PACKAGED_IMPORTS_OK")
        reports[name]={"image_id":meta["Id"],"declared_source_files":len(intended),"context_excluded_files":len(excluded),"build_only_assets":build_only,"asset_manifest_sha256":sha256(json.dumps(intended,sort_keys=True,separators=(",",":")).encode()).hexdigest(),"cold_exit":exitcode}
    call("docker","pull",PG,timeout=600)
    pg=image_info(PG)
    check("exact_fixed_postgresql_16_image",PG in pg["RepoDigests"] and call("docker","run","--rm","--network","none","--read-only","--entrypoint","postgres",PG,"--version").startswith(b"postgres (PostgreSQL) 16."))
    reports["fixed_pg16"]={"image_id":pg["Id"],"reference":PG}
    return reports

def installer_image_check(reader,installer):
    mount=["--mount","type=bind,source="+str(installer)+",target=/review,readonly"]
    run=["docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--user","70:70",*mount,"--entrypoint","/usr/bin/python3",reader]
    script="/review/deploy/smarton/customer_strategy_openai_a14_corrected_dormant_install_review.py"
    code=f"""import importlib.util,sys
spec=importlib.util.spec_from_file_location('packaged_installer',{script!r})
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
m.core.source_check()
assert len(m.core.STEPS)==115 and m.core.PLAN_SHA=={PLAN!r}
print('INSTALLER_SOURCE_PINS_AND_PLAN_OK')
"""
    check("actual_archived_installer_all_source_pins_115_plan_in_built_reader",call(*run,"-B","-I","-c",code,timeout=60).strip()==b"INSTALLER_SOURCE_PINS_AND_PLAN_OK")
    p=subprocess.run([*run,"-I",script,"__HOLD_NO_PHASE__"],capture_output=True,timeout=30)
    check("actual_archived_operator_entry_no_phase_no_approval_rejected",p.returncode==1)

def compose_config(review,base,prefix):
    fixture=base/"empty-fixture";fixture.mkdir()
    for name in ("reader.env","customer-issuer.env","consent-issuer.env","pg-bootstrap.env"):(fixture/name).touch(mode=0o600)
    # File names required only for Compose config parsing; no protected data.
    env={k:os.environ[k] for k in ("PATH","HOME") if k in os.environ}
    env.update(SMARTON_CURRENT115_STACK_ROOT=str(fixture),SMARTON_PROSPECTIVE115_RUNTIME_ROOT=str(fixture),SMARTON_PROSPECTIVE115_INSTALLED_VOLUME=prefix+"-not-created-db",SMARTON_PROSPECTIVE115_PRIVATE_NETWORK=prefix+"-not-created-net",SMARTON_PROSPECTIVE_SUPERVISOR_ROOT=str(fixture))
    dep=review/"deploy/smarton"
    def compose(*files,profiles=(),args=()):
        cmd=["docker","compose","-p",prefix,*sum((["-f",str(dep/f)] for f in files),[]),*sum((["--profile",p] for p in profiles),[]),"config",*args]
        return call(*cmd,env=env)
    peer="compose.customer-prospective115-peer-review.yaml"
    runtime="compose.customer-prospective115-runtime-review.yaml"
    optimized="compose.customer-current115-optimized-native-stack-review.yaml"
    def no_services(*files):
        cmd=["docker","compose","-p",prefix,*sum((["-f",str(dep/f)] for f in files),[]),"config","--services"]
        p=subprocess.run(cmd,env=env,capture_output=True,timeout=30)
        return not p.stdout.strip() and (p.returncode==0 or (p.returncode==1 and b"no service selected" in p.stderr.lower()))
    check("peer_and_runtime_unselected_profiles_no_services",no_services(peer) and no_services(runtime,optimized))
    install=json.loads(compose(peer,profiles=("prospective115-peer-review","prospective115-operator-review"),args=("--format","json")))
    ss=install["services"]
    check("installer_exact_two_local_only_services",set(ss)=={"prospective-business-db","prospective115-peer-operator"} and all(v.get("network_mode")=="none" and not v.get("ports") and v.get("restart")=="no" for v in ss.values()))
    operator=ss["prospective115-peer-operator"]
    check("installer_exact_operator_mount_entry_and_default_no_phase",operator["user"]=="70:70" and operator["read_only"] and operator["entrypoint"]==["/usr/bin/python3","-I","/review/deploy/smarton/customer_strategy_openai_a14_corrected_dormant_install_review.py"] and operator["command"]==["__HOLD_NO_PHASE__"] and any(v["type"]=="bind" and v["target"]=="/review" and v["read_only"] for v in operator["volumes"]))
    cfg=json.loads(compose(runtime,optimized,profiles=("prospective115-tls-review","current115-native-stack-review"),args=("--format","json")))
    svc=cfg["services"]
    imgs={"customer-business-runtime":"smarton-prospective115-runtime:review","stack-reader":"smarton-host-customer-reader:review","stack-customer-https":"smarton-stack-customer-https:review","stack-identity-edge":"smarton-two-realm-edge-optimized:review","stack-customer-identity-db":PG,"stack-consent-identity-db":PG,"stack-customer-issuer":"smarton-customer-idp-optimized:review","stack-consent-issuer":"smarton-ga4-consent-idp-optimized:review"}
    check("optimized_exact_eight_services_and_fixed_images",{k:v["image"] for k,v in svc.items()}==imgs)
    check("optimized_all_services_explicit_review_profiles_no_port_or_restart",all(v.get("profiles") and not v.get("ports") and v.get("restart")=="no" for v in svc.values()))
    binds=[v for service in svc.values() for v in service.get("volumes",[]) if v["type"]=="bind"]
    # Compose canonical JSON omits optional false settings. Check both exact
    # long-form source flags for every bind and absence of true in rendered
    # config; no short-form host-path creation fallback is accepted.
    texts=[(dep/n).read_text() for n in (runtime,optimized)]
    declared=sum(len(re.findall(r"(?m)^\s+- type: bind\s*$",t)) for t in texts)
    no_create=sum(len(re.findall(r"(?m)^\s+bind: \{create_host_path: false\}\s*$",t)) for t in texts)
    protected=sum(len(re.findall(r"(?m)^\s+read_only: true\s*$",t)) for t in texts)
    print(json.dumps({"protected_bind_config":{"count":len(binds),"declared":declared,"no_create_source":no_create,"readonly_rendered":sum(v.get("read_only") is True for v in binds),"explicit_true_rendered":sum(v.get("bind",{}).get("create_host_path") is True for v in binds)}}),flush=True)
    check("optimized_all_protected_bind_mounts_readonly_no_implicit_creation",len(binds)==declared==no_create and protected>=declared and all(v.get("read_only") is True and v.get("bind",{}).get("create_host_path",False) is False for v in binds))
    check("optimized_no_issuer_entry_override_and_distinct_database_volume",all(not svc["stack-"+kind+"-issuer"].get("entrypoint") and not svc["stack-"+kind+"-issuer"].get("command") and svc["stack-"+kind+"-identity-db"]["volumes"][0]["source"]=="stack-"+kind+"-identity-data" for kind in ("customer","consent")))
    check("optimized_exact_three_stores_private_networks",set(cfg["volumes"])=={"current115-installed","stack-customer-identity-data","stack-consent-identity-data"} and cfg["volumes"]["current115-installed"]["external"] is True and all(net.get("internal") is True for name,net in cfg["networks"].items() if name!="current115-private") and cfg["networks"]["current115-private"]["external"] is True)
    check("optimized_runtime_and_edge_enable_flags_default_off",svc["customer-business-runtime"]["environment"]["SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE"]=="0" and svc["stack-identity-edge"]["environment"]["SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE"]=="0" and svc["stack-customer-https"]["environment"]["SMARTON_CUSTOMER_STACK_HTTPS_REVIEW_ENABLE"]=="0")
    check("optimized_exact_service_network_isolation", {k:set(v["networks"]) for k,v in svc.items()}=={"customer-business-runtime":{"current115-private"},"stack-reader":{"current115-private","stack-identity-client","stack-reader-ingress"},"stack-customer-https":{"stack-reader-ingress"},"stack-identity-edge":{"stack-customer-issuer","stack-consent-issuer","stack-identity-client"},"stack-customer-identity-db":{"stack-customer-identity-db"},"stack-consent-identity-db":{"stack-consent-identity-db"},"stack-customer-issuer":{"stack-customer-issuer","stack-customer-identity-db"},"stack-consent-issuer":{"stack-consent-issuer","stack-consent-identity-db"}})
    check("optimized_exact_dependencies",set(svc["stack-identity-edge"]["depends_on"])=={"stack-customer-issuer","stack-consent-issuer"} and set(svc["stack-customer-https"]["depends_on"])=={"stack-reader"} and all(set(svc["stack-"+kind+"-issuer"]["depends_on"])=={"stack-"+kind+"-identity-db"} for kind in ("customer","consent")))

def main():
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_PACKAGING_PREFLIGHT_ONLY")=="yes"
    installer_repo=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"]).resolve()
    assert installer_repo!=ROOT and installer_repo.is_dir()
    prefix="smarton-package-preflight-"+secrets.token_hex(6)
    before=state();tags=[]
    with tempfile.TemporaryDirectory(prefix=prefix+"-") as work:
        base=Path(work);review=base/"review";installer=base/"installer"
        check("exact_base_review_only_manifest_correction",git(ROOT,"rev-parse",REVIEW+"^").decode().strip()==BASE_REVIEW and git(ROOT,"diff","--name-only",BASE_REVIEW,REVIEW).decode().splitlines()==["Dockerfile.railway-customer-mtls.dockerignore"])
        review_manifest=archive(ROOT,REVIEW,review,"review")
        installer_manifest=archive(installer_repo,INSTALLER,installer,"installer",INSTALLER_TREE)
        # The merged review tree has changed a historical installer dependency;
        # prove archive separation rather than editing or repinning it.
        changed="internal/runtime/gm_openai_payload_vault_review.py"
        check("archive_installer_exact_separate_from_merged_review",review!=installer and review_manifest["tree"]!=installer_manifest["tree"] and blob((installer/changed).read_bytes())=="6dce38fa6683056da5a930c2040f6643d51018f9" and blob((review/changed).read_bytes())!="6dce38fa6683056da5a930c2040f6643d51018f9")
        print(json.dumps({"review_source":review_manifest,"installer_source":installer_manifest,"package_preflight_stage":"archived"},sort_keys=True),flush=True)
        try:
            compose_config(review,base,prefix)
            imgs=verify_images(review,prefix,tags)
            installer_image_check(tags[0],installer)
            print(json.dumps({"exact_built_package_images":imgs},sort_keys=True),flush=True)
        finally:
            for tag in reversed(tags):
                if subprocess.run(["docker","image","inspect",tag],capture_output=True).returncode==0:
                    meta=image_info(tag)
                    assert meta["Config"].get("Labels",{}).get("smarton.package.preflight")==prefix
                    call("docker","image","rm",tag)
            check("no_new_containers_volumes_networks_after_rollback",state()==before)
            check("all_temporary_package_tags_gone",all(subprocess.run(["docker","image","inspect",tag],capture_output=True).returncode!=0 for tag in tags))
    check("temporary_archive_root_removed",not base.exists())
    print(json.dumps({"actual_merged_review_packaging_preflight":True,"review":REVIEW,"base_review":BASE_REVIEW,"installer":INSTALLER,"review_only":True,"services":8,"actual_built_images":6,"fixed_pg16":True,"no_credentials":True,"provider_calls":0,"production":False,"active_broker":False,"real_host":False,"passed":len(CHECKS),"failed":0,"checks":CHECKS},sort_keys=True),flush=True)
if __name__=="__main__":main()
