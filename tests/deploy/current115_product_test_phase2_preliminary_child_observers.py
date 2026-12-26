"""Dormant strict40-specific independent read-only observation leaves.

Reuse exact measured nongated public predicates and immutable data types,
not the strict37 enabled gate or its process/diagnostic state. Every actual
entry requires this profile's fixed child origin and stage. New graph is
not reviewed for execution; hard HOLD before actual reads. No old private
key, session, credentials, browser plan bytes, activation or provider.
"""
from pathlib import Path
import json,os,re,stat,subprocess,time
import psycopg
from internal.runtime.current115_product_test_native_identity import parse_approval
from tests.deploy.current115_product_test_native_scratch import protected_read,owned,inspect_resource,exact_network,no_ports,LABEL
from tests.deploy.current115_product_test_native_scratch_operator import read_policy,db_observation
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,hexn,need,parse,AUTH_DOMAIN,FIELDS
from tests.deploy import current115_product_test_continued_permit_issuer as issuer
from tests.deploy import current115_product_test_live_owner_current_continuation as owner_module
from tests.deploy.current115_product_test_continued_phase_host import verify_host_approval,_hashes,_read_config,temporary_role_state,INITIAL_IDENT
from tests.deploy.current115_product_test_continued_host import catalogue_fingerprint,ROOT_MAP
from tests.deploy.current115_product_test_business_scratch import sha_scratch,verify_runtime_live,read_only,BUSINESS_LABEL
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation,public_fingerprints,_issued_inventory,_validate_observation,NAMES
from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory,_historical_binding,_historical_actor,_verify_signature,_historical_policy,_historical_owner_bytes,_public_map_fingerprints,_dual_native_policy
from tests.deploy.current115_product_test_phase2_child_runtime_locator import OwnedWork,PreRetirementObservation,ChildRetirementObservation,NATIVE_PUBLIC_NAMES,_resolve_work,_directory,_read_fixed,_canonical_record,_verified_scope,_runtime,_phase1,_business_containers,_browser_public,_lock_present,_socket,_ident,_verify_start_config,_before_start_roles
from tests.deploy.current115_product_test_phase2_dual_topology_observer import _label_inventory
from tests.deploy.current115_product_test_phase1_retired_revalidation import _container_ids
from tests.deploy.current115_product_test_phase2_old_native_live_observer import OldNativeLivePublicObservation,_public_projection,_public_live_keys
from tests.deploy import current115_product_test_post_start_a01_native_observer as native

REVIEWED_STRICT40_CHILD_OBSERVER_PINS=(
    ("tests/deploy/current115_product_test_business_scratch.py","86128d9b8157c9b85a46164fb705572e515f90c9"),
    ("tests/deploy/current115_product_test_continued_phase_host.py","85bec5712f8b5b7717ce3b4acb1446938515debc"),
    ("tests/deploy/current115_product_test_native_scratch.py","a564d00767967352668c8d49e15d02eee58d181d"),
    ("tests/deploy/current115_product_test_native_scratch_operator.py","bc119264099374b76c74e23ccda98ef7c929b0ad"),
    ("tests/deploy/current115_product_test_old_public_custody.py","de4949163897116789cfa3717574079ae8abec25"),
    ("tests/deploy/current115_product_test_owner_current_signer.py","fcb0612ef96c0ff052d85b9269bc10e921c0e7d9"),
    ("tests/deploy/current115_product_test_phase2_child_runtime_locator.py","322eb9cab1f7b86e711e7caf1ab858418b644d51"),
    ("tests/deploy/current115_product_test_phase2_old_native_live_observer.py","33fa57dff5fe040d5affc7bad06eac1cabe03fcb"),
    ("tests/deploy/current115_product_test_phase2_public_history.py","7eb23a0b516bcf2f9b81c0efddbbcee72076b907"),
    ("tests/deploy/current115_product_test_post_start_a01.py","94344301abc0b722661c4369bab986f86023989a"),
)

def _reviewed_leaf_sources():
    from hashlib import sha1
    from pathlib import Path
    import re
    root=Path(__file__).resolve().parents[2]
    pins=REVIEWED_STRICT40_CHILD_OBSERVER_PINS
    required=frozenset(["tests/deploy/current115_product_test_business_scratch.py","tests/deploy/current115_product_test_continued_phase_host.py","tests/deploy/current115_product_test_native_scratch.py","tests/deploy/current115_product_test_native_scratch_operator.py","tests/deploy/current115_product_test_old_public_custody.py","tests/deploy/current115_product_test_owner_current_signer.py","tests/deploy/current115_product_test_phase2_child_runtime_locator.py","tests/deploy/current115_product_test_phase2_old_native_live_observer.py","tests/deploy/current115_product_test_phase2_public_history.py","tests/deploy/current115_product_test_post_start_a01.py"])
    need(type(pins) is tuple and len(pins)==len(required) and all(type(x) is tuple and len(x)==2 and type(x[0]) is type(x[1]) is str and re.fullmatch(r"[a-f0-9]{40}",x[1]) is not None for x in pins))
    need({p for p,_ in pins}==required and tuple(sorted(pins))==pins)
    for name,want in pins:
        p=root/name;need(p.is_file() and not p.is_symlink() and p.resolve()==p)
        raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)

def gate():
    from tests.deploy.current115_product_test_phase2_preliminary_observer import _profile_preconditions
    _profile_preconditions(roles=("child",))
    _reviewed_leaf_sources()

def _origin(stages,work_fd):
    gate()
    from tests.deploy.current115_product_test_phase2_preliminary_observer import require_preliminary_child_origin
    require_preliminary_child_origin(stages=stages,work_fd=work_fd)

def _old_native_public_history(work_fd,actor,binding,identity,now):
    # Fixed path from independently signature-verified old actor, not a
    # passed locator/metadata. Public historical evidence only; no live claim.
    _origin((0,),work_fd)
    token=actor["native_identity_token"];need(hexn(token,12))
    work=Path("/tmp")/("smarton-product-native-"+token)
    need(work.resolve()==work)
    before=work.lstat();need(stat.S_ISDIR(before.st_mode) and (before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode))==(0,0,0o700))
    approval=protected_read(work/"approved-precursor.json",16384)
    need(approval==identity.raw)
    current=parse_approval(approval,expected_sha=binding.record()["identity_approval_sha"],now=now)
    need(current==identity and actor["actor_map"]==binding.record()["actors"])
    raw=protected_read(work/"approved-public-keys.json",16384)
    public_spki=_public_map_fingerprints(raw)
    dual=_dual_native_policy(current,binding,public_spki)
    need(protected_read(work/"approved-public-keys.json",16384)==raw and protected_read(work/"approved-precursor.json",16384)==approval)
    after=work.lstat();need(work.resolve()==work and (after.st_dev,after.st_ino,after.st_uid,after.st_gid,after.st_mode)==(before.st_dev,before.st_ino,before.st_uid,before.st_gid,before.st_mode))
    end=int(time.time());need(now<=end<min(current.record()["expires_at"],binding.record()["expires_at"],actor["expires_at"]))
    _origin((0,),work_fd)
    return NativePublicHistory(current.digest,dual,digest(raw),public_spki,(before.st_dev,before.st_ino))

def observe_preliminary_old_public(work_fd):
    _origin((0,),work_fd)
    located=_resolve_work(work_fd);work=located.path
    need(type(work) is type(Path()) and work.is_absolute() and work.resolve()==work and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.name) is not None)
    ws=work.lstat();need(stat.S_ISDIR(ws.st_mode) and (ws.st_uid,ws.st_gid,stat.S_IMODE(ws.st_mode))==(0,0,0o700))
    custody=_issued_inventory();instruction,kp=issuer.read_prepared_key_policy(allow_issued=True)
    publics={n:issuer._read(n+"-public.key",32) for n in NAMES};fingerprints=public_fingerprints(publics,kp)
    raw=protected_read(work/"independent-owner-current-decision.json",16384);sha=digest(raw)
    need(protected_read(work/"independent-owner-current-candidate.json",16384)==raw and issuer._read("policy-issue-once",64)==sha.encode("ascii"))
    for name in ("independent-owner-current-authorize-once","owner-current-sign-once","owner-current-host-sign-once"):
        need(protected_read(work/name,64)==sha.encode("ascii"))
    need(protected_read(work/"independent-owner-current-authorizer-public.key",32)==publics["authorizer"])
    now=int(time.time());a0=parse(raw,sha,FIELDS)
    binding,scratch,identity=_historical_binding(work,a0,now)
    a=_historical_actor(raw=raw,expected_sha=sha,expected_public_sha=kp["authorizer_public_sha"],expected_signer_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,now=now)
    _verify_signature(raw,protected_read(work/"independent-owner-current-decision.sig",64),publics["authorizer"],AUTH_DOMAIN)
    policy_raw=issuer._read("policy.json",16384);policy_sha=digest(policy_raw)
    need(protected_read(work/"independent-external-policy-used",64)==policy_sha.encode("ascii"))
    policy=_historical_policy(policy_raw,issuer._read("policy.sig",64),publics["policy"],a,binding,now)
    need(instruction["operator_actor"]==policy["independent_authorizer_actor"]==a["independent_authorizer_actor"])
    # Exact owner record including session commitment equality only. No raw
    # session digest, no permission object, no current identity inference.
    owner=protected_read(work/"owner-current-approval.json",16384);owner_sha=digest(owner)
    need(owner==_historical_owner_bytes(a) and protected_read(work/"owner-current-public.key",32)==publics["signer"])
    _verify_signature(owner,protected_read(work/"owner-current-approval.sig",64),publics["signer"],owner_module.DOMAIN)
    host=protected_read(work/"continued-host-approval.json",16384);host_sha=digest(host)
    h=verify_host_approval(raw=host,expected_sha=host_sha,signature=protected_read(work/"continued-host-approval.sig",64),public=publics["signer"],expected_public_sha=kp["signer_public_sha"],binding=binding,scratch=scratch,expected_permission_sha=owner_sha,expected_authorizer=a["independent_authorizer_actor"],client_policy=a["client_policy"],now=now).record()
    need(h["peers"]["customer"]["container_id"]==a["customer_container_id"] and h["peers"]["customer"]["image_id"]==a["customer_image_id"])
    need(h["scratch_token"]==work.name.rsplit("-",1)[1])
    native_public=_old_native_public_history(work_fd,a,binding,identity,now)
    need(_issued_inventory()==custody and issuer.read_prepared_key_policy(allow_issued=True)==(instruction,kp))
    # Earliest actual signed public expiry is a nonauthorizing bound only.
    # Owner bytes equal the signed actor-derived record and contain the
    # same expiry. Do not extend or derive fresh authority from this field.
    owner_expiry=json.loads(owner.decode("ascii"))["expires_at"]
    old_public_expiry=min(binding.record()["expires_at"],identity.record()["expires_at"],a["expires_at"],owner_expiry,h["expires_at"],policy["expires_at"],instruction["expires_at"])
    end=int(time.time());need(now<=end<old_public_expiry)
    final=work.lstat();need((final.st_dev,final.st_ino,final.st_uid,final.st_gid,final.st_mode)==(ws.st_dev,ws.st_ino,ws.st_uid,ws.st_gid,ws.st_mode))
    public=OldPublicCustodyObservation(binding.digest,sha_scratch(scratch),kp["instruction_sha"],policy_sha,sha,owner_sha,host_sha,fingerprints);_validate_observation(public)
    need(_resolve_work(work_fd)==located);_origin((0,),work_fd)
    return PublicHistory(public,end,binding.record()["expires_at"],(ws.st_dev,ws.st_ino),
        (a["native_identity_token"],a["native_ui_network_id"],a["native_issuer_container_id"],a["native_issuer_image_id"]),native_public,old_public_expiry=old_public_expiry)

def _expected_old_native_resources(work,token,a,h):
    # Docker container creation inherits the exact native image label;
    # the business create path additionally sets the separate business
    # label. Include only the four independently signed business peers
    # already verified by the same child, not arbitrary inherited names.
    need(type(work) is OwnedWork and type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    need(re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",work.path.name) is not None)
    business_token=work.path.name.rsplit("-",1)[1]
    need(type(h) is dict and h["scratch_token"]==business_token and type(h["peers"]) is dict and set(h["peers"])=={"customer","start","a01"})
    peers=h["peers"];business={}
    for role,suffix in (("customer","-customer"),("start","-start-client"),("a01","-a01-client")):
        peer=peers[role];name=work.path.name+suffix
        need(peer["name"]==name)
        business[name]=(peer["container_id"],peer["image_id"])
    need(business[work.path.name+"-customer"]==(a["customer_container_id"],a["customer_image_id"]))
    business[work.path.name+"-reviewer"]=(a["reviewer_container_id"],a["reviewer_image_id"])
    need(len(business)==4 and len({cid for cid,_ in business.values()})==4 and all(
        type(cid) is str and re.fullmatch(r"[a-f0-9]{64}",cid) is not None and type(image) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",image) is not None for cid,image in business.values()))
    prefix="smarton-product-native-"+token
    expected={("image",prefix+x+":review") for x in ("-reader","-issuer","-app-base","-app","-reviewer-app","-phase-relay")}
    expected|={("container",prefix+x) for x in ("-db","-issuer")}|{("network",prefix+x) for x in ("-dbnet","-uinet")}|{("volume",prefix+"-identity")}
    expected|={("container",name) for name in business}
    return frozenset(expected),business

def _batch_owned_old_native_resources(work,token,a,h):
    """Exact per-type read-only inventory and inspect, no cached observation.
    Names are derived solely from the fixed native and signed business
    resource contract; no caller-supplied Docker target or command.
    """
    expected,_=_expected_old_native_resources(work,token,a,h)
    items={}
    for kind,field,count in (("container","Names",6),("image","Repository",6),("network","Name",2),("volume","Name",1)):
        names=tuple(sorted(name for k,name in expected if k==kind))
        need(len(names)==count and all(re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{1,127}",name) is not None for name in names))
        args=["docker",kind,"ls"]
        if kind in ("container","image"):args.append("--all")
        args+=["--format","{{json .}}"]
        listed=subprocess.run(args,capture_output=True,timeout=10)
        need(listed.returncode==0 and not listed.stderr and type(listed.stdout) is bytes and len(listed.stdout)<=4194304)
        counts={name:0 for name in names}
        for line in listed.stdout.splitlines():
            row=json.loads(line);need(type(row) is dict and type(row.get(field)) is str)
            name=row[field]
            if kind=="image":
                need(type(row.get("Tag")) is str);name+=":"+row["Tag"]
            if name in counts:counts[name]+=1
        need(all(n==1 for n in counts.values()))
        result=subprocess.run(["docker",kind,"inspect",*names],capture_output=True,timeout=10)
        need(result.returncode==0 and not result.stderr and type(result.stdout) is bytes and len(result.stdout)<=len(names)*1048576)
        rows=json.loads(result.stdout);need(type(rows) is list and len(rows)==len(names))
        for name,item in zip(names,rows):
            need(type(item) is dict)
            if kind=="image":
                need(type(item.get("RepoTags")) is list and name in item["RepoTags"])
                need(type(item.get("Id")) is str and re.fullmatch(r"sha256:[0-9a-f]{64}",item["Id"]) is not None)
            else:
                need(item.get("Name")==("/"+name if kind=="container" else name))
                if kind!="volume":need(type(item.get("Id")) is str and re.fullmatch(r"[0-9a-f]{64}",item["Id"]) is not None)
            if kind in ("image","container"):
                need(type(item.get("Config")) is dict);labels=item["Config"].get("Labels")
            else:labels=item.get("Labels")
            need(type(labels) is dict and labels.get(LABEL)==token)
            items[(kind,name)]=item
    need(set(items)==expected)
    return items

def _verify_inherited_business_resources(items,business,native_token,business_token):
    for name,(cid,image) in business.items():
        item=items[("container",name)]
        need((item["Name"],item["Id"],item["Image"])==("/"+name,cid,image))
        labels=item["Config"]["Labels"]
        need(type(labels) is dict and labels.get(LABEL)==native_token and labels.get(BUSINESS_LABEL)==business_token)
    return True

def _old_native(work,b,a,h,history):
    _origin((1,),work.fd)
    token,ui_id,issuer_id,issuer_image=history.native_locator;prefix="smarton-product-native-"+token
    root=Path("/tmp")/prefix
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);native=OwnedWork(fd,root,(st.st_dev,st.st_ino));_directory(fd,root,native.inode)
        historical=history.native_public
        need(type(historical) is NativePublicHistory and historical.execution_authorized is False and native.inode==historical.work_inode)
        approval_raw=_read_fixed(native,"approved-precursor.json",NATIVE_PUBLIC_NAMES)
        need(digest(approval_raw)==historical.approval_sha==b["identity_approval_sha"]);approval=_canonical_record(approval_raw)
        public_raw=_read_fixed(native,"approved-public-keys.json",NATIVE_PUBLIC_NAMES)
        fingerprints=_public_map_fingerprints(public_raw)
        need(digest(public_raw)==historical.public_map_sha and fingerprints==historical.public_spki)
        from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE
        from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
        need((approval["issuer"],approval["customer_audience"],approval["reviewer_audience"])==(ISSUER,CUSTOMER_AUDIENCE,AUDIENCE))
        dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":historical.approval_sha,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[approval["customer_external_sub"],approval["reviewer_external_sub"]],"public":dict(fingerprints)}
        need(digest(canonical(dual))==historical.dual_policy_sha==b["native_key_policy_sha"])
        policy=_canonical_record(_read_fixed(native,"operator-policy.json",NATIVE_PUBLIC_NAMES))
        from tests.deploy.current115_product_test_native_scratch_operator import FIELDS as NATIVE_FIELDS,db_observation
        need(set(policy)==NATIVE_FIELDS and (policy["token"],policy["work"],policy["db_name"],policy["db_network"],policy["ui_network"],policy["volume"],policy["ui_network_id"],policy["issuer_image_id"])==(token,str(root),prefix+"-db",prefix+"-dbnet",prefix+"-uinet",prefix+"-identity",ui_id,issuer_image))
        need(all(policy[k]==approval[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip")))
        need((approval["tenant"],approval["actors"],approval["customer_external_sub"],approval["reviewer_external_sub"])==(b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
        expected,business=_expected_old_native_resources(work,token,a,h)
        actual_inventory=_label_inventory(token)
        need(actual_inventory==expected)
        items=_batch_owned_old_native_resources(work,token,a,h)
        need(set(items)==expected)
        need(_verify_inherited_business_resources(items,business,token,h["scratch_token"]) is True)
        issuer=items[("container",prefix+"-issuer")];no_ports(issuer)
        need((issuer["Id"],issuer["Image"],issuer["State"]["Running"])==(issuer_id,issuer_image,True) and set(issuer["NetworkSettings"]["Networks"])=={prefix+"-dbnet",prefix+"-uinet"})
        mounts=issuer["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(root/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(root/"active-realm.json")})
        env=dict(x.split("=",1) for x in issuer["Config"]["Env"] if "=" in x);need(env.get("SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256")==historical.approval_sha)
        need(db_observation(policy)==approval["identity_db_cluster"])
        customer=work.path.name+"-customer";reviewer=work.path.name+"-reviewer";business_token=work.path.name.rsplit("-",1)[1]
        from tests.deploy.current115_product_test_owner_current_signer import _app,CUSTOMER_ENTRY,REVIEWER_ENTRY
        pins=(b["native_approval_sha"],history.public.binding_sha,b["identity_approval_sha"],b["native_key_policy_sha"],b["product_identity_policy_sha"],b["scratch_identity_commitment_sha"])
        _app(business_token,"customer",a["customer_container_id"],a["customer_image_id"],CUSTOMER_ENTRY,pins+(a["customer_material_sha"],),{work.path.name+"-network":b["customer_business_ip"],prefix+"-uinet":b["customer_ui_ip"]},[("/run/smarton-product-test-canonical-customer",work.path/"customer",False),("/run/smarton-product-test-business-role",work.path/"customer-roles",False),("/run/smarton-product-test-canonical-state",work.path/"customer-state",True)])
        _app(business_token,"reviewer",a["reviewer_container_id"],a["reviewer_image_id"],REVIEWER_ENTRY,pins,{prefix+"-uinet":b["reviewer_ui_ip"]},[("/run/smarton-product-test-reviewer-native",work.path/"reviewer",False),("/run/smarton-product-test-reviewer-state",work.path/"reviewer-state",True)])
        state=work.path/"reviewer-state/initial.sqlite";si=state.lstat();need(state.resolve()==state and stat.S_ISREG(si.st_mode) and (si.st_uid,si.st_gid,stat.S_IMODE(si.st_mode),si.st_nlink,si.st_dev,si.st_ino)==(65534,65534,0o600,1,a["reviewer_state_dev"],a["reviewer_state_ino"]))
        exact_network(prefix+"-dbnet",policy["db_network_id"],token,approval["db_cidr"],{prefix+"-db":approval["db_ip"],prefix+"-issuer":approval["issuer_db_ip"]})
        exact_network(prefix+"-uinet",ui_id,token,approval["ui_cidr"],{prefix+"-issuer":approval["issuer_ui_ip"],customer:b["customer_ui_ip"],reviewer:b["reviewer_ui_ip"]})
        resources=tuple(sorted((k,n,item["Name"] if k=="volume" else item["Id"]) for (k,n),item in items.items()))
        need(_read_fixed(native,"approved-precursor.json",NATIVE_PUBLIC_NAMES)==approval_raw and _read_fixed(native,"approved-public-keys.json",NATIVE_PUBLIC_NAMES)==public_raw)
        _directory(fd,root,native.inode)
        _origin((1,),work.fd)
        return root,native.inode,resources
    finally:os.close(fd)

def observe_preliminary_start_current(work_fd,history):
    """Fixed trusted child internal use only, after actual START and round."""
    _origin((1,),work_fd)
    work=_resolve_work(work_fd);b,sc,h,a=_verified_scope(work,history)
    runtime=_runtime(work,sc,h,retired=False);_socket(work,h)
    need(_ident(sc["target_container_id"])==ROOT_MAP);_verify_start_config(work,sc,h,a)
    _before_start_roles(runtime,h["role_baseline_sha"])
    old=tuple(sorted((p["name"],p["container_id"]) for p in h["peers"].values()))+((work.path.name+"-reviewer",a["reviewer_container_id"]),)
    need(_business_containers(h["scratch_token"])=={runtime}|{n for n,_ in old})
    root,inode,resources=_old_native(work,b,a,h,history)
    browser=_browser_public(work,a,history)
    lock=work.path/"phase.lock";st=lock.lstat();needle=(h["lock_dev"],h["lock_ino"])
    need((st.st_dev,st.st_ino)==needle and _read_fixed(work,"phase.lock")==("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+history.public.binding_sha+"\n"+h["scratch_token"]+"\n").encode("ascii"))
    held=_lock_present(*needle)
    phase=_phase1(runtime,b,history.public.binding_sha)
    need(_resolve_work(work_fd)==work);_origin((1,),work_fd)
    return PreRetirementObservation(work,history,phase,root,inode,resources,old,browser,needle,held)

def _observe_retired(work_fd,pre):
    _origin((2,3,4),work_fd)
    need(type(pre) is PreRetirementObservation and pre.execution_authorized is False)
    work=_resolve_work(work_fd);need(work==pre.work)
    b,sc,h,a=_verified_scope(work,pre.history);runtime=_runtime(work,sc,h,retired=True)
    need(verify_runtime_live(sc,h["scratch_token"]) is True and _business_containers(h["scratch_token"])=={runtime})
    # Actual old fixed resources absent, including exact observed IDs, not
    # just resource names or a caller's reserved-list declaration.
    need(not _label_inventory(pre.history.native_locator[0]) and all(inspect_resource(k,n) is None for k,n,_ in pre.native_resources) and all(inspect_resource("container",n) is None for n,_ in pre.old_business_containers))
    old_ids={v for k,n,v in pre.native_resources if k=="container"}|{v for n,v in pre.old_business_containers}
    need(not (_container_ids()&old_ids) and not os.path.lexists(pre.native_root))
    bp=pre.browser;proc=Path("/proc")/str(bp.pid)
    if proc.exists():need(int((proc/"stat").read_text().rsplit(")",1)[1].split()[19])!=bp.start_ticks)
    need(not os.path.lexists(bp.plan.parent) and not os.path.lexists(Path("/tmp")/(work.path.name+"-browser")))
    need(not os.path.lexists(work.path/"phase.lock") and not _lock_present(*pre.old_lock_inode))
    from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
    need(not os.path.lexists(CUSTODY) and not os.path.lexists(work.path/"continued-phase-pki"))
    for name in ("customer","customer-state","customer-roles","reviewer","reviewer-state","ui-pki","pki","reviewer-browser-witness.json","operator-private.key"):
        need(not os.path.lexists(work.path/name))
    # Exact restored signed baseline, no old temporary or customer connections.
    need(_hashes(_read_config(sc["target_container_id"]))==h["initial_hashes"])
    ident=_ident(sc["target_container_id"]);need(ident==INITIAL_IDENT and digest(ident)==h["socket_mount"]["initial_ident_sha"])
    need(digest(canonical(temporary_role_state(runtime)))==h["role_baseline_sha"] and catalogue_fingerprint(runtime)==h["catalogue_sha"])
    need(read_only(runtime,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19" and read_only(runtime,"SELECT count(*) FROM pg_stat_activity WHERE datname='smarton' AND client_addr IS NOT NULL")=="0")
    socket=_socket(work,h)
    try:c=psycopg.connect(host=str(socket),port=5432,dbname="smarton",user="smarton_admin",connect_timeout=3)
    except psycopg.Error:need(read_only(runtime,"SELECT (current_user='smarton_admin' AND session_user='smarton_admin' AND inet_client_addr() IS NULL)::text")=="true")
    else:c.close();need(False)
    after=_phase1(runtime,b,pre.history.public.binding_sha,pre.phase1);need(after==pre.phase1)
    retirement=digest(canonical(dict(purpose="SMARTON_CURRENT115_PRODUCT_TEST_PHASE1_RESTORED_OBSERVATION_V1",binding_sha=pre.history.public.binding_sha,phase1_commitment=after.commitment,original_deadline_us=after.deadline_us,phase1_permit_sha=pre.history.public.owner_permission_sha,host_approval_sha=pre.history.public.host_approval_sha,initial_hashes=h["initial_hashes"],initial_ident_sha=h["socket_mount"]["initial_ident_sha"],role_baseline_sha=h["role_baseline_sha"],catalogue_sha=h["catalogue_sha"],external_custody_absent=True,execution_authorized=False)))
    need(_resolve_work(work_fd)==work);_origin((2,3,4),work_fd)
    return ChildRetirementObservation(pre,after,pre.history.public.binding_sha,pre.history.public.scratch_sha,retirement)

def verify_preliminary_child_retired_current(work_fd,pre):
    _origin((2,),work_fd)
    return _observe_retired(work_fd,pre)

def verify_preliminary_child_current_again(work_fd,retired):
    _origin((2,3,4),work_fd)
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False)
    actual=_observe_retired(work_fd,retired.pre);need(actual==retired)
    return actual

def observe_preliminary_old_native_live(work_fd,history):
    """Fixed independent child read-only public live observation before retirement.

    The caller must retain its own independently verified PublicHistory and
    genuine phase1 START observation. This reader derives all resource
    identifiers from that history and actual root-protected sources, never
    supplied hashes or generic dicts. No old credential equality is inferred.
    """
    _origin((1,),work_fd);need(os.geteuid()==0)
    from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as release
    need(type(history) is PublicHistory and history.execution_authorized is False and type(history.native_public) is NativePublicHistory
        and history.native_public.execution_authorized is False)
    old=history.native_public;work=release._resolve_work(work_fd);b,sc,h,actor=release._verified_scope(work,history)
    root,inode,resources=_old_native(work,b,actor,h,history)
    token,ui_id,issuer_id,issuer_image=history.native_locator;prefix="smarton-product-native-"+token
    deadline=min(history.original_binding_expiry,b["expires_at"],actor["expires_at"],h["expires_at"])
    need(history.capture_time<=int(time.time())<deadline and root==Path("/tmp")/prefix and inode==old.work_inode)
    def current_root():
        a=root.lstat();need(root.resolve()==root and stat.S_ISDIR(a.st_mode) and
            (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*old.work_inode))
    current_root()
    policy_path=root/"operator-policy.json";approval_path=root/"approved-precursor.json";map_path=root/"approved-public-keys.json"
    policy_raw=protected_read(policy_path,16384);policy_read_sha=digest(policy_raw)
    # This self-observed policy hash is only stable readback, not signed
    # authority; all important policy fields cross-link actual signed facts.
    policy,p=read_policy(policy_path,policy_read_sha);need(p==root and policy["token"]==token and policy["ui_network_id"]==ui_id and policy["issuer_image_id"]==issuer_image)
    raw=protected_read(approval_path,16384);need(digest(raw)==old.approval_sha==b["identity_approval_sha"])
    approval=parse_approval(raw,expected_sha=old.approval_sha,now=int(time.time()));a=approval.record()
    need(old.dual_policy_sha==b["native_key_policy_sha"] and (a["tenant"],a["actors"],a["customer_external_sub"],a["reviewer_external_sub"])==
        (b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
    need(all(policy[k]==a[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")))
    approved=protected_read(map_path,16384);need(digest(approved)==old.public_map_sha)
    # Public cert/CA and strictly public projection only. No old credential
    # files, realm, private key or their digest of read content.
    ca=protected_read(root/"pki/issuer/ca.pem");leaf=protected_read(root/"pki/issuer/server.pem")
    dbca=protected_read(root/"pki/db/ca.pem");uica=protected_read(root/"pki/ui/ca.pem");uileaf=protected_read(root/"pki/ui/server.pem")
    need((digest(dbca),digest(uica),digest(uileaf))==(a["db_ca_sha"],a["ui_ca_sha"],a["ui_cert_sha"]))
    projection=_public_projection(approval)
    def public_mounted():
        need(native._read_fixed_group_file(root/"issuer/projection.txt",0,16384)==projection and
            native._read_fixed_group_file(root/"issuer/issuer-ca.pem",0,65536)==ca and
            native._read_fixed_group_file(root/"issuer/issuer-tls-cert.pem",0,65536)==leaf and
            native._read_fixed_group_file(root/"issuer/identity-db-ca.pem",0,65536)==dbca)
    def config():
        item=owned("container",prefix+"-issuer",token);no_ports(item)
        need((item["Id"],item["Image"],item["State"]["Running"])==(issuer_id,issuer_image,True))
        from tests.deploy.current115_product_test_phase2_strict40_native_observation import _verify_db_issuer_config
        return _verify_db_issuer_config(policy,root,token,item,approval,projection)
    public_mounted();first_config=config();need(db_observation(policy)==a["identity_db_cluster"])
    spki=_public_live_keys(policy,root,approval,approved,old,ca,leaf)
    public_mounted();need(config()==first_config and db_observation(policy)==a["identity_db_cluster"])
    need(protected_read(policy_path,16384)==policy_raw and read_policy(policy_path,policy_read_sha)==(policy,root) and
        protected_read(approval_path,16384)==raw and protected_read(map_path,16384)==approved and
        protected_read(root/"pki/issuer/ca.pem")==ca and protected_read(root/"pki/issuer/server.pem")==leaf and
        protected_read(root/"pki/db/ca.pem")==dbca and protected_read(root/"pki/ui/ca.pem")==uica and protected_read(root/"pki/ui/server.pem")==uileaf)
    after=release._resolve_work(work_fd);nb,nsc,nh,na=release._verified_scope(after,history)
    need(after==work and (nb,nsc,nh,na)==(b,sc,h,actor) and _old_native(after,nb,na,nh,history)==(root,inode,resources))
    current_root();need(int(time.time())<min(deadline,a["expires_at"]))
    _origin((1,),work_fd)
    return OldNativeLivePublicObservation(approval.digest,old.dual_policy_sha,old.public_map_sha,spki,inode,resources,issuer_id,issuer_image,
        ui_id,a["identity_db_cluster"],a["issuer_ca_sha"],a["issuer_cert_sha"],policy_read_sha)

def observe_preliminary_independent_issuer(work_fd,retired):
    _origin((3,4),work_fd)
    from tests.deploy.current115_product_test_phase2_strict40_native_observation import observe_independent_issuer,IndependentIssuerCurrentObservation
    from tests.deploy.current115_product_test_post_start_a01_native_observer import NativeIssuerObservation
    # The fixed native leaf independently measures actual current before
    # and after issuer/locator observation. Return its exact typed actual
    # current, not a caller expectation or a fabricated observation.
    actual=observe_independent_issuer(work_fd,retired)
    need(type(actual) is IndependentIssuerCurrentObservation and actual.execution_authorized is False)
    need(type(actual.current) is ChildRetirementObservation and actual.current.execution_authorized is False and actual.current==retired)
    need(type(actual.issuer) is NativeIssuerObservation and actual.issuer.execution_authorized is False)
    _origin((3,4),work_fd);return actual


def observe_preliminary_stopped_reviewer(work_fd,retired):
    _origin((4,),work_fd)
    from tests.deploy.current115_product_test_phase2_strict40_native_observation import observe_independent_stopped_reviewer
    from tests.deploy.current115_product_test_post_start_a01_native_observer import StoppedReviewerObservation
    need(verify_preliminary_child_current_again(work_fd,retired)==retired)
    actual=observe_independent_stopped_reviewer(work_fd,retired)
    need(type(actual) is StoppedReviewerObservation and actual.execution_authorized is False and verify_preliminary_child_current_again(work_fd,retired)==retired)
    _origin((4,),work_fd);return actual
