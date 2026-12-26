"""Dormant independent child read-only retired/current runtime locator.

No in-process supervisor, LiveContext, credentials, generic RPC or work
admission. A future fixed child must capture independently verified public
history before old custody retirement and retain its own actual pre-observed
START state. Process origin/WHEN barrier intentionally remains HARD HOLD.
"""
from dataclasses import dataclass
from pathlib import Path
from ipaddress import IPv4Network
import fcntl,json,os,re,stat,subprocess,sys,time
import psycopg
from tests.deploy.current115_product_test_phase2_public_history import PublicHistory,NativePublicHistory,_public_map_fingerprints
from tests.deploy.current115_product_test_old_public_custody import OldPublicCustodyObservation
from tests.deploy.current115_product_test_business_scratch import BUSINESS_LABEL,SCRATCH_FIELDS,business_catalog,read_only,literal,verify_runtime_live,sha_scratch
from tests.deploy.current115_product_test_native_scratch import LABEL,cmd,owned,inspect_resource,exact_network,no_ports
from tests.deploy.current115_product_test_original_source import verify_original_source_by_id
from tests.deploy.current115_product_test_continued_phase_host import _hash_file,_read_config,_hashes,_docker_exec,temporary_role_state,INITIAL_IDENT,DIR,canonical,digest
from tests.deploy.current115_product_test_continued_host import catalogue_fingerprint,ROOT_MAP
from tests.deploy.current115_product_test_short_socket_path import short_socket_path
from tests.deploy.current115_product_test_post_start_a01 import PHASE1_SQL,PhaseOne,_actor_rows_record,_verify_phase1_public_record
from tests.deploy.current115_product_test_phase2_dual_topology_observer import _label_inventory
from tests.deploy.current115_product_test_phase1_retired_revalidation import _container_ids
from tests.deploy.current115_product_test_owner_current_bridge import START_ROLES,A01_ROLES
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_CHILD_RUNTIME_LOCATOR_PINS=()
PUBLIC_NAMES=frozenset(("binding.json","scratch.json","continued-host-approval.json","independent-owner-current-decision.json","reviewer-browser-witness.json","phase.lock"))
NATIVE_PUBLIC_NAMES=frozenset(("operator-policy.json","approved-precursor.json","approved-public-keys.json"))
PHASE_PUBLIC_NAMES=frozenset(("server-ca.pem","client-ca.pem","client-crl.pem","ca.pem","crl.pem"))

def need(ok):
    if ok is not True:raise ValueError("independent child runtime locator HOLD")
def gate():
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin
    require_fresh_evidence_child_origin(stages=(1,2,3))

@dataclass(frozen=True,slots=True,repr=False)
class OwnedWork:
    fd:int
    path:Path
    inode:tuple

def _directory(fd,path,inode):
    need(type(fd) is int and fd>=3 and path.is_absolute() and path.resolve()==path and Path(os.readlink("/proc/self/fd/"+str(fd)))==path)
    a=os.fstat(fd);b=path.lstat()
    need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and stat.S_ISDIR(a.st_mode) and stat.S_ISDIR(b.st_mode)
        and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,0,0o700,*inode)
        and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_dev,b.st_ino)==(0,0,0o700,*inode))
    return a

def _resolve_work(fd):
    need(type(fd) is int and fd>=3)
    path=Path(os.readlink("/proc/self/fd/"+str(fd)));a=os.fstat(fd);inode=(a.st_dev,a.st_ino)
    _directory(fd,path,inode)
    parent=path.parent;p=parent.lstat()
    need(parent.parent==Path("/tmp") and re.fullmatch(r"smarton-prospective115-[a-f0-9]{12}-[a-z0-9_]{8}",parent.name) is not None and re.fullmatch(r"smarton-product-business-[a-f0-9]{12}",path.name) is not None
        and parent.resolve()==parent and stat.S_ISDIR(p.st_mode) and (p.st_uid,p.st_gid,stat.S_IMODE(p.st_mode))==(0,0,0o700))
    return OwnedWork(fd,path,inode)

def _read_fixed(work,name,allowed=PUBLIC_NAMES,limit=16384):
    need(type(work) is OwnedWork and name in allowed and allowed in (PUBLIC_NAMES,NATIVE_PUBLIC_NAMES,PHASE_PUBLIC_NAMES) and (limit==16384 or allowed==PHASE_PUBLIC_NAMES and limit==65536))
    _directory(work.fd,work.path,work.inode)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=work.fd)
    try:
        a=os.fstat(fd);b=os.stat(name,dir_fd=work.fd,follow_symlinks=False)
        stable=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=limit and stable(a)==stable(b))
        raw=os.pread(fd,limit+1,0)
        need(len(raw)==a.st_size and stable(a)==stable(os.fstat(fd))==stable(os.stat(name,dir_fd=work.fd,follow_symlinks=False)))
        _directory(work.fd,work.path,work.inode)
        return raw
    finally:os.close(fd)

def _canonical_record(raw):
    def pairs(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and canonical(v)==raw)
    return v

def _verified_scope(work,history):
    need(type(history) is PublicHistory and history.execution_authorized is False and type(history.public) is OldPublicCustodyObservation and history.public.execution_authorized is False and history.work_inode==work.inode)
    from tests.deploy.current115_product_test_continued_phase_host import FIELDS as HOST_FIELDS
    from tests.deploy.current115_product_test_owner_current_signer import FIELDS as ACTOR_FIELDS
    raw=_read_fixed(work,"binding.json");need(digest(raw)==history.public.binding_sha);b=_canonical_record(raw)
    sc=_canonical_record(_read_fixed(work,"scratch.json"));need(set(sc)==SCRATCH_FIELDS and sha_scratch(sc)==history.public.scratch_sha==b["scratch_identity_commitment_sha"])
    raw=_read_fixed(work,"continued-host-approval.json");need(digest(raw)==history.public.host_approval_sha);h=_canonical_record(raw);need(set(h)==HOST_FIELDS)
    raw=_read_fixed(work,"independent-owner-current-decision.json");need(digest(raw)==history.public.actor_decision_sha);a=_canonical_record(raw);need(set(a)==ACTOR_FIELDS)
    need((h["binding_sha"],h["scratch_sha"],h["owner_permission_sha"],h["scratch_token"],h["runtime_id"],h["runtime_image"],h["network_id"],h["network_name"],h["source_archive_sha"])==
        (history.public.binding_sha,history.public.scratch_sha,history.public.owner_permission_sha,work.path.name.rsplit("-",1)[1],sc["target_container_id"],sc["target_image_id"],sc["network_id"],sc["network_name"],sc["source_archive_sha"]))
    need((a["binding_sha"],a["scratch_sha"],a["request_key"],a["actor_map"])==(history.public.binding_sha,history.public.scratch_sha,b["request_key"],b["actors"]))
    need((a["native_identity_token"],a["native_ui_network_id"],a["native_issuer_container_id"],a["native_issuer_image_id"])==history.native_locator)
    need((h["peers"]["customer"]["container_id"],h["peers"]["customer"]["image_id"])==(a["customer_container_id"],a["customer_image_id"]))
    return b,sc,h,a

def _business_item(kind,name,token):
    item=inspect_resource(kind,name);need(item is not None)
    labels=item["Config"]["Labels"] if kind in ("image","container") else item["Labels"]
    need(labels.get(BUSINESS_LABEL)==token)
    return item

def _runtime(work,sc,h,*,retired):
    token=h["scratch_token"];runtime=work.path.name+"-runtime"
    r=_business_item("container",runtime,token);no_ports(r)
    need((r["Id"],r["Image"],r["State"]["Running"])==(sc["target_container_id"],sc["target_image_id"],True) and set(r["NetworkSettings"]["Networks"])=={sc["network_name"]} and r["NetworkSettings"]["Networks"][sc["network_name"]]["IPAddress"]==sc["db_ip"])
    vol=_business_item("volume",sc["target_volume"],token);need(vol["Name"]==sc["target_volume"])
    mounts=r["Mounts"];need(len(mounts)==3)
    want={("volume",sc["target_volume"],"/var/lib/postgresql/data",True),("bind",str(work.path/"runtime"),"/run/smarton-product-test-business-runtime",False),("bind",str(short_socket_path(work.path)),"/var/run/postgresql",True)}
    actual={(m["Type"],m.get("Name") if m["Type"]=="volume" else m["Source"],m["Destination"],m["RW"]) for m in mounts};need(actual==want)
    network=_business_item("network",sc["network_name"],token);need(network["Id"]==sc["network_id"] and network["Internal"] is True and network["Driver"]=="bridge" and network["IPAM"]["Config"]==[{"Subnet":sc["private_cidr"],"Gateway":str(IPv4Network(sc["private_cidr"]).network_address+1)}])
    expected={runtime:sc["db_ip"]};optional={}
    if not retired:
        from tests.deploy.current115_product_test_continued_phase_host import _relay_peer
        for kind,peer in h["peers"].items():
            item=_business_item("container",peer["name"],token);no_ports(item)
            need((item["Id"],item["Image"])==(peer["container_id"],peer["image_id"]))
            if kind=="customer":
                need(item["State"]["Running"] is True);expected[peer["name"]]=peer["ip"]
            elif _relay_peer(item,peer,h["network_name"],retirement=True):expected[peer["name"]]=peer["ip"]
            else:optional[peer["name"]]=peer["ip"]
    actual={x["Name"]:x["IPv4Address"].split("/")[0] for x in (network.get("Containers") or {}).values()};need(all(actual.get(k)==v for k,v in expected.items()) and set(actual)<=set(expected)|set(optional) and all((expected|optional)[k]==v for k,v in actual.items()))
    mounted=_docker_exec(sc["target_container_id"],"0","sha256sum","/run/smarton-product-test-business-runtime/approval.txt").decode("ascii").split()
    need(len(mounted)==2 and mounted[0]==sc["approval_mount_sha"])
    need(verify_original_source_by_id(sc) is True and _hash_file(work.path/"source.tar")==sc["source_archive_sha"] and business_catalog(runtime)==(sc["cluster_identifier"],sc["journal_sha"],sc["plan_sha"]))
    _directory(work.fd,work.path,work.inode)
    return runtime

def _phase1(runtime,b,binding_sha,expected=None):
    args=(b["tenant"],b["actors"]["customer_subject"],b["request_key"],[x[0] for x in _actor_rows_record(b["actors"])])
    t,s,k,actors=args;parts=PHASE1_SQL.split("%s");need(len(parts)==5)
    vals=(literal(t),literal(s),literal(k),"ARRAY["+",".join(literal(a) for a in actors)+"]")
    raw=read_only(runtime,"".join(p+v for p,v in zip(parts,vals))+parts[-1]);need(type(raw) is str and 0<len(raw)<=16384)
    rows=json.loads(raw);need(type(rows) is dict and type(rows.get("run")) is list and len(rows["run"])==5 and type(rows["run"][4]) is int)
    now=int(time.time());deadline=rows["run"][4] if expected is None else expected.deadline_us
    phase=_verify_phase1_public_record(rows,b=b,binding_sha=binding_sha,now=now,expected_deadline_us=deadline,expected_commitment=None if expected is None else expected.commitment)
    need(read_only(runtime,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)||'|'||(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0|0|0|0")
    return phase

def _business_containers(token):
    raw=cmd("docker","container","ls","--all","--filter","label="+BUSINESS_LABEL+"="+token,"--format","{{.Names}}").decode("ascii")
    names=raw.splitlines();need(len(names)==len(set(names)) and all(re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,127}",n) is not None for n in names))
    return set(names)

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
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import _set_child_hold_checkpoint
    _set_child_hold_checkpoint(111)
    token,ui_id,issuer_id,issuer_image=history.native_locator;prefix="smarton-product-native-"+token
    root=Path("/tmp")/prefix
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);native=OwnedWork(fd,root,(st.st_dev,st.st_ino));_directory(fd,root,native.inode)
        historical=history.native_public
        need(type(historical) is NativePublicHistory and historical.execution_authorized is False and native.inode==historical.work_inode)
        _set_child_hold_checkpoint(121)
        approval_raw=_read_fixed(native,"approved-precursor.json",NATIVE_PUBLIC_NAMES)
        need(digest(approval_raw)==historical.approval_sha==b["identity_approval_sha"]);approval=_canonical_record(approval_raw)
        _set_child_hold_checkpoint(122)
        public_raw=_read_fixed(native,"approved-public-keys.json",NATIVE_PUBLIC_NAMES)
        fingerprints=_public_map_fingerprints(public_raw)
        need(digest(public_raw)==historical.public_map_sha and fingerprints==historical.public_spki)
        from internal.runtime.current115_product_test_native_identity import CUSTOMER_AUDIENCE
        from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
        need((approval["issuer"],approval["customer_audience"],approval["reviewer_audience"])==(ISSUER,CUSTOMER_AUDIENCE,AUDIENCE))
        _set_child_hold_checkpoint(123)
        dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":historical.approval_sha,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[approval["customer_external_sub"],approval["reviewer_external_sub"]],"public":dict(fingerprints)}
        need(digest(canonical(dual))==historical.dual_policy_sha==b["native_key_policy_sha"])
        _set_child_hold_checkpoint(112)
        policy=_canonical_record(_read_fixed(native,"operator-policy.json",NATIVE_PUBLIC_NAMES))
        from tests.deploy.current115_product_test_native_scratch_operator import FIELDS as NATIVE_FIELDS,db_observation
        need(set(policy)==NATIVE_FIELDS and (policy["token"],policy["work"],policy["db_name"],policy["db_network"],policy["ui_network"],policy["volume"],policy["ui_network_id"],policy["issuer_image_id"])==(token,str(root),prefix+"-db",prefix+"-dbnet",prefix+"-uinet",prefix+"-identity",ui_id,issuer_image))
        need(all(policy[k]==approval[k] for k in ("tenant","actors","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip")))
        need((approval["tenant"],approval["actors"],approval["customer_external_sub"],approval["reviewer_external_sub"])==(b["tenant"],b["actors"],b["customer_external_sub"],b["reviewer_external_sub"]))
        _set_child_hold_checkpoint(113)
        expected,business=_expected_old_native_resources(work,token,a,h)
        actual_inventory=_label_inventory(token)
        if actual_inventory!=expected:
            # Fixed inventory class only; never publish synthetic labels,
            # paths, IDs or actual names. Equality remains fail-closed.
            if type(actual_inventory) is frozenset:
                for kind,code in (("image",124),("container",125),("network",126),("volume",127)):
                    if {x for x in actual_inventory if x[0]==kind}!={x for x in expected if x[0]==kind}:
                        _set_child_hold_checkpoint(code);break
        need(actual_inventory==expected)
        _set_child_hold_checkpoint(70)
        items=_batch_owned_old_native_resources(work,token,a,h)
        need(set(items)==expected)
        need(_verify_inherited_business_resources(items,business,token,h["scratch_token"]) is True)
        _set_child_hold_checkpoint(114)
        issuer=items[("container",prefix+"-issuer")];no_ports(issuer)
        need((issuer["Id"],issuer["Image"],issuer["State"]["Running"])==(issuer_id,issuer_image,True) and set(issuer["NetworkSettings"]["Networks"])=={prefix+"-dbnet",prefix+"-uinet"})
        _set_child_hold_checkpoint(71)
        mounts=issuer["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(root/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(root/"active-realm.json")})
        env=dict(x.split("=",1) for x in issuer["Config"]["Env"] if "=" in x);need(env.get("SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256")==historical.approval_sha)
        _set_child_hold_checkpoint(115)
        need(db_observation(policy)==approval["identity_db_cluster"])
        customer=work.path.name+"-customer";reviewer=work.path.name+"-reviewer";business_token=work.path.name.rsplit("-",1)[1]
        from tests.deploy.current115_product_test_owner_current_signer import _app,CUSTOMER_ENTRY,REVIEWER_ENTRY
        pins=(b["native_approval_sha"],history.public.binding_sha,b["identity_approval_sha"],b["native_key_policy_sha"],b["product_identity_policy_sha"],b["scratch_identity_commitment_sha"])
        _set_child_hold_checkpoint(116)
        _app(business_token,"customer",a["customer_container_id"],a["customer_image_id"],CUSTOMER_ENTRY,pins+(a["customer_material_sha"],),{work.path.name+"-network":b["customer_business_ip"],prefix+"-uinet":b["customer_ui_ip"]},[("/run/smarton-product-test-canonical-customer",work.path/"customer",False),("/run/smarton-product-test-business-role",work.path/"customer-roles",False),("/run/smarton-product-test-canonical-state",work.path/"customer-state",True)])
        _set_child_hold_checkpoint(117)
        _app(business_token,"reviewer",a["reviewer_container_id"],a["reviewer_image_id"],REVIEWER_ENTRY,pins,{prefix+"-uinet":b["reviewer_ui_ip"]},[("/run/smarton-product-test-reviewer-native",work.path/"reviewer",False),("/run/smarton-product-test-reviewer-state",work.path/"reviewer-state",True)])
        _set_child_hold_checkpoint(118)
        state=work.path/"reviewer-state/initial.sqlite";si=state.lstat();need(state.resolve()==state and stat.S_ISREG(si.st_mode) and (si.st_uid,si.st_gid,stat.S_IMODE(si.st_mode),si.st_nlink,si.st_dev,si.st_ino)==(65534,65534,0o600,1,a["reviewer_state_dev"],a["reviewer_state_ino"]))
        _set_child_hold_checkpoint(119)
        _set_child_hold_checkpoint(72)
        exact_network(prefix+"-dbnet",policy["db_network_id"],token,approval["db_cidr"],{prefix+"-db":approval["db_ip"],prefix+"-issuer":approval["issuer_db_ip"]})
        _set_child_hold_checkpoint(73)
        exact_network(prefix+"-uinet",ui_id,token,approval["ui_cidr"],{prefix+"-issuer":approval["issuer_ui_ip"],customer:b["customer_ui_ip"],reviewer:b["reviewer_ui_ip"]})
        resources=tuple(sorted((k,n,item["Name"] if k=="volume" else item["Id"]) for (k,n),item in items.items()))
        _set_child_hold_checkpoint(120)
        need(_read_fixed(native,"approved-precursor.json",NATIVE_PUBLIC_NAMES)==approval_raw and _read_fixed(native,"approved-public-keys.json",NATIVE_PUBLIC_NAMES)==public_raw)
        _directory(fd,root,native.inode)
        _set_child_hold_checkpoint(59)
        return root,native.inode,resources
    finally:os.close(fd)

@dataclass(frozen=True,slots=True,repr=False)
class _BrowserPublicObservation:
    pid:int
    uid:int
    start_ticks:int
    plan:Path
    plan_inode:tuple
    plan_hash_recomputed:bool=False

def _browser_public(work,a,history):
    from tests.deploy.current115_product_test_owner_current_signer import BROWSER_FIELDS,BROWSER_PURPOSE
    raw=_read_fixed(work,"reviewer-browser-witness.json");need(digest(raw)==a["reviewer_browser_witness_sha"])
    v=_canonical_record(raw);need(set(v)==BROWSER_FIELDS and v["purpose"]==BROWSER_PURPOSE and v["binding_sha"]==a["binding_sha"] and v["reviewer_session_sha"]==a["reviewer_session_sha"])
    need(type(v["observed_at"]) is int and v["observed_at"]<=history.capture_time and v["event_sha"]==digest(("PRODUCT_TEST_REVIEWER_INITIAL_READY "+v["reviewer_session_sha"]+"\n").encode("ascii")) and type(v["browser_plan_sha"]) is str and re.fullmatch(r"[a-f0-9]{64}",v["browser_plan_sha"]) is not None)
    plan=Path(v["browser_plan_path"]);need(plan==Path("/tmp")/(work.path.name+"-reviewer-browser")/"reviewer-plan.json" and plan.resolve()==plan)
    p=plan.lstat();d=plan.parent.lstat()
    need(stat.S_ISREG(p.st_mode) and (p.st_uid,stat.S_IMODE(p.st_mode),p.st_nlink)==(0,0o440,1) and stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,p.st_gid,0o750))
    pid,uid,ticks=v["browser_pid"],v["browser_uid"],v["browser_start_ticks"]
    need(type(pid) is int and pid>1 and type(uid) is int and uid not in (0,65534) and type(ticks) is int and ticks>0)
    proc=Path("/proc")/str(pid);status=(proc/"status").read_text()
    from tests.deploy.current115_product_test_owner_current_signer import _status_credentials
    need(_status_credentials(status,uid,p.st_gid) and int((proc/"stat").read_text().rsplit(")",1)[1].split()[19])==ticks)
    argv=(proc/"cmdline").read_bytes().rstrip(b"\0").split(b"\0");source=ROOT/"tests/deploy/current115_product_test_reviewer_initial_browser_child.py"
    need(len(argv)==5 and Path(os.fsdecode(argv[0])).resolve()==Path(sys.executable).resolve() and argv[1:]==[b"-B",os.fsencode(source),os.fsencode(plan),v["browser_plan_sha"].encode("ascii")] and digest(source.read_bytes())==v["browser_source_sha"])
    # Plan includes old password/OTP. NEVER read its bytes/hash here. Signed
    # historical argv pin and observed inode/PID only, not fresh byte proof.
    q=plan.lstat();need((q.st_dev,q.st_ino,q.st_mode,q.st_nlink)==(p.st_dev,p.st_ino,p.st_mode,p.st_nlink))
    return _BrowserPublicObservation(pid,uid,ticks,plan,(p.st_dev,p.st_ino))

def _lock_present(dev,ino):
    major,minor=os.major(dev),os.minor(dev)
    found=False
    for line in Path("/proc/locks").read_text().splitlines():
        values=re.findall(r"(?<![0-9A-Fa-f])([0-9a-fA-F]+):([0-9a-fA-F]+):([0-9]+)(?![0-9])",line)
        need(len(values)==1)
        x,y,z=values[0]
        if (int(x,16),int(y,16),int(z))==(major,minor,ino):found=True
    return found

def _socket(work,h):
    sm=h["socket_mount"];p=short_socket_path(work.path);a=p.lstat();b=p.parent.lstat()
    need(str(p)==sm["path"] and p.resolve()==p and (a.st_dev,a.st_ino,b.st_dev,b.st_ino)==(sm["device"],sm["inode"],sm["parent_device"],sm["parent_inode"]) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(70,70,0o700) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode))==(0,0,0o700) and stat.S_ISSOCK((p/".s.PGSQL.5432").lstat().st_mode))
    return p

def _ident(runtime_id):
    return _docker_exec(runtime_id,"0","sh","-ec",'p="$1"; test -f "$p" && test ! -L "$p" && test "$(stat -c "%u:%g:%a:%h" "$p")" = "$(id -u postgres):$(id -g postgres):400:1" && cat "$p"',"sh",DIR+"/pg_ident.conf")

def _phase_public(work,parts,name):
    # Exact fixed public CA/CRL path only; never role, server or identity key.
    need((parts,name) in ((("runtime",),"server-ca.pem"),(("runtime",),"client-ca.pem"),(("runtime",),"client-crl.pem"),(("continued-phase-pki","start"),"ca.pem"),(("continued-phase-pki","start"),"crl.pem"),(("continued-phase-pki","a01"),"ca.pem"),(("continued-phase-pki","a01"),"crl.pem")))
    opened=[];current=work
    try:
        for part in parts:
            _directory(current.fd,current.path,current.inode)
            fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current.fd);opened.append(fd)
            st=os.fstat(fd);current=OwnedWork(fd,current.path/part,(st.st_dev,st.st_ino));_directory(fd,current.path,current.inode)
        result=_read_fixed(current,name,PHASE_PUBLIC_NAMES,65536)
        _directory(work.fd,work.path,work.inode)
        return result
    finally:
        for fd in reversed(opened):os.close(fd)

def _verify_start_config(work,sc,h,a):
    from tests.deploy.current115_product_test_continued_runtime_profile import INITIAL,START,CUSTOMER_ROLES,CUSTOMER_CN,START_CN,A01_CN,_render_hba,_server_ca,root_client_ca,exact_ip
    policy=a["client_policy"];net=IPv4Network(sc["private_cidr"],strict=True)
    customer=exact_ip(sc["customer_business_ip"],net);start=exact_ip(policy["start_client_ip"],net);a01=exact_ip(policy["a01_client_ip"],net)
    need(len({exact_ip(sc["db_ip"],net),exact_ip(sc["reviewer_business_ip"],net),customer,start,a01})==5)
    initial,_=_render_hba(customer,start,a01,INITIAL);start_hba,roles=_render_hba(customer,start,a01,START)
    need(roles==frozenset(CUSTOMER_ROLES)|START_ROLES and not roles&A01_ROLES)
    server=_phase_public(work,("runtime",),"server-ca.pem");customer_ca=_phase_public(work,("runtime",),"client-ca.pem");customer_crl=_phase_public(work,("runtime",),"client-crl.pem")
    start_ca=_phase_public(work,("continued-phase-pki","start"),"ca.pem");start_crl=_phase_public(work,("continued-phase-pki","start"),"crl.pem")
    a01_ca=_phase_public(work,("continued-phase-pki","a01"),"ca.pem");a01_crl=_phase_public(work,("continued-phase-pki","a01"),"crl.pem")
    need(_hashes({"pg_hba.conf":initial,"client-ca.pem":customer_ca,"client-crl.pem":customer_crl})==h["initial_hashes"])
    need((policy["server_ca_sha"],policy["start_client_ca_sha"],policy["a01_client_ca_sha"])==(h["server_ca_sha"],h["start_client_ca_sha"],h["a01_client_ca_sha"]))
    now=int(time.time());keys=(_server_ca(server,h["server_ca_sha"],now),root_client_ca(customer_ca,customer_crl,expected_sha=h["initial_hashes"]["client-ca.pem"],expected_cn=CUSTOMER_CN,now=now),root_client_ca(start_ca,start_crl,expected_sha=h["start_client_ca_sha"],expected_cn=START_CN,now=now),root_client_ca(a01_ca,a01_crl,expected_sha=h["a01_client_ca_sha"],expected_cn=A01_CN,now=now))
    need(len(set(keys))==4 and all(v.endswith(b"\n") for v in (customer_ca,customer_crl,start_ca,start_crl)))
    need(_read_config(sc["target_container_id"])=={"pg_hba.conf":start_hba,"client-ca.pem":customer_ca+start_ca,"client-crl.pem":customer_crl+start_crl})

def _verify_start_role_vector(rows,baseline_sha):
    # Archived strategy roles are created LOGIN NOINHERIT PASSWORD NULL,
    # with CONNECT revoked: LOGIN alone is not an admitted credential.
    # START only installs passwords and grants CONNECT on its three roles.
    # Reconstruct that exact pre-START vector and bind every unchanged
    # field (including dormant LOGIN, membership and session counts) to
    # the independently signature-verified original role baseline.
    names=sorted(START_ROLES|A01_ROLES);browser="browser_session_runtime"
    need(type(baseline_sha) is str and re.fullmatch(r"[a-f0-9]{64}",baseline_sha) is not None)
    need(type(rows) is list and len(rows)==len(names) and all(type(r) is list and len(r)==12 and
        all(type(v) is bool for v in r[1:10]) and all(type(v) is int and v>=0 for v in r[10:]) for r in rows))
    need([r[0] for r in rows]==names)
    original=[]
    for r in rows:
        active=r[0] in START_ROLES or r[0]==browser
        if active:need(r[1:4]==[True,False,True])
        else:need(r[2:4]==[True,False])
        need(r[4:10]==[False]*6 and r[10]==0 and r[11]==0)
        restored=list(r)
        if r[0] in START_ROLES:restored[2:4]=[True,False]
        original.append(restored)
    need(digest(canonical(original))==baseline_sha)
    return True

def _before_start_roles(runtime,baseline_sha):
    need(_verify_start_role_vector(temporary_role_state(runtime),baseline_sha) is True)
    need(read_only(runtime,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")==str(19+len(START_ROLES)))

@dataclass(frozen=True,slots=True,repr=False)
class PreRetirementObservation:
    work:OwnedWork
    history:PublicHistory
    phase1:PhaseOne
    native_root:Path
    native_inode:tuple
    native_resources:tuple
    old_business_containers:tuple
    browser:_BrowserPublicObservation
    old_lock_inode:tuple
    old_lock_was_held:bool
    execution_authorized:bool=False

def _observe_start_before_retirement(work_fd,history,*,_final=False):
    """Fixed trusted child internal use only, after actual START and round."""
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin,_set_child_hold_checkpoint
    if _final is True:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin(1,work_fd=work_fd)
    else:
        need(_final is False);_set_child_hold_checkpoint(83);gate()
        require_fresh_evidence_child_origin(stages=(1,),work_fd=work_fd)
    work=_resolve_work(work_fd);b,sc,h,a=_verified_scope(work,history)
    _set_child_hold_checkpoint(84)
    runtime=_runtime(work,sc,h,retired=False);_socket(work,h)
    _set_child_hold_checkpoint(85)
    need(_ident(sc["target_container_id"])==ROOT_MAP);_verify_start_config(work,sc,h,a)
    _set_child_hold_checkpoint(86)
    _before_start_roles(runtime,h["role_baseline_sha"])
    _set_child_hold_checkpoint(87)
    old=tuple(sorted((p["name"],p["container_id"]) for p in h["peers"].values()))+((work.path.name+"-reviewer",a["reviewer_container_id"]),)
    need(_business_containers(h["scratch_token"])=={runtime}|{n for n,_ in old})
    _set_child_hold_checkpoint(88)
    root,inode,resources=_old_native(work,b,a,h,history)
    _set_child_hold_checkpoint(89)
    browser=_browser_public(work,a,history)
    _set_child_hold_checkpoint(90)
    lock=work.path/"phase.lock";st=lock.lstat();needle=(h["lock_dev"],h["lock_ino"])
    need((st.st_dev,st.st_ino)==needle and _read_fixed(work,"phase.lock")==("SMARTON_CURRENT115_PRODUCT_TEST_PHASE_LOCK_V1\n"+history.public.binding_sha+"\n"+h["scratch_token"]+"\n").encode("ascii"))
    held=_lock_present(*needle)
    _set_child_hold_checkpoint(91)
    phase=_phase1(runtime,b,history.public.binding_sha)
    return PreRetirementObservation(work,history,phase,root,inode,resources,old,browser,needle,held)

@dataclass(frozen=True,slots=True,repr=False)
class ChildRetirementObservation:
    pre:PreRetirementObservation
    phase1:PhaseOne
    binding_sha:str
    scratch_sha:str
    retirement_sha:str
    execution_authorized:bool=False
    @property
    def work(self):return self.pre.work
    @property
    def history(self):return self.pre.history

def _observe_retired(work_fd,pre,*,_final=False):
    if _final is True:
        from tests.deploy.current115_product_test_post_start_a01_final_history import require_final_history_origin
        require_final_history_origin((2,3),work_fd=work_fd)
    else:
        need(_final is False);gate()
        from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin
        require_fresh_evidence_child_origin(stages=(2,3),work_fd=work_fd)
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
    return ChildRetirementObservation(pre,after,pre.history.public.binding_sha,pre.history.public.scratch_sha,retirement)

def observe_child_start_current(work_fd,history):
    gate();return _observe_start_before_retirement(work_fd,history)

def verify_child_retired_current(work_fd,pre):
    gate()
    from tests.deploy.current115_product_test_phase2_fresh_evidence_observer import require_fresh_evidence_child_origin
    require_fresh_evidence_child_origin(stages=(2,),work_fd=work_fd)
    return _observe_retired(work_fd,pre)

def verify_child_current_again(work_fd,retired):
    gate();need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False)
    actual=_observe_retired(work_fd,retired.pre);need(actual==retired)
    return actual

def capture_child_locator(*,work_fd,read_barrier_fd,write_barrier_fd):
    """Actual child process/origin and fixed WHEN protocol not yet wired."""
    gate();need(False)
