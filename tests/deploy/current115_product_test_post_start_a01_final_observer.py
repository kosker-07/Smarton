"""Dormant final reviewer exact read-only witness.

No preliminary child origin, caller identity object, old durable receipt or
retired Strict39 result can authorize final decision. New final transport
must independently observe the expanded auth-only topology.
"""
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
import fcntl,json,os,re,select,stat,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy.current115_product_test_owner_current_signer import canonical,digest,need,parse
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_native_observer as native
from tests.deploy.current115_product_test_phase2_child_runtime_locator import ChildRetirementObservation
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,InitialIdentityObservation,observe_initial_identity

LOCATOR="final-reviewer-live-public.json"
LOCATOR_FIELDS=frozenset(("purpose","binding_sha","phase1_commitment","native_token","scope_sha","app_id","app_image_id","session_sha","browser_pid","browser_startticks","browser_uid","browser_gid","plan_sha","plan_dev","plan_ino","browser_dir_dev","browser_dir_ino"))
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_LIVE_REVIEWER_PUBLIC_LOCATOR_V1"

@dataclass(frozen=True,slots=True,repr=False)
class FinalReviewerWitness:
    phase1_commitment:str
    approval_sha:str
    scope_sha:str
    commitment:str
    preliminary_public_sha:str
    preliminary_spki_sha:str
    expires_at:int
    execution_authorized:bool=False

def gate():
    # Dedicated independent final host profile, live expanded topology and
    # retained history observation not yet reviewed. No real reads.
    need(False)

def _read_public_locator(origin):
    gate()
    need(type(origin) is profile.FinalOrigin and origin.execution_authorized is False)
    work=origin.work;fd=origin.fds[2]
    need(profile.common._scope_fd(fd)==(work.path,(work.dev,work.ino)))
    a=os.stat(LOCATOR,dir_fd=fd,follow_symlinks=False)
    readfd=os.open(LOCATOR,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        b=os.fstat(readfd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,0,0o400,1) and 0<a.st_size<=8192 and ident(a)==ident(b))
        raw=os.pread(readfd,8193,0)
        need(len(raw)==a.st_size and ident(a)==ident(os.fstat(readfd))==ident(os.stat(LOCATOR,dir_fd=fd,follow_symlinks=False)))
    finally:os.close(readfd)
    need(profile.common._scope_fd(fd)==(work.path,(work.dev,work.ino)))
    return parse(raw,digest(raw),LOCATOR_FIELDS)

def _observe_browser(v,root):
    # Exact live kernel identity, fixed plan, nonsecret hash only. The
    # independently retained final browser event must also be checked by
    # the final host; a protected locator alone is never event provenance.
    gate();pid=v["browser_pid"];uid=v["browser_uid"];gid=v["browser_gid"]
    need(all(type(x) is int and x>0 for x in (pid,uid,gid,v["browser_startticks"],v["plan_dev"],v["plan_ino"],v["browser_dir_dev"],v["browser_dir_ino"])))
    need(uid!=65534 and re.fullmatch(r"[a-f0-9]{64}",v["plan_sha"]) is not None)
    d=Path("/tmp")/(root.name+"-browser");plan=d/"reviewer-plan.json"
    a=d.lstat();b=plan.lstat()
    need(d.resolve()==d and plan.resolve()==plan and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,gid,0o750,v["browser_dir_dev"],v["browser_dir_ino"]))
    need(stat.S_ISREG(b.st_mode) and (b.st_uid,b.st_gid,stat.S_IMODE(b.st_mode),b.st_nlink,b.st_dev,b.st_ino)==(0,gid,0o440,1,v["plan_dev"],v["plan_ino"]) and 0<b.st_size<=4096)
    fd=os.open(plan,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(identity(os.fstat(fd))==identity(b))
        raw=os.pread(fd,4097,0);need(len(raw)==b.st_size and digest(raw)==v["plan_sha"] and identity(os.fstat(fd))==identity(b)==identity(plan.lstat()))
    finally:os.close(fd)
    p=Path("/proc")/str(pid);first=profile.common._proc_stat((p/"stat").read_bytes(),pid)
    need(first[1]==v["browser_startticks"])
    status=(p/"status").read_text().splitlines()
    for name,want in (("Uid:",uid),("Gid:",gid)):
        rows=[x.split()[1:] for x in status if x.startswith(name)];need(rows==[[str(want)]*4])
    browser=profile.ROOT/"tests/deploy/current115_product_test_reviewer_initial_browser_child.py"
    import sys
    need((p/"cmdline").read_bytes()==b"\0".join(os.fsencode(x) for x in (sys.executable,"-B",str(browser),str(plan),v["plan_sha"]))+b"\0")
    need(profile.common._proc_stat((p/"stat").read_bytes(),pid)==first and identity(plan.lstat())==identity(b) and (d.lstat().st_dev,d.lstat().st_ino)==(a.st_dev,a.st_ino))
    return (pid,first[1],uid,gid,a.st_dev,a.st_ino,b.st_dev,b.st_ino,v["plan_sha"])

@dataclass(frozen=True,slots=True,repr=False)
class _FinalBrowserEvent:
    browser:tuple
    pipe:tuple
    event_sha:str
    expires_at:int

_browser_event=None

def _pipe_writer_inventory(pipe):
    """Actual kernel read-back of all matching FD endpoints, no caller list."""
    gate();need(type(pipe) is tuple and len(pipe)==2 and all(type(x) is int and x>0 for x in pipe))
    wanted="pipe:["+str(pipe[1])+"]";writers=[]
    for process in Path("/proc").iterdir():
        if not re.fullmatch(r"[1-9][0-9]{0,8}",process.name):continue
        try:fds=tuple((process/"fd").iterdir())
        except FileNotFoundError:continue
        for fd in fds:
            if not re.fullmatch(r"[0-9]{1,9}",fd.name):need(False)
            try:link=os.readlink(fd)
            except FileNotFoundError:continue
            if link!=wanted:continue
            # After a matching descriptor is found, disappearance/rebind is
            # a failure, never silently ignored.
            st=fd.stat();need(stat.S_ISFIFO(st.st_mode) and (st.st_dev,st.st_ino)==pipe)
            flags=profile._remote_flags(fd)&os.O_ACCMODE
            need(flags in (os.O_RDONLY,os.O_WRONLY))
            need(os.readlink(fd)==wanted and (fd.stat().st_dev,fd.stat().st_ino)==pipe)
            if flags==os.O_WRONLY:writers.append((int(process.name),int(fd.name)))
    return tuple(sorted(writers))

def _exact_browser_writer(*,origin,browser_pid,pipe):
    gate()
    need(profile._proc(origin.parent_pid,"parent")[0][1]==origin.parent_ticks)
    proc=Path("/proc")/str(browser_pid)
    parent,ticks=profile.common._proc_stat((proc/"stat").read_bytes(),browser_pid)
    need(parent==origin.parent_pid and _pipe_writer_inventory(pipe)==((browser_pid,1),))
    need(profile.common._proc_stat((proc/"stat").read_bytes(),browser_pid)==(parent,ticks))
    need(profile._proc(origin.parent_pid,"parent")[0][1]==origin.parent_ticks and _pipe_writer_inventory(pipe)==((browser_pid,1),))
    return ticks

def _actual_browser_pipe(origin,v,root):
    gate()
    need(type(origin) is profile.FinalOrigin and origin.execution_authorized is False)
    browser=_observe_browser(v,root);fd=origin.fds[3]
    flags=fcntl.fcntl(fd,fcntl.F_GETFL);a=os.fstat(fd)
    need(stat.S_ISFIFO(a.st_mode) and (flags&os.O_ACCMODE)==os.O_RDONLY and flags&os.O_NONBLOCK)
    p=Path("/proc")/str(v["browser_pid"])/"fd"/"1"
    b=p.stat();need(stat.S_ISFIFO(b.st_mode) and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and os.readlink(p)=="pipe:["+str(a.st_ino)+"]")
    need(profile._remote_flags(p)&os.O_ACCMODE==os.O_WRONLY)
    pipe=(a.st_dev,a.st_ino)
    need(_exact_browser_writer(origin=origin,browser_pid=v["browser_pid"],pipe=pipe)==v["browser_startticks"])
    need(_observe_browser(v,root)==browser)
    return browser,pipe

def _exact_event(raw,session_sha):
    from tests.deploy.current115_product_test_reviewer_initial_browser_child import EVENT
    need(type(session_sha) is str and re.fullmatch(r"[a-f0-9]{64}",session_sha) is not None)
    need(type(raw) is bytes and raw==EVENT+session_sha.encode("ascii")+b"\n")
    return digest(raw)

def _observe_or_read_final_browser_event(origin,v,root,expires_at):
    """One-shot actual pipe from fixed browser stdout; no supplied event hash.

    Keep only the digest in the independent process, while exact writer,
    original pipe and browser context must still be live on every readback.
    This cannot consume the preliminary process's prior browser event.
    """
    global _browser_event
    gate();need(type(expires_at) is int and int(time.time())<expires_at)
    browser,pipe=_actual_browser_pipe(origin,v,root)
    fd=origin.fds[3];poll=select.poll();poll.register(fd,select.POLLIN)
    if _browser_event is None:
        from tests.deploy.current115_product_test_reviewer_initial_browser_child import EVENT
        left=max(0,min(30000,(expires_at-time.time())*1000));need(left>0 and poll.poll(int(left))==[(fd,select.POLLIN)])
        raw=os.read(fd,len(EVENT)+66);sha=_exact_event(raw,v["session_sha"])
        need(not poll.poll(0) and _actual_browser_pipe(origin,v,root)==(browser,pipe) and int(time.time())<expires_at)
        _browser_event=_FinalBrowserEvent(browser,pipe,sha,expires_at)
    need(_browser_event==_FinalBrowserEvent(browser,pipe,browser_event_sha(v["session_sha"]),expires_at))
    need(not poll.poll(0) and _actual_browser_pipe(origin,v,root)==(browser,pipe) and int(time.time())<expires_at)
    return _browser_event.event_sha

@dataclass(frozen=True,slots=True,repr=False)
class _ExpandedCurrent:
    phase1:object
    customer_id:str
    customer_image:str
    business_network_id:str
    source_sha:str
    execution_authorized:bool=False

def _observe_expanded_original_current(origin,retired):
    """Actual original source, phase1 and retirement absence readback.

    Only a private leaf of the final independent process. The caller cannot
    pass history or returned projection to final issuance; the independent
    final process must capture its own pre-retirement history. Exact expanded
    peer ownership, signed auth-only role/config and native topology must
    additionally be observed by the fixed transport adapter.
    """
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    gate();need(type(origin) is profile.FinalOrigin and origin.execution_authorized is False and type(retired) is ChildRetirementObservation and retired.execution_authorized is False and retired.pre.execution_authorized is False and retired.phase1.execution_authorized is False)
    work=history._resolve_work(origin.fds[2]);need(work==retired.pre.work and (work.path,*work.inode)==(origin.work.path,origin.work.dev,origin.work.ino))
    b,sc,h,a=history._verified_scope(work,retired.pre.history)
    token=h["scratch_token"];runtime=work.path.name+"-runtime";customer=work.path.name+"-post-start-customer"
    need(history.verify_runtime_live(sc,token,customer_container=customer) is True and history._business_containers(token)=={runtime,customer})
    peer=history._business_item("container",customer,token);history.no_ports(peer)
    need(peer["State"]["Running"] is True and re.fullmatch(r"[a-f0-9]{64}",peer["Id"]) is not None and re.fullmatch(r"sha256:[a-f0-9]{64}",peer["Image"]) is not None)
    nets=peer["NetworkSettings"]["Networks"];need(sc["network_name"] in nets and len(nets)==2 and (nets[sc["network_name"]]["NetworkID"],nets[sc["network_name"]]["IPAddress"])==(sc["network_id"],sc["customer_business_ip"]))
    peer_mounts={(x["Type"],x["Source"],x["Destination"],x["RW"]) for x in peer["Mounts"]}
    need(len(peer["Mounts"])==3 and peer_mounts=={
        ("bind",str(work.path/"fresh-customer-auth"),"/run/smarton-product-test-post-start-customer-auth",False),
        ("bind",str(work.path/"fresh-customer-app"),"/run/smarton-product-test-post-start-customer-app",False),
        ("bind",str(work.path/"fresh-customer-state"),"/run/smarton-product-test-post-start-customer-state",True)})
    for name,uid,gid,mode in (("fresh-customer-auth",0,65534,0o750),("fresh-customer-app",0,65534,0o750),("fresh-customer-state",65534,65534,0o700)):
        path=work.path/name;st=path.lstat()
        need(path.resolve()==path and stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(uid,gid,mode))
    r=history._business_item("container",runtime,token);history.no_ports(r)
    need((r["Id"],r["Image"],r["State"]["Running"])==(sc["target_container_id"],sc["target_image_id"],True))
    mounts={(x["Type"],x.get("Name") if x["Type"]=="volume" else x["Source"],x["Destination"],x["RW"]) for x in r["Mounts"]}
    need(len(r["Mounts"])==3 and mounts=={("volume",sc["target_volume"],"/var/lib/postgresql/data",True),("bind",str(work.path/"runtime"),"/run/smarton-product-test-business-runtime",False),("bind",str(history.short_socket_path(work.path)),"/var/run/postgresql",True)})
    mounted=history._docker_exec(sc["target_container_id"],"0","sha256sum","/run/smarton-product-test-business-runtime/approval.txt").decode("ascii").split();need(len(mounted)==2 and mounted[0]==sc["approval_mount_sha"])
    need(history.verify_original_source_by_id(sc) is True and history._hash_file(work.path/"source.tar")==sc["source_archive_sha"])
    pre=retired.pre
    need(not history._label_inventory(pre.history.native_locator[0]) and all(history.inspect_resource(k,n) is None for k,n,_ in pre.native_resources) and all(history.inspect_resource("container",n) is None for n,_ in pre.old_business_containers))
    old_ids={v for k,n,v in pre.native_resources if k=="container"}|{v for n,v in pre.old_business_containers}
    need(not (history._container_ids()&old_ids) and not os.path.lexists(pre.native_root))
    bp=pre.browser;proc=Path("/proc")/str(bp.pid)
    if proc.exists():need(int((proc/"stat").read_text().rsplit(")",1)[1].split()[19])!=bp.start_ticks)
    need(not os.path.lexists(bp.plan.parent) and not os.path.lexists(work.path/"phase.lock") and not history._lock_present(*pre.old_lock_inode))
    from tests.deploy.current115_product_test_continued_permit_issuer import CUSTODY
    need(not os.path.lexists(CUSTODY) and not os.path.lexists(work.path/"continued-phase-pki"))
    for name in ("customer","customer-state","customer-roles","reviewer","reviewer-state","ui-pki","pki","reviewer-browser-witness.json","operator-private.key"):
        need(not os.path.lexists(work.path/name))
    history._socket(work,h)
    phase=history._phase1(runtime,b,retired.binding_sha,retired.phase1);need(phase==retired.phase1 and phase.execution_authorized is False)
    need(history.verify_runtime_live(sc,token,customer_container=customer) is True and history.verify_original_source_by_id(sc) is True and history._hash_file(work.path/"source.tar")==sc["source_archive_sha"] and history._business_item("container",customer,token)["Id"]==peer["Id"])
    history._directory(work.fd,work.path,work.inode)
    return _ExpandedCurrent(phase,peer["Id"],peer["Image"],sc["network_id"],sc["source_archive_sha"])

@dataclass(frozen=True,slots=True,repr=False)
class _FinalRetainedContext:
    """Private same-process capture, not accepted from API/receiver."""
    origin:profile.FinalOrigin
    retired:ChildRetirementObservation
    projection:object
    transport:object
    binding:object
    host_scope_sha:str
    host_public_sha:str
    native_token:str
    execution_authorized:bool=False

def _retained_live_context(origin):
    gate()
    from tests.deploy.current115_product_test_post_start_a01_final_history import retained_live_context
    return retained_live_context(origin)

def _observe_installed_auth_only(origin,retired,current,projection,transport):
    """Actual fixed installed configuration and typed topology comparison."""
    from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    from tests.deploy.current115_product_test_continued_phase_host import _read_config_frames
    gate()
    need(type(projection) is host.AuthOnlyProjection and projection.execution_authorized is False and type(current) is _ExpandedCurrent and current.execution_authorized is False)
    need(type(transport) is native.LiveReviewerTransportObservation and transport.execution_authorized is False and type(transport.issuer) is native.NativeIssuerObservation and transport.issuer.execution_authorized is False)
    issuer=transport.issuer;now=int(time.time())
    need((projection.binding_sha,projection.phase1_commitment,projection.fresh_identity_sha,projection.native_policy_sha,projection.peer_image_id)==(retired.binding_sha,retired.phase1.commitment,issuer.approval.digest,issuer.native_key_policy_sha,current.customer_image))
    need(now<projection.expires_at<=min(issuer.expires_at,retired.phase1.deadline_us//1000000,retired.pre.history.old_public_expiry))
    need(projection.roles==host.AUTH_ROLES and projection.hba==host._render_hba(projection.peer_ip))
    work=history._resolve_work(origin.fds[2]);b,sc,h,a=history._verified_scope(work,retired.pre.history)
    need(projection.peer_ip==sc["customer_business_ip"] and projection.catalogue_sha==h["catalogue_sha"] and projection.role_baseline_sha==h["role_baseline_sha"] and projection.initial_hashes==tuple(sorted(h["initial_hashes"].items())) and projection.initial_ident_sha==h["socket_mount"]["initial_ident_sha"])
    runtime=work.path.name+"-runtime";target=sc["target_container_id"]
    config=_read_config_frames(target,"peer")
    need(config=={"pg_hba.conf":projection.hba,"client-ca.pem":projection.client_ca,"client-crl.pem":projection.client_crl,"pg_ident.conf":host.INITIAL_IDENT})
    need(digest(config["pg_ident.conf"])==projection.initial_ident_sha)
    need(history.catalogue_fingerprint(runtime)==projection.catalogue_sha and digest(canonical(history.temporary_role_state(runtime)))==projection.role_baseline_sha)
    names=",".join("'"+r+"'" for r in sorted(host.AUTH_ROLES))
    role_query="SELECT count(*) FROM pg_authid WHERE rolname IN ("+names+") AND rolcanlogin AND rolpassword IS NOT NULL AND has_database_privilege(oid,'smarton','CONNECT') AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=pg_authid.oid OR m.roleid=pg_authid.oid)"
    need(history.read_only(runtime,role_query)=="4" and history.read_only(runtime,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    # Active DB remote clients, if any, must be the four exact auth roles
    # from the fixed fresh peer, never an old/requester/agent connection.
    query="SELECT count(*) FROM pg_stat_activity WHERE datname='smarton' AND client_addr IS NOT NULL AND (usename NOT IN ("+names+") OR client_addr<>"+history.literal(projection.peer_ip)+"::inet)"
    need(history.read_only(runtime,query)=="0")
    material_path=work.path/"fresh-customer-auth";app_path=work.path/"fresh-customer-app"
    for path,name,want in ((material_path,"role-material.json",projection.material_sha),(app_path,"app-material.json",projection.app_material_sha)):
        fd=host._protected_dir(path,0,65534,0o750)
        try:
            d=host._directory_identity(fd,path,0,65534,0o750)
            raw=host._stable_material_file(fd,name,16384,0,65534,0o440);need(digest(raw)==want)
            need(host._directory_identity(fd,path,0,65534,0o750)==d)
        finally:os.close(fd)
    need(_read_config_frames(target,"peer")==config and history.read_only(runtime,role_query)=="4" and history.read_only(runtime,query)=="0")
    need(_observe_expanded_original_current(origin,retired)==current and int(time.time())<projection.expires_at)
    return current

def _observe_exact_expanded_native_peer(origin,v,current,transport):
    """Actual native UI membership with separate customer and reviewer."""
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    gate();issuer=transport.issuer
    need(type(issuer) is native.NativeIssuerObservation and issuer.execution_authorized is False)
    token=v["native_token"];prefix="smarton-product-native-"+token;root=Path("/tmp")/prefix
    policy,actual_root=native.read_policy(root/"operator-policy.json",issuer.operator_policy_sha)
    need(actual_root==root and policy["token"]==token and (policy["ui_network_id"],policy["ui_cidr"],policy["app_ui_ip"])==(issuer.ui_network_id,issuer.ui_cidr,issuer.approval.record()["app_ui_ip"]))
    fresh=origin.work.path.name+"-post-start-customer"
    want={prefix+"-issuer":issuer.issuer_ip,prefix+"-reviewer":issuer.reviewer_ip,fresh:policy["app_ui_ip"]}
    need(len(set(want.values()))==3)
    native.exact_network(policy["ui_network"],issuer.ui_network_id,token,issuer.ui_cidr,want)
    for name,expected_id,expected_image in ((prefix+"-issuer",issuer.issuer_id,issuer.issuer_image_id),(prefix+"-reviewer",transport.app_id,transport.app_image_id),(fresh,current.customer_id,current.customer_image)):
        item=history.inspect_resource("container",name);need(item is not None and (item["Id"],item["Image"],item["State"]["Running"])==(expected_id,expected_image,True));history.no_ports(item)
        endpoint=item["NetworkSettings"]["Networks"][policy["ui_network"]]
        need((endpoint["NetworkID"],endpoint["IPAddress"])==(issuer.ui_network_id,want[name]))
    native.exact_network(policy["ui_network"],issuer.ui_network_id,token,issuer.ui_cidr,want)
    need(native.read_policy(root/"operator-policy.json",issuer.operator_policy_sha)==(policy,root))
    return True

def _observe_transport_and_current(origin):
    gate();context=_retained_live_context(origin)
    need(type(context) is _FinalRetainedContext and context.execution_authorized is False and context.origin==origin)
    retired=context.retired;transport=context.transport
    current=_observe_expanded_original_current(origin,retired)
    current=_observe_installed_auth_only(origin,retired,current,context.projection,transport)
    v=_read_public_locator(origin)
    need(_observe_exact_expanded_native_peer(origin,v,current,transport) is True and _retained_live_context(origin)==context)
    return retired,transport

def browser_event_sha(session_sha):
    from tests.deploy.current115_product_test_reviewer_initial_browser_child import EVENT
    need(type(session_sha) is str and re.fullmatch(r"[a-f0-9]{64}",session_sha) is not None)
    return digest(EVENT+session_sha.encode("ascii")+b"\n")

def observe_final_reviewer_session(work_fd,intent_fd,intent_pin_fd):
    gate();origin,intent=profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)
    retired,transport=_observe_transport_and_current(origin)
    need(type(retired) is ChildRetirementObservation and retired.execution_authorized is False and retired.phase1.execution_authorized is False)
    need(type(transport) is native.LiveReviewerTransportObservation and transport.execution_authorized is False and type(transport.issuer) is native.NativeIssuerObservation and transport.issuer.execution_authorized is False)
    v=_read_public_locator(origin)
    need(v["purpose"]==PURPOSE and (v["binding_sha"],v["phase1_commitment"],v["scope_sha"],v["app_id"],v["app_image_id"])==(retired.binding_sha,retired.phase1.commitment,transport.scope_sha,transport.app_id,transport.app_image_id))
    need(re.fullmatch(r"[a-f0-9]{12}",v["native_token"]) is not None and re.fullmatch(r"[a-f0-9]{64}",v["session_sha"]) is not None)
    root=Path("/tmp")/("smarton-product-native-"+v["native_token"]);dir=root/"phase2-reviewer";state=root/"phase2-reviewer-state"
    need(dir.resolve()==dir and state.resolve()==state and (dir.lstat().st_dev,dir.lstat().st_ino)==transport.material_inode and (state.lstat().st_dev,state.lstat().st_ino)==transport.state_inode)
    # Only public mounted scope, signature and public key read; no private
    # key, client secret or raw native credential leaves the actual reader.
    public=native._read_fixed_group_file(dir/"identity-public.key",65534,32)
    raw=native._read_fixed_group_file(dir/"scope.json",65534,8192)
    sig=native._read_fixed_group_file(dir/"scope.sig",65534,64)
    need(len(public)==32 and len(sig)==64 and (digest(public),digest(raw))==(transport.identity_public_sha,transport.scope_sha))
    key=Ed25519PublicKey.from_public_bytes(public);key.verify(sig,child.DOMAIN+raw)
    scope=parse(raw,digest(raw),child.FIELDS)
    need(scope["purpose"]==child.PURPOSE and scope["identity_instruction_sha"]==transport.identity_instruction_sha and scope["public_sha"]==transport.identity_public_sha and scope["execution_authorized"] is False and scope["identity_only"] is True and scope["reviewer_consent"] is False)
    need((scope["binding_sha"],scope["scratch_sha"],scope["phase1_commitment"],scope["retirement_sha"],scope["original_deadline_us"],scope["fresh_identity_approval_sha"],scope["fresh_native_key_policy_sha"])==(retired.binding_sha,retired.scratch_sha,retired.phase1.commitment,retired.retirement_sha,retired.phase1.deadline_us,transport.issuer.approval.digest,transport.issuer.native_key_policy_sha))
    keys=child._keys(canonical(dict(transport.issuer.public_keys)))
    need(type(scope["expires_at"]) is int and int(time.time())<scope["expires_at"]<=transport.issuer.expires_at)
    policy=ReviewerPolicy(transport.scope_sha,scope["fresh_reviewer_policy_sha"],scope["tenant"],scope["reviewer_actor"],scope["external_sub"],scope["expires_at"],MappingProxyType(keys))
    event_sha=_observe_or_read_final_browser_event(origin,v,root,min(scope["expires_at"],intent.expires_at,retired.phase1.deadline_us//1000000))
    browser=_observe_browser(v,root);p=state/"initial.sqlite";a=p.lstat();inode=(a.st_dev,a.st_ino)
    identity=observe_initial_identity(p,policy,v["session_sha"],file_identity=inode,now=int(time.time()))
    need(type(identity) is InitialIdentityObservation and (identity.binding_sha,identity.policy_sha,identity.session_sha)==(transport.scope_sha,policy.identity_policy_sha,v["session_sha"]) and int(time.time())<identity.expires_at<=min(policy.expires_at,intent.expires_at) and identity.expires_at*1000000<=retired.phase1.deadline_us)
    need(_observe_transport_and_current(origin)==(retired,transport) and _read_public_locator(origin)==v and _observe_browser(v,root)==browser)
    need(_observe_or_read_final_browser_event(origin,v,root,min(scope["expires_at"],intent.expires_at,retired.phase1.deadline_us//1000000))==event_sha)
    need(observe_initial_identity(p,policy,v["session_sha"],file_identity=inode,now=int(time.time()))==identity and profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)==(origin,intent))
    commitment=digest(canonical(dict(purpose="SMARTON_POST_START_A01_FINAL_REVIEWER_WITNESS_V1",binding_sha=retired.binding_sha,phase1_commitment=retired.phase1.commitment,retirement_sha=retired.retirement_sha,approval_sha=transport.issuer.approval.digest,scope_sha=transport.scope_sha,policy_sha=identity.policy_sha,session_sha=identity.session_sha,nonce_sha=identity.nonce_sha,browser=browser,event_sha=event_sha,expires_at=identity.expires_at)))
    return FinalReviewerWitness(retired.phase1.commitment,transport.issuer.approval.digest,transport.scope_sha,commitment,digest(public),digest(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)),identity.expires_at)

if __name__=="__main__":
    try:
        gate()
        fds=profile.exact_args((Path("/proc")/"self"/"cmdline").read_bytes(),"child")
        from tests.deploy.current115_product_test_post_start_a01_final_history import run_final_history
        run_final_history(fds[2],fds[0],fds[1])
    except Exception:raise SystemExit(78) from None
