"""Dormant independent final customer browser+callback+DB witness.

No receiver hashes, application callback by itself, old Strict39 witness,
credential export, claim, requester or provider operation is authority.
"""
from dataclasses import dataclass
from pathlib import Path
import base64,fcntl,os,re,select,stat,sys,time
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_owner_current_signer import digest,need,parse
from tests.deploy import current115_product_test_post_start_a01_final_observer as final
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_browser as browser
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_callback_bridge as bridge
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_db_witness as db

LOCATOR="final-customer-browser-live-public.json"
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_FINAL_CUSTOMER_BROWSER_PUBLIC_LOCATOR_V1"
FIELDS=frozenset(("purpose","binding_sha","phase1_commitment","native_token","scope_sha","policy_sha","browser_pid","browser_startticks","browser_uid","browser_gid","plan_sha","plan_dev","plan_ino","browser_dir_dev","browser_dir_ino"))

def gate():
    profile.gate()

def _identity(a):
    return (a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)

def _read_fixed(dirfd,name,uid,gid,mode,limit):
    gate();need(name in (LOCATOR,"fresh-customer-plan.json","callback.json"))
    a=os.stat(name,dir_fd=dirfd,follow_symlinks=False)
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(uid,gid,mode,1) and 0<a.st_size<=limit)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dirfd)
    try:
        need(_identity(os.fstat(fd))==_identity(a));raw=os.pread(fd,limit+1,0)
        need(len(raw)==a.st_size and _identity(os.fstat(fd))==_identity(a)==_identity(os.stat(name,dir_fd=dirfd,follow_symlinks=False)))
        return raw,_identity(a)
    finally:os.close(fd)

def _locator(origin):
    gate()
    need(type(origin) is profile.FinalOrigin and origin.execution_authorized is False)
    w=origin.work;fd=origin.fds[2];need(profile.common._scope_fd(fd)==(w.path,(w.dev,w.ino)))
    raw,ident=_read_fixed(fd,LOCATOR,0,0,0o400,8192)
    need(profile.common._scope_fd(fd)==(w.path,(w.dev,w.ino)))
    return parse(raw,digest(raw),FIELDS),ident

def _spki_pin(raw):
    key=x509.load_pem_x509_certificate(raw).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(sha256(key).digest()).decode("ascii")

def _actual_customer_browser(origin,v,context):
    """Protected actual plan + fixed browser process, hash only returned."""
    gate()
    issuer=context.transport.issuer;approval=issuer.approval;record=approval.record();projection=context.projection
    need(v["purpose"]==PURPOSE and (v["binding_sha"],v["phase1_commitment"],v["scope_sha"],v["policy_sha"])==(context.retired.binding_sha,context.retired.phase1.commitment,context.host_scope_sha,issuer.native_key_policy_sha))
    token=v["native_token"];need(type(token) is str and re.fullmatch(r"[a-f0-9]{12}",token) is not None)
    root=Path("/tmp")/("smarton-product-native-"+token)
    d=Path("/tmp")/(root.name+"-customer-browser");plan=d/"fresh-customer-plan.json"
    uid,gid,pid=(v[k] for k in ("browser_uid","browser_gid","browser_pid"))
    need(all(type(x) is int and x>0 for x in (uid,gid,pid,v["browser_startticks"],v["plan_dev"],v["plan_ino"],v["browser_dir_dev"],v["browser_dir_ino"])) and uid!=65534)
    a=d.lstat();need(d.resolve()==d and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_dev,a.st_ino)==(0,gid,0o750,v["browser_dir_dev"],v["browser_dir_ino"]))
    fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(_identity(os.fstat(fd))==_identity(a));raw,plan_ident=_read_fixed(fd,plan.name,0,gid,0o440,4096)
        need(plan_ident[:2]==(v["plan_dev"],v["plan_ino"]) and _identity(os.fstat(fd))==_identity(a)==_identity(d.lstat()))
    finally:os.close(fd)
    actual=browser.parse_plan(raw,expected_sha=v["plan_sha"],now=int(time.time()));del raw
    need((actual.scope_sha,actual.issuer_policy_sha,actual.issuer_ip,actual.customer_ip,actual.ui_cidr,actual.customer.external_sub,actual.expires_at)==(context.host_scope_sha,issuer.native_key_policy_sha,issuer.issuer_ip,record["app_ui_ip"],issuer.ui_cidr,record["customer_external_sub"],projection.expires_at))
    # Public cert pins independently read from fixed actual native/app paths.
    from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
    issuer_cert=final.native.protected_read(root/"pki/issuer/server.pem")
    app=origin.work.path/"fresh-customer-app";af=host._protected_dir(app,0,65534,0o750)
    try:
        before=host._directory_identity(af,app,0,65534,0o750)
        customer_cert=host._stable_material_file(af,"customer-ui-cert.pem",65536,0,65534,0o440)
        manifest=host._stable_material_file(af,"app-material.json",16384,0,65534,0o440)
        signed=tuple(host._stable_material_file(af,n,limit,0,65534,0o440) for n,limit in (("auth-scope.json",16384),("auth-scope.sig",64),("auth-scope-public.key",32)))
        need(host._directory_identity(af,app,0,65534,0o750)==before)
    finally:os.close(af)
    from tests.deploy.current115_product_test_post_start_a01_fresh_customer_listener import verify_app_scope
    scope,app_manifest=verify_app_scope(*signed,expected_scope_sha=context.host_scope_sha,expected_public_sha=context.host_public_sha,manifest_raw=manifest,now=int(time.time()))
    need((scope["material_sha"],scope["app_material_sha"],scope["peer_image_id"],scope["expires_at"])==(projection.material_sha,projection.app_material_sha,projection.peer_image_id,projection.expires_at))
    need(app_manifest["files"]["customer-ui-cert.pem"]==digest(customer_cert))
    need(digest(issuer_cert)==record["issuer_cert_sha"] and digest(customer_cert)==record["ui_cert_sha"] and (actual.issuer_pin,actual.customer_pin)==(_spki_pin(issuer_cert),_spki_pin(customer_cert)))
    del actual
    proc=Path("/proc")/str(pid);first=profile.common._proc_stat((proc/"stat").read_bytes(),pid)
    need(first==(origin.parent_pid,v["browser_startticks"]))
    status=(proc/"status").read_text().splitlines()
    for name,want in (("Uid:",uid),("Gid:",gid)):
        need([x.split()[1:] for x in status if x.startswith(name)]==[[str(want)]*4])
    script=profile.ROOT/"tests/deploy/current115_product_test_post_start_a01_fresh_customer_browser.py"
    need((proc/"cmdline").read_bytes()==bytes([0]).join(os.fsencode(x) for x in (sys.executable,"-B",str(script),str(plan),v["plan_sha"]))+bytes([0]))
    need(profile.common._proc_stat((proc/"stat").read_bytes(),pid)==first and _identity(plan.lstat())==plan_ident and _identity(d.lstat())==_identity(a))
    return (pid,first[1],uid,gid,a.st_dev,a.st_ino,*plan_ident[:2],v["plan_sha"])

@dataclass(frozen=True,slots=True,repr=False)
class _CustomerEvent:
    browser_identity:tuple
    pipe:tuple
    witness:browser.FreshBrowserWitness
    expires_at:int

_event=None

def _actual_pipe(origin,v,context):
    gate();observed=_actual_customer_browser(origin,v,context);fd=origin.fds[4]
    a=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    need(stat.S_ISFIFO(a.st_mode) and flags&os.O_ACCMODE==os.O_RDONLY and flags&os.O_NONBLOCK)
    pipe=(a.st_dev,a.st_ino);target=Path("/proc")/str(v["browser_pid"])/"fd"/"1";b=target.stat()
    need(stat.S_ISFIFO(b.st_mode) and (b.st_dev,b.st_ino)==pipe and os.readlink(target)=="pipe:["+str(a.st_ino)+"]" and profile._remote_flags(target)&os.O_ACCMODE==os.O_WRONLY)
    need(final._exact_browser_writer(origin=origin,browser_pid=v["browser_pid"],pipe=pipe)==v["browser_startticks"])
    need(_actual_customer_browser(origin,v,context)==observed);return observed,pipe

def _read_event(origin,v,context,expires_at):
    """One actual independent atomic stdout read, retained in final process."""
    global _event
    gate();need(type(expires_at) is int and int(time.time())<expires_at)
    observed,pipe=_actual_pipe(origin,v,context);fd=origin.fds[4]
    poll=select.poll();poll.register(fd,select.POLLIN)
    if _event is None:
        left=max(0,min(30000,(expires_at-time.time())*1000));need(left>0 and poll.poll(int(left))==[(fd,select.POLLIN)])
        raw=os.read(fd,len(browser.EVENT)+9*64+10)
        witness=bridge.parse_browser_event(raw,expected_scope_sha=context.host_scope_sha,expected_policy_sha=context.transport.issuer.native_key_policy_sha)
        need(not poll.poll(0) and _actual_pipe(origin,v,context)==(observed,pipe) and int(time.time())<expires_at)
        _event=_CustomerEvent(observed,pipe,witness,expires_at)
    need((_event.browser_identity,_event.pipe,_event.expires_at)==(observed,pipe,expires_at) and not poll.poll(0))
    need(_actual_pipe(origin,v,context)==(observed,pipe) and int(time.time())<expires_at)
    return _event.witness

STATE_MOUNT="/run/smarton-product-test-post-start-customer-state"

def _mounted_stat_line(ident,mode):
    need(type(ident) is tuple and len(ident)>=6 and all(type(x) is int and x>=0 for x in ident[:6]))
    need((ident[2],ident[3],stat.S_IMODE(ident[4]))==(65534,65534,mode))
    return (str(ident[0])+":"+str(ident[1])+":65534:65534:"+format(mode,"o")+"\n").encode("ascii")

def _state_mount_peer(origin,projection,directory_ident,callback_ident=None):
    """Actual in-container named state inode, not just inspect mount path."""
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    gate();work=origin.work;token=work.path.name.rsplit("-",1)[1]
    name=work.path.name+"-post-start-customer"
    def peer():
        item=history._business_item("container",name,token);history.no_ports(item)
        need(item["State"]["Running"] is True and item["Image"]==projection.peer_image_id)
        mounts=[m for m in item["Mounts"] if m["Destination"]==STATE_MOUNT]
        need(len(mounts)==1 and mounts[0]["Type"]=="bind" and mounts[0]["Source"]==str(work.path/"fresh-customer-state") and mounts[0]["RW"] is True)
        return item["Id"],item["Image"],mounts[0]
    first=peer();pid=first[0]
    need(history._docker_exec(pid,"0","stat","-c","%d:%i:%u:%g:%a",STATE_MOUNT,limit=256)==_mounted_stat_line(directory_ident,0o700))
    if callback_ident is not None:
        need(history._docker_exec(pid,"0","stat","-c","%d:%i:%u:%g:%a",STATE_MOUNT+"/callback.json",limit=256)==_mounted_stat_line(callback_ident,0o400))
    need(peer()==first and profile.common._scope_fd(origin.fds[2])==(work.path,(work.dev,work.ino)))
    return pid

@dataclass(frozen=True,slots=True,repr=False)
class _PreloginClock:
    origin:profile.FinalOrigin
    phase1_commitment:str
    native_token:str
    host_scope_sha:str
    customer_id:str
    state_inode:tuple
    wall_us:int
    monotonic_ns:int
    execution_authorized:bool=False

_prelogin=None

def _capture_prelogin_clock(origin,retired,projection,native_token,host_scope_sha):
    """Final process's own pre-login WHEN capture, before parent launch ACK.

    Root launcher must not create plan or start browser until this completes.
    This is the actual lower bound after independent original START/current
    and retired history; no receiver or app timestamp is accepted.
    """
    global _prelogin
    gate();need(_prelogin is None and type(native_token) is str and re.fullmatch(r"[a-f0-9]{12}",native_token) is not None and type(host_scope_sha) is str and re.fullmatch(r"[a-f0-9]{64}",host_scope_sha) is not None)
    current=final._observe_expanded_original_current(origin,retired)
    work=origin.work;path=work.path/"fresh-customer-state";a=path.lstat()
    plan_dir=Path("/tmp")/("smarton-product-native-"+native_token+"-customer-browser")
    need(not os.path.lexists(plan_dir) and not os.path.lexists(work.path/LOCATOR))
    need(path.resolve()==path and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(65534,65534,0o700))
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(_identity(os.fstat(fd))==_identity(a) and not os.listdir(fd))
        customer=_state_mount_peer(origin,projection,_identity(a));need(customer==current.customer_id)
        wall=time.time_ns()//1000;mono=time.monotonic_ns()
        need(wall<min(projection.expires_at*1000000,retired.phase1.deadline_us) and _identity(os.fstat(fd))==_identity(a)==_identity(path.lstat()) and not os.listdir(fd))
        need(not os.path.lexists(plan_dir) and not os.path.lexists(work.path/LOCATOR))
        need(_state_mount_peer(origin,projection,_identity(a))==customer and final._observe_expanded_original_current(origin,retired)==current)
    finally:os.close(fd)
    _prelogin=_PreloginClock(origin,retired.phase1.commitment,native_token,host_scope_sha,customer,(a.st_dev,a.st_ino),wall,mono)
    return _prelogin

PRELOGIN_ACK=b"SMARTON_A01_FINAL_CUSTOMER_PRELOGIN_V1 "
_ack_sent=False

def prelogin_ack_frame(binding_sha,phase1_commitment,host_scope_sha):
    xs=(binding_sha,phase1_commitment,host_scope_sha)
    need(all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) is not None for x in xs))
    return PRELOGIN_ACK+b" ".join(x.encode("ascii") for x in xs)+bytes([10])

def publish_prelogin_ack(work_fd,intent_fd,intent_pin_fd):
    """Fixed final-child prelogin WHEN; parent may launch only after ACK.

    No caller frame, clock, identity or approval argument. Both kernel ends
    must be exact before/after the one atomic write; no retry/second frame.
    """
    global _ack_sent
    gate();need(_ack_sent is False)
    origin,intent=profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)
    context=final._retained_live_context(origin)
    need(type(context) is final._FinalRetainedContext and context.execution_authorized is False and context.origin==origin)
    clock=_capture_prelogin_clock(origin,context.retired,context.projection,context.native_token,context.host_scope_sha)
    fd=origin.fds[5];pipe,parent_fd=profile._prelogin_ack_pipe(fd,origin.parent_pid)
    need(final._pipe_writer_inventory(pipe)==((origin.pid,fd),))
    frame=prelogin_ack_frame(context.retired.binding_sha,clock.phase1_commitment,clock.host_scope_sha)
    need(len(frame)<=os.fpathconf(fd,"PC_PIPE_BUF") and int(time.time())<min(intent.expires_at,context.projection.expires_at))
    poll=select.poll();poll.register(fd,select.POLLOUT);need(poll.poll(0)==[(fd,select.POLLOUT)])
    # Burn before write, including short write, pipe close or failure.
    _ack_sent=True;need(os.write(fd,frame)==len(frame))
    need(profile._prelogin_ack_pipe(fd,origin.parent_pid)==(pipe,parent_fd) and final._pipe_writer_inventory(pipe)==((origin.pid,fd),))
    need(profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)==(origin,intent))
    return None

def _require_prelogin(origin,context,native_token):
    gate();need(_ack_sent is True);clock=_prelogin
    need(type(clock) is _PreloginClock and clock.execution_authorized is False and clock.origin==origin and clock.phase1_commitment==context.retired.phase1.commitment and clock.native_token==native_token==context.native_token and clock.host_scope_sha==context.host_scope_sha)
    now=time.time_ns()//1000;mono=time.monotonic_ns()
    need(clock.wall_us<now and clock.monotonic_ns<mono and now<context.projection.expires_at*1000000 and now<context.retired.phase1.deadline_us)
    need(abs((now-clock.wall_us)*1000-(mono-clock.monotonic_ns))<=5000000000)
    return clock

def _read_callback(origin,context):
    """Exact callback.json app-state mount file, stable across actual PG reads."""
    gate();work=origin.work
    path=work.path/"fresh-customer-state";a=path.lstat()
    need(profile.common._scope_fd(origin.fds[2])==(work.path,(work.dev,work.ino)) and path.resolve()==path and stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(65534,65534,0o700))
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(_identity(os.fstat(fd))==_identity(a) and os.listdir(fd)==["callback.json"])
        raw,ident=_read_fixed(fd,"callback.json",65534,65534,0o400,8192)
        customer=_state_mount_peer(origin,context.projection,_identity(a),ident)
        need(os.listdir(fd)==["callback.json"] and _identity(os.fstat(fd))==_identity(a)==_identity(path.lstat()))
    finally:os.close(fd)
    need(profile.common._scope_fd(origin.fds[2])==(work.path,(work.dev,work.ino)))
    return raw,ident,_identity(a),customer

def _same_db_observation(a,b):
    need(type(a) is type(b) is db.ObservedFreshCustomerSession and a.execution_authorized is b.execution_authorized is False and a.witness.execution_authorized is b.witness.execution_authorized is False)
    need((a.witness,a.actual_db_issued_us,a.actual_db_expires_us)==(b.witness,b.actual_db_issued_us,b.actual_db_expires_us))
    need(a.actual_db_observed_us<=b.actual_db_observed_us<b.actual_db_expires_us and b.actual_db_observed_us<b.witness.expires_at*1000000)
    return True

def observe_final_customer_session(work_fd,intent_fd,intent_pin_fd):
    """Actual fixed final process observation, no caller-supplied evidence."""
    gate()
    origin,intent=profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)
    context=final._retained_live_context(origin)
    need(type(context) is final._FinalRetainedContext and context.execution_authorized is False and context.origin==origin and type(context.binding) is ProductTestCanonicalBinding)
    retired,transport=final._observe_transport_and_current(origin);need((retired,transport)==(context.retired,context.transport))
    phase1=retired.phase1;projection=context.projection;issuer=transport.issuer
    until=projection.expires_at;need(type(until) is int and int(time.time())<until<=min(intent.expires_at,issuer.expires_at,phase1.deadline_us//1000000))
    v,locator_ident=_locator(origin)
    reviewer_locator=final._read_public_locator(origin)
    need(v["native_token"]==reviewer_locator["native_token"] and v["browser_pid"]!=reviewer_locator["browser_pid"])
    clock=_require_prelogin(origin,context,v["native_token"])
    w=_read_event(origin,v,context,until)
    expected=bridge.expected_callback(browser=w,binding=context.binding,phase1=phase1,identity=issuer.approval,scope_sha=context.host_scope_sha,policy_sha=issuer.native_key_policy_sha,expires_at=until,now=int(time.time()))
    callback_record=_read_callback(origin,context);callback=bridge.verify_callback_record(callback_record[0],expected);need(callback_record[3]==clock.customer_id and callback_record[2][:2]==clock.state_inode)
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    work=history._resolve_work(work_fd);b,scratch,h,_=history._verified_scope(work,retired.pre.history)
    need(context.binding.record()==b and context.binding.digest==retired.binding_sha)
    def read_db():
        return db.observe_fresh_customer_session(binding=context.binding,phase1=phase1,callback=callback,expected_callback=expected,scratch=scratch,token=h["scratch_token"],customer_container=work.path.name+"-post-start-customer",fresh_not_before_us=clock.wall_us)
    first=read_db()
    need(_read_callback(origin,context)==callback_record and _locator(origin)==(v,locator_ident) and _read_event(origin,v,context,until)==w)
    need(final._observe_transport_and_current(origin)==(retired,transport) and final._retained_live_context(origin)==context)
    second=read_db();need(_same_db_observation(first,second))
    need(_read_callback(origin,context)==callback_record and _locator(origin)==(v,locator_ident) and _read_event(origin,v,context,until)==w and profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)==(origin,intent))
    need(_require_prelogin(origin,context,v["native_token"])==clock and second.witness.expires_at<=until and int(time.time())<second.witness.expires_at)
    return second
