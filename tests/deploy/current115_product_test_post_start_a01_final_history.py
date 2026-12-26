"""Dormant resident final history lifecycle, separate from preliminary observer.

Fixed parent WHEN/child ACK pipes only synchronize actual observations.
No old prior-run receipt or caller history is accepted. Actual final gate
remains closed until exact combined independent host/source graph review.
"""
import fcntl,os,re,select,stat,time
from pathlib import Path
from tests.deploy.current115_product_test_owner_current_signer import need
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_final_observer as final

WHEN=(b"FINAL_OBSERVE_OLD_PUBLIC\n",b"FINAL_OBSERVE_STARTED\n",b"FINAL_OBSERVE_RETIRED\n",b"FINAL_OBSERVE_FRESH_HOST_STAGED\n",b"FINAL_OBSERVE_HOST_PRELOGIN\n",b"FINAL_OBSERVE_SAME_LIVE\n",b"FINAL_RETIRE_CHILD\n")
ACK=(b"FINAL_OLD_PUBLIC_CAPTURED\n",b"FINAL_STARTED_CAPTURED\n",b"FINAL_RETIRED_CAPTURED\n",b"FINAL_FRESH_HOST_STAGED_CAPTURED\n",b"FINAL_HOST_PRELOGIN_CAPTURED\n",b"FINAL_SAME_LIVE_DECISION_PUBLISHED\n",b"FINAL_CHILD_RETIRE_READY\n")
_origin=None
_intent=None
_stage=-1
_used=False
_history=None
_binding=None
_scratch=None
_old_identity=None
_pre=None
_old_live=None
_old_tls=None
_retired=None
_projection=None
_host_scope_sha=None
_host_public_sha=None
_expanded_current=None
_context=None
_final_publication=None
_wall_end=0
_mono_end=0

def gate():
    profile.gate()

def exact_stage(stage,when,ack):
    need(type(stage) is int and 0<=stage<len(WHEN) and when==WHEN[stage] and ack==ACK[stage])
    return stage

def _origin_again():
    need(type(_origin) is profile.FinalOrigin and _origin.execution_authorized is False)
    actual,intent=profile.observe_final_intent(_origin.fds[2],_origin.fds[0],_origin.fds[1]);need(actual==_origin and intent==_intent)
    return actual

def require_final_history_origin(stage,*,work_fd=None,work_path=None):
    """Only this resident child while executing a fixed exact stage."""
    gate();stages=(stage,) if type(stage) is int else stage
    need(type(stages) is tuple and bool(stages) and all(type(x) is int and 0<=x<len(WHEN) for x in stages))
    need(_used is True and _stage in stages)
    origin=_origin_again()
    if work_fd is not None:need(type(work_fd) is int and work_fd==origin.fds[2])
    if work_path is not None:need(work_path==origin.work.path)
    _remaining()
    return origin

def _remaining():
    now=time.time_ns()//1000;mono=time.monotonic_ns()
    left=min((_wall_end-now)*1000,_mono_end-mono)
    need(left>0);return max(1,min(30000,left//1000000))

def _clip(until_us):
    global _wall_end,_mono_end
    need(type(until_us) is int and time.time_ns()//1000<until_us<=_wall_end)
    _wall_end=until_us;_mono_end=min(_mono_end,time.monotonic_ns()+(_wall_end-time.time_ns()//1000)*1000)
    _remaining()

def _stage_pipe(fd,direction):
    """Root parent opposite single endpoint, exact local kernel pipe."""
    gate();origin=_origin_again()
    a=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    need((fd,direction) in ((0,os.O_RDONLY),(1,os.O_WRONLY)) and stat.S_ISFIFO(a.st_mode) and (a.st_uid,a.st_gid)==(0,0) and flags&os.O_ACCMODE==direction and flags&os.O_NONBLOCK)
    pipe=(a.st_dev,a.st_ino);wanted="pipe:["+str(a.st_ino)+"]";opposite=os.O_WRONLY if direction==os.O_RDONLY else os.O_RDONLY
    found=[]
    for remote in (Path("/proc")/str(origin.parent_pid)/"fd").iterdir():
        need(re.fullmatch(r"[0-9]{1,9}",remote.name) is not None)
        try:link=os.readlink(remote)
        except FileNotFoundError:continue
        if link!=wanted:continue
        st=remote.stat();need(stat.S_ISFIFO(st.st_mode) and (st.st_dev,st.st_ino)==pipe and profile._remote_flags(remote)&os.O_ACCMODE==opposite and profile._remote_flags(remote)&os.O_NONBLOCK and os.readlink(remote)==wanted)
        found.append(int(remote.name))
    need(len(found)==1 and found[0]>=3)
    writer=(origin.parent_pid,found[0]) if direction==os.O_RDONLY else (origin.pid,fd)
    need(final._pipe_writer_inventory(pipe)==(writer,) and _origin_again()==origin and (os.fstat(fd).st_dev,os.fstat(fd).st_ino)==pipe)
    return pipe,found[0]

def _exchange(stage,send):
    gate();need(type(stage) is int and 0<=stage<len(WHEN) and type(send) is bool)
    frame=ACK[stage] if send else WHEN[stage]
    fd,direction,mask=(1,os.O_WRONLY,select.POLLOUT) if send else (0,os.O_RDONLY,select.POLLIN)
    ident=_stage_pipe(fd,direction);poll=select.poll();poll.register(fd,mask)
    need(poll.poll(_remaining())==[(fd,mask)])
    _remaining();need(_stage_pipe(fd,direction)==ident)
    if send:
        need(len(frame)<=os.fpathconf(fd,"PC_PIPE_BUF") and os.write(fd,frame)==len(frame))
    else:
        need(os.read(fd,max(map(len,WHEN))+1)==frame)
    need(_stage_pipe(fd,direction)==ident);_remaining()

def _capture_public():
    global _history,_binding,_scratch,_old_identity
    from tests.deploy import current115_product_test_phase2_public_history as history
    origin=require_final_history_origin(0)
    actual=history._capture_for(origin.work.path,_final=True)
    need(type(actual) is history.PublicHistory and actual.execution_authorized is False and actual.work_inode==(origin.work.dev,origin.work.ino))
    raw=history.protected_read(origin.work.path/"independent-owner-current-decision.json",16384)
    actor=history.parse(raw,actual.public.actor_decision_sha,history.FIELDS)
    binding,scratch,old_identity=history._historical_binding(origin.work.path,actor,int(time.time()))
    need(binding.digest==actual.public.binding_sha and history.sha_scratch(scratch)==actual.public.scratch_sha and old_identity.digest==actual.native_public.approval_sha)
    _history=actual;_binding=binding;_scratch=scratch;_old_identity=old_identity
    _clip(min(_wall_end,actual.old_public_expiry*1000000,actual.original_binding_expiry*1000000))

def _capture_started():
    global _pre,_old_live,_old_tls
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    from tests.deploy import current115_product_test_phase2_old_native_live_observer as native
    from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
    origin=require_final_history_origin(1)
    need(_history is not None and _binding is not None)
    pre=history._observe_start_before_retirement(origin.fds[2],_history,_final=True)
    need(type(pre) is history.PreRetirementObservation and pre.execution_authorized is False and pre.phase1.execution_authorized is False and pre.phase1.binding_sha==_binding.digest)
    _clip(min(_wall_end,pre.phase1.deadline_us))
    live=native.observe_old_native_live(origin.fds[2],_history,_final=True)
    need(type(live) is native.OldNativeLivePublicObservation and live.execution_authorized is False and live.old_secret_material_equality_proved is False and live.work_inode==pre.native_inode and live.resources==pre.native_resources)
    need((live.approval_sha,live.dual_policy_sha,live.public_map_sha,live.public_spki)==(_history.native_public.approval_sha,_history.native_public.dual_policy_sha,_history.native_public.public_map_sha,_history.native_public.public_spki))
    need((live.issuer_id,live.issuer_image_id,live.ui_network_id)==(_history.native_locator[2],_history.native_locator[3],_history.native_locator[1]))
    # Exact existing public TLS capture. Its separate fixed final-stage1
    # gate still needs host source review; current host gate is hard HOLD.
    tls=host.observe_old_native_tls_before_retirement(pre=pre,history=_history,binding=_binding,old_identity=_old_identity,_final=True)
    need(type(tls) is host.OldNativeTlsCapture and tls.execution_authorized is False)
    _pre=pre;_old_live=live;_old_tls=tls

def _capture_retired():
    global _retired
    from tests.deploy import current115_product_test_phase2_child_runtime_locator as history
    origin=require_final_history_origin(2);need(_pre is not None and _old_tls is not None and _old_live is not None)
    actual=history._observe_retired(origin.fds[2],_pre,_final=True)
    need(type(actual) is history.ChildRetirementObservation and actual.execution_authorized is False and actual.phase1.execution_authorized is False and actual.phase1==_pre.phase1)
    need(history._observe_retired(origin.fds[2],_pre,_final=True)==actual)
    _retired=actual;_clip(min(_wall_end,actual.phase1.deadline_us))

def retained_baseline(work_fd):
    origin=require_final_history_origin(3,work_fd=work_fd)
    need(all(x is not None for x in (_retired,_binding,_scratch,_old_identity,_history,_pre,_old_live,_old_tls)))
    return origin,_retired,_binding,_scratch,_old_identity,_history,_pre,_old_live,_old_tls,_intent

def _capture_staged_host():
    global _projection,_host_scope_sha,_host_public_sha
    from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as host
    origin=require_final_history_origin(3)
    result=host.observe_final_staged_auth_only_material(origin.fds[2])
    need(type(result) is tuple and len(result)==3)
    projection,scope_sha,public_sha=result
    need(type(projection) is host.AuthOnlyProjection and projection.execution_authorized is False and projection.binding_sha==_retired.binding_sha and projection.phase1_commitment==_retired.phase1.commitment)
    need(type(scope_sha) is str and re.fullmatch(r"[a-f0-9]{64}",scope_sha) is not None and public_sha==_intent.fresh_auth_host_public_sha)
    _projection=projection;_host_scope_sha=scope_sha;_host_public_sha=public_sha
    _clip(min(_wall_end,projection.expires_at*1000000))

def retained_native_inputs(work_fd):
    origin=require_final_history_origin((4,5),work_fd=work_fd)
    need(all(x is not None for x in (_retired,_binding,_scratch,_old_identity,_history,_old_live,_old_tls,_projection,_host_scope_sha,_host_public_sha,_expanded_current)))
    return origin,_retired,_binding,_scratch,_old_identity,_history,_old_live,_old_tls,_projection,_host_scope_sha,_host_public_sha,_intent

def native_customer_peer():
    origin=require_final_history_origin((4,5));current=_expanded_current
    need(type(current) is final._ExpandedCurrent and current.execution_authorized is False and current.phase1==_retired.phase1 and current.customer_image==_projection.peer_image_id)
    return origin.work.path.name+"-post-start-customer",current.customer_id,current.customer_image

def _capture_host_prelogin():
    global _context,_expanded_current
    from tests.deploy import current115_product_test_post_start_a01_final_expanded_native as native
    from tests.deploy import current115_product_test_post_start_a01_final_customer_observer as customer
    origin=require_final_history_origin(4)
    _expanded_current=final._observe_expanded_original_current(origin,_retired)
    transport,token=native.observe_expanded_final_native(origin.fds[2])
    need(type(transport) is final.native.LiveReviewerTransportObservation and transport.execution_authorized is False)
    need(final._observe_installed_auth_only(origin,_retired,_expanded_current,_projection,transport)==_expanded_current)
    need(final._observe_exact_expanded_native_peer(origin,{"native_token":token},_expanded_current,transport) is True)
    _context=final._FinalRetainedContext(origin,_retired,_projection,transport,_binding,_host_scope_sha,_host_public_sha,token)
    # Dedicated scoped ACK proves actual prelogin clock and mounted empty
    # state; parent cannot launch customer until this exact FD frame.
    customer.publish_prelogin_ack(origin.fds[2],origin.fds[0],origin.fds[1])

def retained_live_context(origin):
    gate();need(_stage in (4,5,6) and _context is not None and _origin_again()==origin)
    need(type(_context) is final._FinalRetainedContext and _context.execution_authorized is False and _context.origin==origin)
    return _context

def _capture_same_live():
    global _final_publication
    from tests.deploy import current115_product_test_post_start_a01_final_customer_observer as customer
    from tests.deploy import current115_product_test_post_start_a01_final_expanded_native as native
    origin=require_final_history_origin(5);context=retained_live_context(origin)
    need(final._observe_transport_and_current(origin)==(context.retired,context.transport))
    reviewer=final.observe_final_reviewer_session(origin.fds[2],origin.fds[0],origin.fds[1])
    observed=customer.observe_final_customer_session(origin.fds[2],origin.fds[0],origin.fds[1])
    need(reviewer.execution_authorized is False and observed.execution_authorized is False and observed.witness.execution_authorized is False)
    need(int(time.time())<min(reviewer.expires_at,observed.witness.expires_at,_projection.expires_at,_intent.expires_at))
    need(native.observe_expanded_final_native(origin.fds[2])==(context.transport,context.native_token))
    # Separate short-lived signer: actual independently signed source policy
    # and fixed signer scope bridge are hard HOLD before Popen. No caller
    # scope frame. Resident must retain actual one-shot browser witnesses.
    from tests.deploy import current115_product_test_post_start_a01_final_signer_process as signer
    from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as custody
    signer.launch_and_reap_final_signer(origin.fds[2],origin.fds[0],origin.fds[1])
    need(signer.observe_exact_reaped_final_work(origin.fds[2])==origin.work)
    publication=custody.observe_completed_final_publication(origin.fds[2],origin.fds[0],origin.fds[1])
    need(type(publication) is custody.FinalDecisionPublication and publication.execution_authorized is False)
    # Existing independent-publication scope gate still HOLD. Only actual
    # reaped-signer readback permits the stage5 positive ACK.
    _final_publication=publication

def _capture_retire():
    require_final_history_origin(6)
    # Exact independently observed completed final publication after distinct
    # signer reap, private absence, final resident child retirement still
    # missing. Never ACK early exit or treat five prelogin frames as done.
    need(False)

def run_final_history(work_fd,intent_fd,intent_pin_fd):
    """Fixed one-shot resident history; only its own exact observed state."""
    global _origin,_intent,_stage,_used,_wall_end,_mono_end
    gate();need(_used is False and _stage==-1)
    _origin,_intent=profile.observe_final_intent(work_fd,intent_fd,intent_pin_fd)
    _used=True;now=time.time_ns()//1000;_wall_end=_intent.expires_at*1000000;_mono_end=time.monotonic_ns()+(_wall_end-now)*1000
    try:
        pipes=(_stage_pipe(0,os.O_RDONLY)[0],_stage_pipe(1,os.O_WRONLY)[0])
        extra=tuple((os.fstat(fd).st_dev,os.fstat(fd).st_ino) for fd in _origin.fds[3:])
        need(len(set(pipes+extra))==len(pipes+extra))
        for stage,fn in enumerate((_capture_public,_capture_started,_capture_retired,_capture_staged_host,_capture_host_prelogin,_capture_same_live,_capture_retire)):
            _exchange(stage,False);need(_stage==stage-1);_stage=stage
            fn();_exchange(stage,True)
        # Final issuance/retirement is a separate hard gate.
        need(False)
    finally:_stage=99
