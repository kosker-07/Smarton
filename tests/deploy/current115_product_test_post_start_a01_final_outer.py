"""Dormant exact final parent process and precreated independent pipe custody.

One final child is a resident observer; caller cannot replace the child or
feed outcome data. Only exact protected intent/work descriptors and fixed
event/ACK endpoints pass into it. Actual stage protocol is separately gated.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import errno,fcntl,json,os,select,signal,stat,subprocess,sys,threading,time
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy.current115_product_test_owner_current_signer import need
from tests.deploy import current115_product_test_post_start_a01_final_observer as final
from tests.deploy import current115_product_test_post_start_a01_final_decision_custody as custody

def gate():profile.gate()

STAGES=((b"FINAL_OBSERVE_OLD_PUBLIC\n",b"FINAL_OLD_PUBLIC_CAPTURED\n"),
        (b"FINAL_OBSERVE_STARTED\n",b"FINAL_STARTED_CAPTURED\n"),
        (b"FINAL_OBSERVE_RETIRED\n",b"FINAL_RETIRED_CAPTURED\n"),
        (b"FINAL_OBSERVE_FRESH_HOST_STAGED\n",b"FINAL_FRESH_HOST_STAGED_CAPTURED\n"),
        (b"FINAL_OBSERVE_HOST_PRELOGIN\n",b"FINAL_HOST_PRELOGIN_CAPTURED\n"),
        (b"FINAL_OBSERVE_SAME_LIVE\n",b"FINAL_SAME_LIVE_DECISION_PUBLISHED\n"),
        (b"FINAL_RETIRE_CHILD\n",b"FINAL_CHILD_RETIRE_READY\n"))

def fixed_stage_frame(index):
    need(type(index) is int and 0<=index<len(STAGES));return STAGES[index]

@dataclass(frozen=True,slots=True,repr=False)
class OwnedEndpoint:
    fd:int
    dev:int
    ino:int
    access:int
    def __post_init__(self):
        need(type(self.fd) is int and self.fd>=3 and all(type(x) is int and x>0 for x in (self.dev,self.ino)) and self.access in (os.O_RDONLY,os.O_WRONLY))

def _endpoint(fd,access):
    a=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    need(stat.S_ISFIFO(a.st_mode) and (a.st_uid,a.st_gid)==(0,0) and flags&os.O_ACCMODE==access)
    return OwnedEndpoint(fd,a.st_dev,a.st_ino,access)

def _new_pair(*,read_nonblocking,write_nonblocking):
    gate();need(type(read_nonblocking) is type(write_nonblocking) is bool)
    r,w=os.pipe2(os.O_CLOEXEC)
    try:
        os.set_blocking(r,not read_nonblocking);os.set_blocking(w,not write_nonblocking)
        a,b=_endpoint(r,os.O_RDONLY),_endpoint(w,os.O_WRONLY)
        need((a.dev,a.ino)==(b.dev,b.ino) and a.fd!=b.fd)
        return a,b
    except BaseException:os.close(r);os.close(w);raise

def _close_exact(endpoint):
    """Never close a different resource that reused this numerical FD."""
    need(type(endpoint) is OwnedEndpoint)
    try:actual=_endpoint(endpoint.fd,endpoint.access)
    except OSError as exc:
        if exc.errno==errno.EBADF:return
        raise
    need(actual==endpoint);os.close(endpoint.fd)

def _close_all(endpoints):
    first=None
    for endpoint in reversed(endpoints):
        try:_close_exact(endpoint)
        except Exception as exc:
            if first is None:first=exc
    if first is not None:raise first

def child_descriptor_tuple(intent_fd,intent_pin_fd,work_fd,reviewer_read,customer_read,prelogin_write):
    need(type(reviewer_read) is type(customer_read) is type(prelogin_write) is OwnedEndpoint)
    need(reviewer_read.access==customer_read.access==os.O_RDONLY and prelogin_write.access==os.O_WRONLY)
    need(len({(x.dev,x.ino) for x in (reviewer_read,customer_read,prelogin_write)})==3)
    fds=(intent_fd,intent_pin_fd,work_fd,reviewer_read.fd,customer_read.fd,prelogin_write.fd)
    need(all(type(x) is int and x>=3 for x in fds) and len(set(fds))==6)
    return fds

def _fixed_environment():
    gate();root=profile.ROOT
    return {"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/root","PYTHONPATH":str(root)+":"+str(root/"tests/deploy")+":"+str(root/"tests/postgres"),"PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1","GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton",profile.ENV:"yes"}

def _control_origin(child,command,response):
    gate();need(type(command) is type(response) is OwnedEndpoint and command.access==os.O_WRONLY and response.access==os.O_RDONLY)
    need(_endpoint(command.fd,os.O_WRONLY)==command and _endpoint(response.fd,os.O_RDONLY)==response and (command.dev,command.ino)!=(response.dev,response.ino))
    ticks,fds=_owner_ticks(child);root=Path("/proc")/str(child.pid)/"fd"
    for endpoint,number,remote_access,writer in ((command,0,os.O_RDONLY,(os.getpid(),command.fd)),(response,1,os.O_WRONLY,(child.pid,1))):
        path=root/str(number);a=path.stat()
        need(stat.S_ISFIFO(a.st_mode) and (a.st_dev,a.st_ino)==(endpoint.dev,endpoint.ino) and os.readlink(path)=="pipe:["+str(endpoint.ino)+"]")
        flags=profile._remote_flags(path);need(flags&os.O_ACCMODE==remote_access and flags&os.O_NONBLOCK and fcntl.fcntl(endpoint.fd,fcntl.F_GETFL)&os.O_NONBLOCK)
        need(final._pipe_writer_inventory((endpoint.dev,endpoint.ino))==(writer,))
    need(_owner_ticks(child)==(ticks,fds));return ticks,fds

class FinalStageController:
    """One exact fixed sequence; no caller data, resubmission or retry."""
    def __init__(self,child,command,response,until):
        gate();need(type(until) is int and time.time()<until)
        self._child=child;self._command=command;self._response=response;self._until=until
        self._index=0;self._failed=False;self._retired=False;self._identity=_control_origin(child,command,response)
    def advance(self):
        gate();need(self._failed is False and self._index<len(STAGES) and time.time()<self._until)
        when,ack=fixed_stage_frame(self._index);self._failed=True
        need(_control_origin(self._child,self._command,self._response)==self._identity)
        need(os.write(self._command.fd,when)==len(when))
        left=int((self._until-time.time())*1000);need(left>0)
        poll=select.poll();poll.register(self._response.fd,select.POLLIN)
        events=poll.poll(left)
        if self._index==len(STAGES)-1:
            # The last independently validated metadata/custody ACK is not
            # completion. Require exact EOF and reaped normal exit within the
            # original intent upper bound; the child clips to phase deadline.
            need(events in ([(self._response.fd,select.POLLIN)],[(self._response.fd,select.POLLIN|select.POLLHUP)]))
            need(os.read(self._response.fd,len(ack)+1)==ack)
            left=int((self._until-time.time())*1000);need(left>0)
            events=poll.poll(left);need(events in ([(self._response.fd,select.POLLHUP)],[(self._response.fd,select.POLLIN|select.POLLHUP)]))
            need(os.read(self._response.fd,1)==b"")
            remaining=self._until-time.time();need(remaining>0)
            need(self._child.wait(timeout=remaining)==0 and self._child.poll()==0 and time.time()<self._until)
            proc=Path("/proc")/str(self._child.pid)
            if proc.exists():need(profile.common._proc_stat((proc/"stat").read_bytes(),self._child.pid)[1]!=self._identity[0])
            self._retired=True
        else:
            need(events==[(self._response.fd,select.POLLIN)])
            need(os.read(self._response.fd,len(ack)+1)==ack and not poll.poll(0) and _control_origin(self._child,self._command,self._response)==self._identity and time.time()<self._until)
        self._index+=1;self._failed=False
    @property
    def prelogin_complete(self):return self._index>=5 and self._failed is False
    @property
    def complete(self):return self._index==len(STAGES) and self._failed is False and self._retired is True

@dataclass(frozen=True,slots=True,repr=False)
class FinalProcessPipes:
    # No identity/result authority is implied by an owned pipe or process.
    child:subprocess.Popen
    reviewer_read:OwnedEndpoint
    reviewer_write:OwnedEndpoint
    customer_read:OwnedEndpoint
    customer_write:OwnedEndpoint
    prelogin_read:OwnedEndpoint
    child_ticks:int
    stages:FinalStageController
    execution_authorized:bool=False

def _owner_ticks(child):
    need(type(child) is subprocess.Popen and child.poll() is None)
    actual,fds=profile._proc(child.pid,"child")
    need(actual[0]==os.getpid() and os.getpgid(child.pid)==child.pid and child.poll() is None)
    return actual[1],fds

def _reap(child,ticks):
    if child.poll() is None:
        try:
            found,_=_owner_ticks(child);need(found==ticks)
            os.killpg(child.pid,signal.SIGKILL)
        except ProcessLookupError:
            if child.poll() is None:raise
        child.wait(timeout=3)

@contextmanager
def resident_final_process(*,intent_fd,intent_pin_fd,work_fd):
    """Future root-only exact process. Stage commands remain separately gated."""
    gate();need(os.geteuid()==os.getegid()==0)
    parent,parent_fds=profile._proc(os.getpid(),"parent")
    need(parent_fds==(intent_fd,intent_pin_fd))
    work=profile.common._scope_fd(work_fd)
    pin=profile._read_fd(intent_pin_fd,65);raw=profile._read_fd(intent_fd,8192);shape=json.loads(raw)
    # Parent derives only an upper timeout. Child independently validates
    # actual compiled recipe/intent and original phase deadline at each WHEN.
    need(type(pin) is bytes and len(pin)==65 and pin.endswith(b"\n") and type(shape) is dict)
    intent=custody.validate_final_intent(raw,expected_sha=pin[:-1].decode("ascii"),expected_recipe_sha=shape["reviewed_recipe_sha"],now=int(time.time()))
    owned=[];child=None;ticks=None;watchdog=None
    try:
        reviewer_read,reviewer_write=_new_pair(read_nonblocking=True,write_nonblocking=False);owned.extend((reviewer_read,reviewer_write))
        customer_read,customer_write=_new_pair(read_nonblocking=True,write_nonblocking=False);owned.extend((customer_read,customer_write))
        prelogin_read,prelogin_write=_new_pair(read_nonblocking=True,write_nonblocking=True);owned.extend((prelogin_read,prelogin_write))
        command_read,command_write=_new_pair(read_nonblocking=True,write_nonblocking=True);owned.extend((command_read,command_write))
        response_read,response_write=_new_pair(read_nonblocking=True,write_nonblocking=True);owned.extend((response_read,response_write))
        fds=child_descriptor_tuple(intent_fd,intent_pin_fd,work_fd,reviewer_read,customer_read,prelogin_write)
        argv=tuple(os.fsdecode(x) for x in profile.expected_argv("child",fds))
        env=_fixed_environment()
        try:
            child=subprocess.Popen(argv,stdin=command_read.fd,stdout=response_write.fd,stderr=subprocess.DEVNULL,env=env,close_fds=True,pass_fds=fds,start_new_session=True)
        finally:
            for endpoint in (prelogin_write,command_read,response_write):_close_exact(endpoint);owned.remove(endpoint)
        ticks,actual_fds=_owner_ticks(child);need(actual_fds==fds and profile._proc(os.getpid(),"parent")== (parent,parent_fds) and profile.common._scope_fd(work_fd)==work)
        watchdog=threading.Timer(max(0,intent.expires_at-time.time()),_reap,args=(child,ticks));watchdog.daemon=True;watchdog.start()
        stages=FinalStageController(child,command_write,response_read,intent.expires_at)
        yield FinalProcessPipes(child,reviewer_read,reviewer_write,customer_read,customer_write,prelogin_read,ticks,stages)
        # Even seven fixed frames do not authorize execution. The independent
        # signer/reaper and final child actual gates remain HOLD. A future
        # successful metadata-only context requires exact final ACK, EOF and
        # normal reaped child, never early exit or caller DTO.
        need(stages.complete and child.poll()==0 and time.time()<intent.expires_at)
    finally:
        try:
            if watchdog is not None:watchdog.cancel();watchdog.join(timeout=4)
            if child is not None and child.poll() is None:
                if ticks is None:child.kill();child.wait(timeout=3)
                else:_reap(child,ticks)
        finally:
            try:
                if child is not None:
                    for stream in (child.stdin,child.stdout):
                        if stream is not None:stream.close()
            finally:
                _close_all(owned)
