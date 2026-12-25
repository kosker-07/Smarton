"""Review-only actual host peer startup; no DB connection or provider send.

Fixed nonroot container identities, no ambient authority, root-owned read-only
launch/credential mounts, real AF_UNIX peer proof. This executable always HOLDs;
it does not start a strategy worker, install SQL or authorize a production role.
"""
import ctypes,errno,hashlib,json,os,resource,socket,stat,sys,time
from pathlib import Path

ROOT=Path('/review')
BROKER=42042
WORKER=42041
PEER=Path('/run/smarton-broker-peer')
LAUNCH=Path('/run/smarton-broker-launch')
SECRETS=Path('/run/secrets')
SOCKET=PEER/'peer.sock'
MANIFEST=ROOT/'deploy/smarton/openai-broker-host.review.json'
CA='smarton-db-ca.pem'
META='smarton-customer-strategy-transport-broker-dsn'
CANONICAL='smarton-role-attempt-dsn'
HOLD=78

class Blocked(RuntimeError):pass

def need(ok,code='host-peer-review-unavailable'):
    if not ok:raise Blocked(code)

def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode('ascii')+b'\x00'+raw).hexdigest()

def verify_artifacts():
    doc=json.loads(MANIFEST.read_text())
    need(doc['reviewOnly'] is True and doc['activationAuthorized'] is False and doc['productionReady'] is False
         and doc['defaultExternalEgress']=='none' and doc['brokerUid']==BROKER and doc['workerUid']==WORKER
         and doc['sharedPrivatePidNamespace'] is True and doc['startupBootstrap']=={'initialUid':0,'capabilities':['SETUID','SETGID'],'trustedFixedDropOnly':True,'runtimeCapabilities':[],'runtimeSupplementaryGroups':[],'noNewPrivileges':True,'coreDumps':False} and len(doc['schemaPins'])==18 and len(doc['runtimePins'])==8,'manifest_shape')
    pins={**doc['schemaPins'],**doc['runtimePins']}
    need(len(pins)==26 and len(doc['phasePrerequisites'])>=6,'manifest_count')
    for name,pin in pins.items():
        path=ROOT/name
        need(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
             and git_blob(path.read_bytes())==pin,'manifest_blob')
    return True

def network_none():
    # Inspect actual container namespace; never attempt a public connection.
    return sorted(os.listdir('/sys/class/net'))==['lo']

def read_only(path):
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)

def private_dir(path,uid):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    a=os.fstat(fd)
    need(a.st_uid==0 and a.st_gid==uid and stat.S_IMODE(a.st_mode)==0o750 and read_only(path),'private_directory')
    return fd

def file_fd(directory,name,uid,mode,limit):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    a=os.fstat(fd)
    need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_gid==uid and a.st_nlink==1
         and stat.S_IMODE(a.st_mode)==mode and 0<a.st_size<=limit,'private_file')
    return fd

def read_file(directory,name,uid,mode,limit):
    fd=file_fd(directory,name,uid,mode,limit)
    try:
        a=os.fstat(fd);raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
        need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_uid,a.st_gid,a.st_mode,a.st_nlink,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
             ==(b.st_dev,b.st_ino,b.st_uid,b.st_gid,b.st_mode,b.st_nlink,b.st_size,b.st_mtime_ns,b.st_ctime_ns))
        return raw
    finally:os.close(fd)

def wait_inventory(directory,names):
    deadline=time.monotonic()+35
    while time.monotonic()<deadline:
        seen=set(os.listdir(directory))
        need(seen<=set(names) or all(n.startswith('.incoming-') for n in seen-set(names)))
        if seen==set(names):return
        time.sleep(.05)
    raise Blocked('launch-inventory-timeout')

def no_ip_sockets():
    # Add a Linux amd64 BPF seccomp filter to the existing container filter.
    # Deny any new non-AF_UNIX socket/socketpair, x32 syscall aliases, io_uring
    # socket bypass. Inherited descriptors are not allowed by the entrypoint.
    need(os.uname().machine=='x86_64')
    class Filter(ctypes.Structure):
        _fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_=[('len',ctypes.c_ushort),('filter',ctypes.POINTER(Filter))]
    RET_ALLOW=0x7fff0000;RET_ERRNO=0x00050000|errno.EPERM
    instructions=[
      (0x20,0,0,4),(0x15,1,0,0xc000003e),(0x06,0,0,0x80000000),
      (0x20,0,0,0),(0x45,10,0,0x40000000),
      (0x15,5,0,41),(0x15,4,0,53),(0x15,7,0,425),(0x15,6,0,426),(0x15,5,0,427),
      (0x06,0,0,RET_ALLOW),(0x20,0,0,16),(0x15,0,2,socket.AF_UNIX),
      (0x20,0,0,20),(0x15,1,0,0),(0x06,0,0,RET_ERRNO),(0x06,0,0,RET_ALLOW)]
    buf=(Filter*len(instructions))(*(Filter(*r) for r in instructions));prog=Program(len(buf),buf)
    libc=ctypes.CDLL(None,use_errno=True);libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
    libc.prctl.restype=ctypes.c_int
    need(libc.prctl(38,1,0,0,0)==0 and libc.prctl(22,2,ctypes.cast(ctypes.byref(prog),ctypes.c_void_p).value,0,0)==0)
    for af in (socket.AF_INET,socket.AF_INET6,getattr(socket,'AF_PACKET',17),getattr(socket,'AF_NETLINK',16)):
        try:s=socket.socket(af,socket.SOCK_STREAM);s.close()
        except OSError as exc:need(exc.errno==errno.EPERM)
        else:raise Blocked('ip-socket-available')
    try:a,b=socket.socketpair(socket.AF_INET);a.close();b.close()
    except OSError as exc:need(exc.errno==errno.EPERM)
    else:raise Blocked('ip-socketpair-available')
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET):pass
    return True

def common(uid):
    need(os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid,'process_id')
    need(os.getgroups()==[],'supplementary_groups')
    need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ),'ambient_environment')
    need(network_none(),'network_namespace')
    need(read_only(ROOT),'rootfs_not_readonly')
    need(resource.getrlimit(resource.RLIMIT_CORE)==(0,0),'core_dump_limit')
    # Clean container entrypoint: no inherited authority/socket descriptor.
    need(not any(int(n)>2 and os.path.exists('/proc/self/fd/'+n) for n in os.listdir('/proc/self/fd')),'inherited_fd')

def broker():
    common(BROKER)
    from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_isolated_process_identity
    from internal.runtime.provider_broker_startup import _root_descriptor
    from internal.runtime.provider_openai_broker_wire_admission_review import plan,validate_review_dsns
    from internal.runtime.role_process_preflight import parse_dsn
    need(_isolated_process_identity(os.getpid(),BROKER),'broker_proc_identity')
    verify_artifacts()
    secrets=private_dir(SECRETS,BROKER)
    launch=private_dir(LAUNCH,BROKER)
    try:
        need(set(os.listdir(secrets))=={CA,META,CANONICAL},'secret_inventory')
        read_file(secrets,CA,0,0o444,65536)
        a=parse_dsn(read_file(secrets,META,BROKER,0o440,4096),'customer_strategy_transport_broker','smarton_w07_service')
        b=parse_dsn(read_file(secrets,CANONICAL,BROKER,0o440,4096),'role_attempt_runtime','smarton_w07_service')
        validate_review_dsns(a,b);a=b=None
        st=PEER.stat();need(st.st_uid==BROKER and st.st_gid==BROKER and stat.S_IMODE(st.st_mode)==0o755 and not SOCKET.exists(),'peer_directory')
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(SOCKET));os.chmod(SOCKET,0o666);listener.listen(1);listener.settimeout(35)
            wait_inventory(launch,('binding.json','plan.json'))
            fd=file_fd(launch,'binding.json',BROKER,0o440,4096)
            try:binding=_load_binding(fd,time.time)
            finally:os.close(fd)
            need(binding is not None,'binding')
            fd=file_fd(launch,'plan.json',BROKER,0o440,4096)
            try:database,_=plan(_root_descriptor(fd),binding)
            finally:os.close(fd)
            need(database=='smarton_w07_service','plan_database')
            peer,_=listener.accept()
            with peer:
                verified=_peer(peer,binding,'broker',time.time)
                peer.shutdown(socket.SHUT_WR);peer.settimeout(10)
                need(peer.recv(1)==b'')
        print(json.dumps({'role':'broker','hold':True,'sourcePins':26,'privateMountsVerified':True,
           'peerVerified':verified,'externalEgress':False,'databaseConnected':False,'providerCalls':0},sort_keys=True),flush=True)
    finally:
        os.close(launch);os.close(secrets)
        try:SOCKET.unlink()
        except FileNotFoundError:pass

def worker():
    common(WORKER)
    ip_denied=no_ip_sockets();verify_artifacts()
    from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_isolated_process_identity
    need(_isolated_process_identity(os.getpid(),WORKER),'worker_proc_identity')
    need(read_only(PEER),'worker_peer_mount')
    denied=[]
    for name in (CA,META,CANONICAL,'smarton-disposable-openai-loopback-wire'):
        try:fd=os.open(SECRETS/name,os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
        except (PermissionError,FileNotFoundError):denied.append(True)
        else:denied.append(False)
    need(all(denied),'worker_secret_open')
    launch=private_dir(LAUNCH,WORKER)
    try:
        wait_inventory(launch,('binding.json',))
        fd=file_fd(launch,'binding.json',WORKER,0o440,4096)
        try:binding=_load_binding(fd,time.time)
        finally:os.close(fd)
        need(binding is not None and binding.broker_uid==BROKER,'binding')
        # Shared PID namespace must not make the other UID's private mount,
        # process environment, memory, or open descriptors accessible.
        broker_proc=Path('/proc')/str(binding.broker_pid)
        for candidate in (broker_proc/'root/run/secrets'/META,broker_proc/'root/run/secrets'/CANONICAL,broker_proc/'environ',broker_proc/'mem'):
            try:fd=os.open(candidate,os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
            except PermissionError:pass
            else:raise Blocked('cross_proc_secret_open')
        try:os.listdir(broker_proc/'fd')
        except PermissionError:pass
        else:raise Blocked('cross_proc_descriptor_list')
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(35);peer.connect(str(SOCKET))
            verified=_peer(peer,binding,'worker',time.time)
            need(verified and peer.recv(1)==b'','worker_peer_identity')
        print(json.dumps({'role':'worker','hold':True,'sourcePins':26,'peerVerified':verified,'ipDenied':ip_denied,
           'privateSecretsDenied':True,'brokerProcDenied':True,'noIpcPayload':True,'databaseConnected':False,'providerCalls':0},sort_keys=True),flush=True)
    finally:os.close(launch)

def main():
    try:
        need(len(sys.argv)==2 and sys.argv[1] in ('broker','worker'))
        sys.path.insert(0,str(ROOT))
        (broker if sys.argv[1]=='broker' else worker)()
    except Exception as exc:
        code=str(exc) if type(exc) is Blocked else None
        print(json.dumps({'hold':True,'blocked':type(exc).__name__,'code':code},sort_keys=True),flush=True)
    return HOLD

if __name__=='__main__':sys.exit(main())
