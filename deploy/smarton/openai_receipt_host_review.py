"""Prospective three-actor host custody readiness. Actual raw descriptor handoff,
independent pure A01 review, no DB/receipt/provider connection or activation.
"""
import fcntl,hashlib,json,os,resource,socket,stat,sys,time
from pathlib import Path

ROOT=Path('/review');BROKER=42042;WORKER=42041;REVIEWER=61241
LAUNCH=Path('/run/smarton-broker-launch');PEER=Path('/run/smarton-broker-peer');SOCKET=PEER/'peer.sock'
SECRETS=Path('/run/secrets');HANDOFF=Path('/run/smarton-handoff');REVIEW_INPUT=Path('/run/smarton-review-input')
META='smarton-customer-strategy-transport-broker-dsn';CANONICAL='smarton-role-attempt-dsn';RECEIPT='smarton-production-usage-reviewer-dsn';CA='smarton-db-ca.pem'
MANIFEST=ROOT/'deploy/smarton/openai-receipt-host.review.json';HOLD=78

class Blocked(RuntimeError):pass
def need(ok,code='review-unavailable'):
    if not ok:raise Blocked(code)
def h(raw):return hashlib.sha256(raw).hexdigest()

def helpers():
    from deploy.smarton.openai_broker_host_review import (git_blob,network_none,read_only,private_dir,file_fd,read_file,wait_inventory,no_ip_sockets)
    return git_blob,network_none,read_only,private_dir,file_fd,read_file,wait_inventory,no_ip_sockets

def verify_artifacts():
    git_blob,*_=helpers()
    d=json.loads(MANIFEST.read_text())
    need(d['reviewOnly'] is True and d['activationAuthorized'] is False and d['productionReady'] is False
        and d['defaultExternalEgress']=='none' and d['reviewerSeparatePidNamespace'] is True and d['reviewerUid']==REVIEWER
        and d['brokerUid']==BROKER and d['workerUid']==WORKER and len(d['schemaPins'])==23 and len(d['runtimePins'])==17,'manifest')
    pins={**d['schemaPins'],**d['runtimePins']};need(len(pins)==40 and len(d['phasePrerequisites'])>=8,'pins_count')
    for path,pin in pins.items():
        p=ROOT/path;need(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT) and git_blob(p.read_bytes())==pin,'source_pin')

def common(uid,fds):
    _,network_none,read_only,*_=helpers()
    from internal.runtime.provider_broker_process_proposal import _isolated_process_identity
    need(_isolated_process_identity(os.getpid(),uid) and set(os.environ)<={'PATH','LC_CTYPE'} and os.environ.get('LC_CTYPE','C.UTF-8') in ('C.UTF-8','C.utf8'),'identity_environment')
    need(network_none() and read_only(ROOT) and resource.getrlimit(resource.RLIMIT_CORE)==(0,0),'container')
    actual={int(n) for n in os.listdir('/proc/self/fd') if os.path.exists('/proc/self/fd/'+n)}
    need(actual=={0,1,2,*fds},'inherited_fds');verify_artifacts()

def broker():
    common(BROKER,{6})
    _,_,read_only,private_dir,file_fd,read_file,wait_inventory,_=helpers()
    from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_parse
    from internal.runtime.provider_broker_startup import _root_descriptor
    from internal.runtime.provider_openai_broker_positive_review import plan,validate_review_dsns
    from internal.runtime.role_process_preflight import parse_dsn
    from internal.runtime.provider_openai_broker_positive_packet_review import reconstruct,write_handoff
    from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
    from internal.skills.openai_transport import DispatchPermit
    # Root opened an empty write-only sink, never a shared pathname or IPC payload.
    a=os.fstat(6);need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and a.st_size==0
        and stat.S_IMODE(a.st_mode)==0o600 and (fcntl.fcntl(6,fcntl.F_GETFL)&os.O_ACCMODE)==os.O_WRONLY,'sink')
    try:os.read(6,1)
    except OSError as e:need(e.errno==9,'sink_not_writeonly')
    else:raise Blocked('sink_readable')
    try:fd=os.open(HANDOFF/'packet',os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
    except PermissionError:pass
    else:raise Blocked('sink_path_readable')
    secrets=private_dir(SECRETS,BROKER);launch=private_dir(LAUNCH,BROKER)
    try:
        need(set(os.listdir(secrets))=={CA,META,CANONICAL},'broker_secret_inventory')
        read_file(secrets,CA,0,0o444,65536)
        a=parse_dsn(read_file(secrets,META,BROKER,0o440,4096),'customer_strategy_transport_broker','smarton_w07_service')
        b=parse_dsn(read_file(secrets,CANONICAL,BROKER,0o440,4096),'role_attempt_runtime','smarton_w07_service')
        validate_review_dsns(a,b);a=b=None
        st=PEER.stat();need(st.st_uid==BROKER and st.st_gid==BROKER and stat.S_IMODE(st.st_mode)==0o755 and not SOCKET.exists(),'peer_directory')
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(SOCKET));os.chmod(SOCKET,0o666);listener.listen(1);listener.settimeout(35)
            wait_inventory(launch,('binding.json','plan.json','bundle.json','raw.json','permit.json'))
            fd=file_fd(launch,'binding.json',BROKER,0o440,4096)
            try:binding=_load_binding(fd,time.time)
            finally:os.close(fd)
            need(binding is not None,'binding')
            fd=file_fd(launch,'plan.json',BROKER,0o440,4096)
            try:database,_=plan(_root_descriptor(fd),binding)
            finally:os.close(fd)
            need(database=='smarton_w07_service','plan')
            policy,req=reconstruct(read_file(launch,'bundle.json',BROKER,0o440,1048576),binding,time.time)
            raw=read_file(launch,'raw.json',BROKER,0o440,262144)
            pv=_parse(read_file(launch,'permit.json',BROKER,0o440,4096),4096)
            need(set(pv)=={'values'} and type(pv['values']) is list and len(pv['values'])==7,'permit_shape')
            permit=DispatchPermit(req.request_sha256,binding.payload_sha256,req.model,*pv['values'])
            response=review_managed_a01_response(req,policy,permit,raw)
            peer,_=listener.accept()
            with peer:
                need(_peer(peer,binding,'broker',time.time),'worker_peer')
                write_handoff(6,raw,pv['values'],response)
                peer.shutdown(socket.SHUT_WR);peer.settimeout(10);need(peer.recv(1)==b'','worker_payload')
        print(json.dumps({'role':'broker','hold':True,'sourcePins':40,'peerVerified':True,'privateMountsVerified':True,
          'writeOnlyHandoff':True,'responseSha':response.evidence.response_sha256,'normalizedSha':response.normalized_sha256,
          'databaseConnected':False,'providerCalls':0,'receiptCommitted':False},sort_keys=True),flush=True)
        # Keep the no-network review process alive while the independent
        # reviewer starts in a different actual namespace. Root alone can
        # acknowledge completed custody after both isolated reviewer cases.
        wait_inventory(launch,('binding.json','plan.json','bundle.json','raw.json','permit.json','review-complete'))
        need(read_file(launch,'review-complete',BROKER,0o440,32)==b'done','review_complete')
    finally:
        os.close(6);os.close(launch);os.close(secrets)
        try:SOCKET.unlink()
        except FileNotFoundError:pass

def deny_open(path):
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
    except (PermissionError,FileNotFoundError):return
    raise Blocked('private_path_open')

def worker():
    *_,read_only,private_dir,file_fd,read_file,wait_inventory,no_ip_sockets=helpers()
    need(no_ip_sockets(),'worker_ip');common(WORKER,set())
    need(read_only(PEER),'worker_peer_mount')
    from internal.runtime.provider_broker_process_proposal import _load_binding,_peer
    for p in (SECRETS/META,SECRETS/CANONICAL,SECRETS/RECEIPT,HANDOFF/'packet',REVIEW_INPUT/'response.json',LAUNCH/'raw.json'):
        deny_open(p)
    launch=private_dir(LAUNCH,WORKER)
    try:
        wait_inventory(launch,('binding.json',));fd=file_fd(launch,'binding.json',WORKER,0o440,4096)
        try:binding=_load_binding(fd,time.time)
        finally:os.close(fd)
        need(binding is not None and binding.broker_uid==BROKER,'worker_binding')
        proc=Path('/proc')/str(binding.broker_pid)
        for p in (proc/'root/run/secrets'/META,proc/'root/run/secrets'/CANONICAL,
                  proc/'root/run/smarton-broker-launch/raw.json',proc/'root/run/smarton-handoff/packet',proc/'fd/6',proc/'environ',proc/'mem'):
            try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
            except PermissionError:pass
            else:raise Blocked('worker_cross_proc')
        try:os.listdir(proc/'fd')
        except PermissionError:pass
        else:raise Blocked('worker_cross_fd')
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(35);peer.connect(str(SOCKET))
            need(_peer(peer,binding,'worker',time.time) and peer.recv(1)==b'','worker_peer')
        print(json.dumps({'role':'worker','hold':True,'sourcePins':40,'peerVerified':True,'ipDenied':True,
           'rawAndSecretsDenied':True,'crossProcDenied':True,'noIpcPayload':True,'providerCalls':0},sort_keys=True),flush=True)
    finally:os.close(launch)

def reviewer():
    _,_,read_only,private_dir,file_fd,read_file,wait_inventory,no_ip_sockets=helpers()
    need(no_ip_sockets(),'reviewer_ip');common(REVIEWER,{3,4})
    need(read_only(REVIEW_INPUT),'reviewer_input_mount')
    from internal.runtime.provider_openai_a01_receipt_reviewer_process import root_fd,scoped_review,database_config
    for p in (SECRETS/META,SECRETS/CANONICAL,PEER/'peer.sock',HANDOFF/'packet',LAUNCH/'raw.json'):
        deny_open(p)
    # Even the reviewer cannot reopen the raw file; only the root inherited FD.
    for p in (REVIEW_INPUT/'plan.json',REVIEW_INPUT/'response.json'):
        try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
        except PermissionError:pass
        else:raise Blocked('reviewer_raw_path')
    inp=private_dir(REVIEW_INPUT,REVIEWER)
    try:
        wait_inventory(inp,('plan.json','response.json','ready'))
        need(read_file(inp,'ready',REVIEWER,0o440,32)==b'ready','reviewer_ready')
        cfg=database_config(REVIEWER);need(cfg['user']=='production_usage_reviewer' and read_only(SECRETS),'reviewer_mount');cfg=None
        try:p,key,response=scoped_review(root_fd(3,131072),root_fd(4,262144))
        except Exception:
            print(json.dumps({'role':'reviewer','hold':True,'sourcePins':40,'scopeVerified':False,'ipDenied':True,
               'privateMountVerified':True,'rawPathDenied':True,'brokerSecretsDenied':True,'databaseConnected':False,
               'receiptCommitted':False,'providerCalls':0},sort_keys=True),flush=True);return
        print(json.dumps({'role':'reviewer','hold':True,'sourcePins':40,'scopeVerified':True,'ipDenied':True,
           'privateMountVerified':True,'rawPathDenied':True,'brokerSecretsDenied':True,'responseSha':response.evidence.response_sha256,
           'normalizedSha':response.normalized_sha256,'databaseConnected':False,'receiptCommitted':False,'providerCalls':0},sort_keys=True),flush=True)
    finally:os.close(inp);os.close(3);os.close(4)

def main():
    try:
        need(len(sys.argv)==2 and sys.argv[1] in ('broker','worker','reviewer'))
        sys.path.insert(0,str(ROOT));{'broker':broker,'worker':worker,'reviewer':reviewer}[sys.argv[1]]()
    except Exception as exc:
        print(json.dumps({'hold':True,'blocked':type(exc).__name__,'code':str(exc) if type(exc)is Blocked else None},sort_keys=True),flush=True)
    return HOLD

if __name__=='__main__':sys.exit(main())
