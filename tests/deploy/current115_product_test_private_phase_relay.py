"""Fixed private TLS byte relay for independently approved START/A01 test peer.

Required because the reviewed root psycopg panel needs distinct actual DB
source IPs without host route manipulation or Docker socket in an app.
This relay has exactly one approved IPv4 listener and DB target/port, permits
only the actual private bridge gateway, never handles credentials/TLS keys,
never parses or redirects application data. No generic forwarding or service.
"""
from dataclasses import dataclass
from hashlib import sha1,sha256
from ipaddress import IPv4Address,IPv4Network
from pathlib import Path
import json,os,re,select,socket,stat,threading,time
ROOT=Path(__file__).resolve().parents[2]
REVIEWED_PRIVATE_RELAY_PINS=(
    ("deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json","625089199faa525489f965122324b4d1ace72af3"),
)
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_PRIVATE_PHASE_TLS_RELAY_V1"
PORT=5432
MAX_ACTIVE=8
MAX_ACCEPTED=128
MAX_BYTES=16*1024*1024
MANIFEST_PATH="deploy/smarton/customer-current115-product-test-private-phase-relay/relay-profile.json"
FIELDS=frozenset(("purpose","phase","scratch_token","binding_sha","scratch_sha","native_approval_sha","owner_permission_sha","network_cidr","peer_ip","db_ip","gateway_ip","client_ca_sha","server_ca_sha","expires_at","port","fixture_only","admin_authorized","provider_authorized","receipt_authorized","transport_authorized"))
def need(ok):
    if ok is not True:raise ValueError("private product-test phase relay HOLD")
def sha(v):return sha256(v).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
def hexn(x,n):return type(x) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",x) is not None
def pairs(items):
    d={}
    for k,v in items:need(k not in d);d[k]=v
    return d
def reviewed_profile():
    raw=(ROOT/MANIFEST_PATH).read_bytes();v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    expected={"purpose":"SMARTON_CURRENT115_PRODUCT_TEST_PRIVATE_PHASE_TLS_RELAY_REVIEWED_PROFILE_V1","fixture_only":True,"phases":["START","A01"],"listen_port":5432,"target_port":5432,"target":"exact separately approved private business database IP","source":"exact private bridge gateway IP only","max_active":8,"max_accepted":128,"max_bytes_per_direction":16777216,"expires":"original independently approved expiry","opaque_tls":True,"generic_forwarding":False,"admin_authorized":False,"provider_authorized":False,"receipt_authorized":False,"transport_authorized":False,"production_authorized":False}
    need(v==expected and raw==canonical(v) and (v["listen_port"],v["target_port"],v["max_active"],v["max_accepted"],v["max_bytes_per_direction"])==(PORT,PORT,MAX_ACTIVE,MAX_ACCEPTED,MAX_BYTES))
    return v
RELAY_HOLD_STAGES=frozenset(("entry_args","gate","profile","mount_readonly","mount_directory","projection_file","projection_integrity","projection_policy","serve_gate","serve_policy","listener_bind","serve_loop","shutdown"))
RELAY_HOLD_CATEGORIES=frozenset(("value_error","os_error","timeout","other"))
_RELAY_STAGE="entry_args"
def _relay_mark(stage):
    global _RELAY_STAGE
    _RELAY_STAGE=stage
def _relay_category(exc):
    if isinstance(exc,TimeoutError):return "timeout"
    if isinstance(exc,ValueError):return "value_error"
    if isinstance(exc,OSError):return "os_error"
    return "other"
def parse_relay_hold(raw):
    if type(raw) is not bytes or not 0<len(raw)<=160:return None
    m=re.fullmatch(rb"PRODUCT_TEST_PRIVATE_RELAY_HOLD ([a-z_]+) ([a-z_]+)\n",raw)
    if m is None:return None
    stage,category=(x.decode("ascii") for x in m.groups())
    return {"stage":stage,"category":category} if stage in RELAY_HOLD_STAGES and category in RELAY_HOLD_CATEGORIES else None
def gate():
    _relay_mark("gate")
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY")=="yes" and bool(REVIEWED_PRIVATE_RELAY_PINS) and MANIFEST_PATH in {path for path,_ in REVIEWED_PRIVATE_RELAY_PINS})
    for path,want in REVIEWED_PRIVATE_RELAY_PINS:
        p=ROOT/path;need(p.is_file() and not p.is_symlink());raw=p.read_bytes();need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    _relay_mark("profile");reviewed_profile()
@dataclass(frozen=True,slots=True,repr=False)
class RelayPolicy:
    raw:bytes
    sha:str
    def record(self):return json.loads(self.raw)
def parse_projection(raw,*,expected_sha,now):
    need(type(raw) is bytes and 0<len(raw)<=4096 and hexn(expected_sha,64) and sha(raw)==expected_sha)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need(v["purpose"]==PURPOSE and v["phase"] in ("START","A01") and v["fixture_only"] is True and all(v[k] is False for k in ("admin_authorized","provider_authorized","receipt_authorized","transport_authorized")))
    need(hexn(v["scratch_token"],12) and all(hexn(v[k],64) for k in ("binding_sha","scratch_sha","native_approval_sha","owner_permission_sha","client_ca_sha","server_ca_sha")) and v["client_ca_sha"]!=v["server_ca_sha"])
    net=IPv4Network(v["network_cidr"],strict=True);need(str(net)==v["network_cidr"] and 24<=net.prefixlen<=30 and any(net.subnet_of(IPv4Network(x)) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    ips=[IPv4Address(v[k]) for k in ("peer_ip","db_ip","gateway_ip")]
    need(all(str(ip)==v[k] and ip in net and ip not in (net.network_address,net.broadcast_address) for ip,k in zip(ips,("peer_ip","db_ip","gateway_ip"))) and len(set(ips))==3 and ips[2]==net.network_address+1)
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+600 and type(v["port"]) is int and v["port"]==PORT)
    return RelayPolicy(raw,expected_sha)
def prepare_projection(*,phase,token,binding,scratch,client_policy,owner_approval_fd,owner_signature_fd,owner_public_fd,expected_permission_sha,expected_public_sha,expected_authorizer,session_digest,now):
    """Root source-only protected projection; no container creation or start.
    Independent owner/current signed scope must be verified; separate signed
    actual host descriptor must bind the reserved relay identity/projection
    digest before a future reviewed host starts a relay.
    """
    from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
    from tests.deploy.current115_product_test_live_owner_current_continuation import verify_owner_current_permission_fds
    gate();need(os.geteuid()==0 and phase in ("START","A01") and type(binding) is ProductTestCanonicalBinding and type(scratch) is dict and hexn(token,12))
    perm=verify_owner_current_permission_fds(approval_fd=owner_approval_fd,signature_fd=owner_signature_fd,public_fd=owner_public_fd,expected_sha=expected_permission_sha,expected_public_sha=expected_public_sha,binding=binding,scratch=scratch,session_digest=session_digest,expected_authorizer=expected_authorizer,expected_client_policy=client_policy,now=now)
    b=binding.record();k=phase.lower()
    net=IPv4Network(b["business_cidr"],strict=True)
    v=dict(purpose=PURPOSE,phase=phase,scratch_token=token,binding_sha=binding.digest,scratch_sha=b["scratch_identity_commitment_sha"],native_approval_sha=b["native_approval_sha"],owner_permission_sha=perm.approval_sha,network_cidr=b["business_cidr"],peer_ip=client_policy[k+"_client_ip"],db_ip=b["business_db_ip"],gateway_ip=str(net.network_address+1),client_ca_sha=client_policy[k+"_client_ca_sha"],server_ca_sha=client_policy["server_ca_sha"],expires_at=perm.expires_at,port=PORT,fixture_only=True,admin_authorized=False,provider_authorized=False,receipt_authorized=False,transport_authorized=False)
    raw=canonical(v);return parse_projection(raw,expected_sha=sha(raw),now=now)
def read_protected(expected_sha):
    gate();need(os.geteuid()!=0)
    _relay_mark("mount_readonly")
    root=Path("/run/smarton-product-test-private-phase-relay");matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
        if f[4]==str(root):matches.append(f[5].split(","))
    need(len(matches)==1 and matches[0].count("ro")==1 and "rw" not in matches[0])
    _relay_mark("mount_directory")
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.fstat(d);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,os.getegid(),0o750) and set(os.listdir(d))=={"projection.json"})
        _relay_mark("projection_file")
        fd=os.open("projection.json",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
        try:
            a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=4096)
            _relay_mark("projection_integrity")
            raw=os.pread(fd,4097,0);b=os.fstat(fd)
            ident=lambda q:(q.st_dev,q.st_ino,q.st_uid,q.st_gid,q.st_mode,q.st_nlink,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
            need(len(raw)==a.st_size and ident(a)==ident(b))
            _relay_mark("projection_policy")
            return parse_projection(raw,expected_sha=expected_sha,now=int(time.time()))
        finally:os.close(fd)
    finally:os.close(d)
def _allowed_peer(address,policy):
    return type(address) is tuple and len(address)==2 and address[0]==policy.record()["gateway_ip"] and type(address[1]) is int and 0<address[1]<=65535
def _pump(left,right,*,until):
    """Opaque bytes only. No TLS termination, parser, command or output."""
    sides=(left,right);other={left:right,right:left};reading=set(sides);totals={left:0,right:0}
    try:
        while reading and time.time()<until:
            ready,_,_=select.select(list(reading),[],[],min(.25,max(0,until-time.time())))
            for side in ready:
                if time.time()>=until:return
                data=side.recv(16384);dest=other[side]
                if not data:
                    reading.remove(side)
                    try:dest.shutdown(socket.SHUT_WR)
                    except OSError:pass
                    continue
                totals[side]+=len(data)
                if totals[side]>MAX_BYTES:return
                remaining=until-time.time()
                if remaining<=0:return
                dest.settimeout(min(3,remaining));dest.sendall(data)
    except (OSError,ValueError):pass
    finally:
        for side in sides:
            try:side.close()
            except OSError:pass
def serve(policy):
    gate();_relay_mark("serve_gate");need(type(policy) is RelayPolicy and os.geteuid()!=0)
    _relay_mark("serve_policy")
    record=policy.record();policy=parse_projection(policy.raw,expected_sha=policy.sha,now=int(time.time()));until=record["expires_at"]
    _relay_mark("listener_bind")
    listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM);active=set();jobs=[];lock=threading.Lock();slots=threading.BoundedSemaphore(MAX_ACTIVE);accepted=0
    def worker(inbound):
        outbound=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            with lock:active.add(outbound)
            remaining=until-time.time()
            if remaining<=0:return
            outbound.settimeout(min(3,remaining))
            # Explicit approved phase peer source; DB cert/TLS/password are
            # still independently checked end-to-end by root client/DB.
            outbound.bind((record["peer_ip"],0));outbound.connect((record["db_ip"],PORT))
            _pump(inbound,outbound,until=until)
        except (OSError,ValueError):pass
        finally:
            with lock:active.discard(inbound);active.discard(outbound)
            for s in (inbound,outbound):
                try:s.close()
                except OSError:pass
            slots.release()
    try:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind((record["peer_ip"],PORT));listener.listen(MAX_ACTIVE);listener.settimeout(.2)
        _relay_mark("serve_loop")
        while time.time()<until and accepted<MAX_ACCEPTED:
            try:conn,address=listener.accept()
            except socket.timeout:continue
            accepted+=1
            if not _allowed_peer(address,policy) or not slots.acquire(blocking=False):
                conn.close();continue
            conn.settimeout(3)
            with lock:active.add(conn)
            t=threading.Thread(target=worker,args=(conn,),daemon=False);jobs.append(t);t.start()
    finally:
        listener.close()
        # No open sockets survive original scope expiry or process exit.
        with lock:
            for s in active:
                try:s.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                try:s.close()
                except OSError:pass
        for t in jobs:t.join(timeout=4)
        retired=not any(t.is_alive() for t in jobs)
        if not retired:_relay_mark("shutdown")
        need(retired)
if __name__=="__main__":
    import sys
    try:
        need(len(sys.argv)==2 and hexn(sys.argv[1],64));serve(read_protected(sys.argv[1]))
    except Exception as exc:
        print("PRODUCT_TEST_PRIVATE_RELAY_HOLD "+_RELAY_STAGE+" "+_relay_category(exc),file=sys.stderr,flush=True)
        raise SystemExit(78)
