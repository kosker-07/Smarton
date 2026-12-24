"""Private one-shot synthetic operator; no public service, no customer data."""
from dataclasses import asdict
import hashlib,json,os,stat,time
from . import deepseek_synthetic_smoke as model

MOUNT='/var/lib/smarton-model-verification'
SUBDIR='deepseek-one-shot-v1'
MODE='temporary_deepseek_smoke'
KEY_ENV='SMARTON_TEMP_DEEPSEEK_API_KEY'
UID=GID=65534
CONSUMED='consumed.json';RECEIPT='receipt.json'
RESERVATION=310_000
OPER_ID=hashlib.sha256(b'smarton-model-verification:deepseek-one-shot-v1').hexdigest()
_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC

def _same(fd,uid):
    st=os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=uid or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('storage unavailable')

def prepare_mount():
    """Only fixed mount, no chown/chmod of mount or its other entries."""
    root=os.open(MOUNT,_FLAGS)
    try:
        st=os.fstat(root)
        if st.st_uid!=0 or st.st_mode&0o022:raise ValueError('storage unavailable')
        try:
            os.mkdir(SUBDIR,0o700,dir_fd=root)
            fresh=True
        except FileExistsError:fresh=False
        fd=os.open(SUBDIR,_FLAGS,dir_fd=root)
        try:
            if fresh:
                _same(fd,0);os.fchown(fd,UID,GID);os.fsync(fd);os.fsync(root)
            _same(fd,UID)
            if os.fstat(fd).st_gid!=GID:raise ValueError('storage unavailable')
            return fd
        except BaseException:
            os.close(fd);raise
    finally:os.close(root)

def _write(fd,name,payload):
    raw=json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')+b'\n'
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    try:
        st=os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:raise ValueError('storage unavailable')
        view=memoryview(raw)
        while view:
            n=os.write(f,view)
            if n<=0:raise OSError('storage unavailable')
            view=view[n:]
        os.fsync(f)
    finally:os.close(f)
    os.fsync(fd)

def _exists(fd,name):
    try:os.stat(name,dir_fd=fd,follow_symlinks=False);return True
    except FileNotFoundError:return False

def run_once(fd,*,mode,key_reader,clock=time.time,probe=model.probe):
    """Dedicated operator caller owns storage; even incomplete marker denies forever.

    Mock probe and key_reader are local tests only. CLI does not expose either.
    """
    permit=None
    def consume(payload,ceiling):
        nonlocal permit
        now=int(clock())
        if permit is not None or payload!=model.PAYLOAD_SHA or ceiling!=model.CEILING or ceiling>RESERVATION or _exists(fd,RECEIPT):return None
        p=model.Permit(OPER_ID,payload,'deepseek',model.MODEL,model.RATE_VERSION,now+90,RESERVATION,'owner-deepseek-one-shot')
        try:_write(fd,CONSUMED,{'operationSha256':OPER_ID,'payloadSha256':payload,'provider':'deepseek','model':model.MODEL,'rateVersion':model.RATE_VERSION,'reservedMicrousd':RESERVATION,'state':'CONSUMED_BEFORE_KEY','deadline':p.deadline})
        except Exception:return None
        permit=p
        return p
    def verify(p):
        return p if permit==p and int(clock())<p.deadline else None
    def resolve(ref):
        if permit is None or ref!=permit.credential_ref or int(clock())>=permit.deadline:return None
        return key_reader()
    def finalize(p,response,draft,inp,out,cost):
        if permit!=p or int(clock())>=p.deadline or type(cost) is not int or not 0<=cost<=RESERVATION:return False
        if any(type(v) is not str or not model._HEX.fullmatch(v) for v in (response,draft)):return False
        if not model._int(inp,1,model.MAX_INPUT) or not model._int(out,1,model.MAX_OUTPUT):return False
        if cost!=(inp*model.INPUT_RATE+out*model.OUTPUT_RATE+999999)//1000000:return False
        try:
            _write(fd,RECEIPT,{'operationSha256':OPER_ID,'payloadSha256':p.payload_sha256,'provider':'deepseek','model':model.MODEL,'responseSha256':response,'draftSha256':draft,'inputTokens':inp,'outputTokens':out,'upperBoundMicrousd':cost,'state':'SYNTHETIC_DRAFT_ONLY'})
            return True
        except Exception:return False
    if mode!=MODE or _exists(fd,CONSUMED) or _exists(fd,RECEIPT):return model.Result('NOT_SENT')
    try:return probe(provider_mode=mode,consume=consume,reverify=verify,resolve=resolve,finalize=finalize,clock=clock)
    except Exception:return model.Result('UNKNOWN_EXTERNAL' if permit else 'NOT_SENT')

def _mounted():
    # Linux mountinfo recognizes bind mounts even when device numbers match.
    with open('/proc/self/mountinfo',encoding='ascii') as f:
        return any(len(parts:=line.split())>=10 and parts[4]==MOUNT for line in f)

def main():
    fd=None
    try:
        if os.geteuid()!=0 or os.environ.get('SMARTON_MODEL_VERIFICATION_MODE')!=MODE or not _mounted():raise ValueError()
        fd=prepare_mount()
        os.setgroups([]);os.setgid(GID);os.setuid(UID)
        if os.geteuid()!=UID or os.getegid()!=GID or os.getgroups():raise ValueError()
        result=run_once(fd,mode=MODE,key_reader=lambda:os.environ.pop(KEY_ENV,None))
        print(json.dumps(asdict(result),separators=(',',':')),flush=True)
        return 0 if result.state=='SYNTHETIC_DRAFT_ONLY' else 2
    except Exception:
        print('{"state":"NOT_SENT"}',flush=True);return 2
    finally:
        if fd is not None:os.close(fd)
if __name__=='__main__':raise SystemExit(main())
