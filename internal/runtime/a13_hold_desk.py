"""The hold desk: remembers every hold durably until the database gave a final answer about it.

Proposal, disabled by default. The program that reserves money writes the exact hold here
BEFORE it asks the database, so a crash can leave an entry without a hold, never a hold
without an entry. One desk per releasing login runs until it is stopped; after a crash the
next start reads the same entries. It never asks the database which holds exist, and it
never decides about money: the database gives back only what was neither claimed nor sent.
An entry leaves only after the database's own final answer, never because of a clock or a
date in the entry. 'claimed' (kept money) and 'missing' (no hold yet) stay and are counted.
Programs that write or remove entries take turns by a short lock on the directory.

Limits for the whole desk, however many holds wait: one connection at a time, at most LARGEST
holds in one round, at least AGAIN seconds between rounds, at most MOST entries.
"""
import errno,fcntl,json,os,re,secrets,signal,stat,time
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

DESK=Path('/var/lib/smarton-holds');DESKS={'a13':'a13_hold_releaser','role':'role_hold_releaser'}
ROLES=('A01','A02','A14','GM');MOST=10000;LIMIT=60;TURN=5;HOUR=3600
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII);_NAME=re.compile('[a-f0-9]{64}[.]json')
_FINAL=('released','replay','settled','closed')
class DeskUnavailable(RuntimeError):
    """Fixed codes only."""
def _need(ok,code):
    if not ok:raise DeskUnavailable(code)
def _json(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

class Desk:
    """A private directory: one file per hold, named by the digest of the exact hold."""
    def __init__(self,path,kind):
        _need(kind in DESKS,'desk kind');self.kind=kind
        try:self._dir=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        except OSError:raise DeskUnavailable('desk directory') from None
        s=os.fstat(self._dir)
        if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:self.close();raise DeskUnavailable('desk directory')
    def close(self):os.close(self._dir)
    def _checked(self,hold):
        """(name, role, (tenant,subject,job,generation), lease end) of an exact hold, or None."""
        want={'tenant','subject','job','generation','leaseUntil'}|({'role'} if self.kind=='role' else set())
        if type(hold) is not dict or set(hold)!=want or not all(type(hold[k]) is str and _ID.fullmatch(hold[k]) for k in ('tenant','subject','job')):return None
        if not all(type(hold[k]) is int and 1<=hold[k]<=most for k,most in (('generation',2),('leaseUntil',2**53-1))) or self.kind=='role' and hold['role'] not in ROLES:return None
        key=(hold['tenant'],hold['subject'],hold['job'],hold['generation']);role=hold.get('role')
        return sha256(_json([role,*key])).hexdigest()+'.json',role,key,hold['leaseUntil']
    def _read(self,name):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self._dir)
        try:
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or not 0<s.st_size<=2048:return None
            raw=os.read(fd,2049)
        finally:os.close(fd)
        try:return self._checked(json.loads(raw))
        except (ValueError,UnicodeDecodeError):return None
    @contextmanager
    def _turn(self):
        """One writer at a time, at most TURN seconds of waiting. The lock ends with the process, also when it is killed."""
        fd=os.open('writers',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600,dir_fd=self._dir)
        try:
            end=time.monotonic()+TURN
            while True:
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
                except BlockingIOError:
                    if time.monotonic()>=end:raise DeskUnavailable('desk busy') from None
                    time.sleep(.01)
            yield
        finally:os.close(fd)
    def _write(self,name,raw,entry=True):
        """The whole file or nothing: written under another name, then named. An entry is synced and never replaces a file."""
        part=('.part-' if entry else '.now-')+secrets.token_hex(8);fd=os.open(part,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self._dir)
        try:
            try:
                if os.write(fd,raw)!=len(raw):raise OSError(errno.ENOSPC,'short write')
                if entry:os.fsync(fd)
            finally:os.close(fd)
            if entry:os.link(part,name,src_dir_fd=self._dir,dst_dir_fd=self._dir,follow_symlinks=False);os.unlink(part,dir_fd=self._dir)
            else:os.rename(part,name,src_dir_fd=self._dir,dst_dir_fd=self._dir)
        except BaseException:
            try:os.unlink(part,dir_fd=self._dir)
            except OSError:pass
            raise
        if entry:os.fsync(self._dir)
    def enter(self,hold):
        """Durable when this returns. The same hold twice is one entry; it never gets a second lease end."""
        ok=self._checked(hold);_need(ok,'desk entry');name=ok[0]
        try:
            with self._turn():
                try:old=self._read(name)
                except FileNotFoundError:
                    there=os.listdir(self._dir)
                    for x in there:
                        if x.startswith('.part-'):os.unlink(x,dir_fd=self._dir) # of a writer that died in its turn
                    _need(sum(1 for x in there if _NAME.fullmatch(x))<MOST,'desk full');self._write(name,_json(hold));return
                _need(old==ok,'desk entry differs');os.fsync(self._dir)
        except OSError:raise DeskUnavailable('desk write') from None
    def entries(self):
        """All readable entries, and how many files are none. Nothing unreadable is deleted or asked about."""
        good={};bad=0
        for name in os.listdir(self._dir):
            if name in ('lock','writers','metrics.json') or name.startswith(('.part-','.now-')):continue
            try:one=self._read(name)
            except OSError:one=None
            if one is None or one[0]!=name:bad+=1
            else:good[name]=one[1:]
        return good,bad
    def done(self,name,entry):
        """Removes exactly this entry. False: another program has its turn now, or the file is not this entry."""
        try:
            with self._turn():
                if self._read(name)!=(name,*entry):return False
                os.unlink(name,dir_fd=self._dir);os.fsync(self._dir);return True
        except (DeskUnavailable,FileNotFoundError):return False # already gone is no reason to stop the desk
    def alone(self):
        """Held until the process ends, also when it is killed. False: another desk runs."""
        self._lock=os.open('lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600,dir_fd=self._dir)
        try:fcntl.flock(self._lock,fcntl.LOCK_EX|fcntl.LOCK_NB);return True
        except BlockingIOError:return False
    def totals(self):
        try:
            fd=os.open('metrics.json',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=self._dir)
            try:old=json.loads(os.read(fd,4096))
            finally:os.close(fd)
            return {k:old[k] if type(old.get(k)) is int and old[k]>=0 else 0 for k in ('rounds','starts',*_FINAL)}
        except (OSError,ValueError,AttributeError):return dict.fromkeys(('rounds','starts',*_FINAL),0)
    def report(self,values):self._write('metrics.json',_json(values),entry=False) # counts and times only, no names

def work(desk,ask,stop,*,poll,again,largest,wall=time.time,steady=time.monotonic,sleep=time.sleep):
    """Rounds until stop(). ask(holds,left) answers in order; a hold leaves the desk only after a final answer."""
    start=steady();mark=lambda now:start+poll*(int((now+again-start)//poll)+1)
    due={};tries={};last={};total=desk.totals();total['starts']+=1
    while not stop():
        now=steady();holds,bad=desk.entries()
        for name in set(due)-set(holds):del due[name];tries.pop(name,None);last.pop(name,None)
        for name in holds:due.setdefault(name,now)
        turn=sorted((at,name) for name,at in due.items() if at<=now)[:largest];answers=()
        if turn:
            total['rounds']+=1;end=steady()+LIMIT
            answers=ask([holds[name][:2] for _,name in turn],lambda:end-steady());now=steady()
            for (_,name),answer in zip(turn,answers,strict=True):
                lease=holds[name][2]-wall();last[name]=answer # the lease only says when to ask again
                if answer in _FINAL and desk.done(name,holds[name]):
                    total[answer]+=1;del due[name],last[name],holds[name];tries.pop(name,None);continue
                if answer=='claimed':due[name]=now+HOUR
                elif answer in ('stopped','missing') and lease>0:due[name]=min(mark(now),now+max(again,lease+1))
                elif tries.get(name,0)<4:tries[name]=tries.get(name,0)+1;due[name]=now+again*2**(tries[name]-1)
                else:due[name]=mark(now)
        late=lambda some:max([0,*(int(wall()-holds[x][2]) for x in some)]);kept={k:[x for x in holds if last.get(x)==k] for k in ('claimed','missing')}
        desk.report({**total,'at':int(wall()),'waiting':len(holds),'unreadable':bad,'unconfirmed':sum(x in ('unconfirmed','late','busy') for x in answers),
            'claimed':len(kept['claimed']),'missing':len(kept['missing']),'oldestSecondsAfterLease':late(holds),'oldestClaimedSecondsAfterLease':late(kept['claimed'])})
        # A new entry is seen at the next look, at most one poll later. Two rounds are never closer than again.
        rest=max(again,min([poll,*(at-now for at in due.values())]))
        until=steady()+rest
        while not stop() and steady()<until:sleep(min(1,max(0,until-steady())))
    return total

def until_signal():
    """A stop request ends the desk between two rounds; nothing is lost either way."""
    asked=[]
    for one in (signal.SIGTERM,signal.SIGINT):signal.signal(one,lambda *_:asked.append(1))
    return lambda:bool(asked)
