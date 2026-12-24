"""One hold step: reserve the approved A13 amount, or give back holds no worker claimed.

Proposal, disabled by default and not part of any release. Everything comes from one
root-owned mount, one database login per step, then the process ends. A reserve names one
job. A release names the exact holds, at most LARGEST of them in one shared process; it
never asks the database which holds exist. It asks at the start, at the end of each lease
and once every POLL seconds in between (a consent may be taken back earlier), over one
connection per round. After the time in its plan it asks nothing more.
A desk step runs until it is stopped and works on the entries of a13_hold_desk; a reserve
writes its entry there first, and makes no hold when that fails.
It has no provider key and no network use other than the database.
"""
import os,re,sys,time
from pathlib import Path

ROOT=Path('/run/secrets')
PLAN='smarton-a13-hold-plan'
STEPS={'reserve':'a13_hold_writer','release':'a13_hold_releaser','release_role':'role_hold_releaser','desk':'a13_hold_releaser','desk_role':'role_hold_releaser'}
_FIELDS={'step','tenant','subject','actor','database','job','generation','scopeGrant','scopeGeneration','roleJobSHA256','leaseUntil'}
_RELEASE={'step','database','giveUpAt','holds'}
_HOLD={'tenant','subject','job','generation','leaseUntil'}
POLL=60;AGAIN=5;LONGEST=86400;LARGEST=50
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
class HoldUnavailable(RuntimeError):
    """Fixed codes only."""
def _need(ok,code):
    if not ok:raise HoldUnavailable(code)

def read_plan(raw,step):
    from internal.runtime.role_process_preflight import parse,DB_RE
    d=parse(raw)
    _need(type(d) is dict and set(d)==(_FIELDS if step=='reserve' else {'step','database'} if step in ('desk','desk_role') else _RELEASE),'plan shape')
    # The mounted plan names its step: a reserve plan never releases, nor the other way round.
    _need(d['step']==step,'plan step')
    _need(type(d['database']) is str and DB_RE.fullmatch(d['database']),'plan database')
    name=lambda v:type(v) is str and bool(_ID.fullmatch(v))
    number=lambda v,most=2**53-1:type(v) is int and 1<=v<=most
    if step in ('desk','desk_role'):return d,None
    if step!='reserve':
        from internal.runtime.a13_atomic_hold import HoldKey
        _need(number(d['giveUpAt']) and type(d['holds']) is list and 1<=len(d['holds'])<=LARGEST,'plan size')
        want=_HOLD|({'role'} if step=='release_role' else set());holds=[]
        for h in d['holds']:
            _need(type(h) is dict and set(h)==want,'plan shape')
            _need(all(name(h[k]) for k in ('tenant','subject','job')) and number(h['generation'],2) and number(h['leaseUntil']),'plan job')
            _need(step!='release_role' or h['role'] in ('A01','A02','A14','GM'),'plan role')
            holds.append((h.get('role'),HoldKey(h['tenant'],h['subject'],h['job'],h['generation']),h['leaseUntil']))
        _need(len({x[:2] for x in holds})==len(holds),'plan repeats a hold')
        return d,holds
    from internal.runtime.worker import WorkerScope
    from internal.skills.role_execution import ExecutionKey
    _need(name(d['job']) and name(d['scopeGrant']),'plan job')
    _need(number(d['generation'],2) and number(d['scopeGeneration']) and number(d['leaseUntil']) and d['leaseUntil']>time.time(),'plan generation')
    _need(type(d['roleJobSHA256']) is str and re.fullmatch('[a-f0-9]{64}',d['roleJobSHA256']),'plan digest')
    _need(d['subject']!=d['actor'],'plan actor')
    scope=WorkerScope(d['tenant'],d['subject'],d['actor'])
    return d,ExecutionKey(scope.tenant,scope.subject,d['job'],scope.actor,d['generation'])

def give_back(holds,ask,give_up,wall=time.time,steady=time.monotonic,sleep=time.sleep):
    """One answer per hold. The limit is checked before every round, the first one too: by the
    wall clock of the plan and by a steady clock, so setting the wall clock back adds no time."""
    left=give_up-wall();_need(0<left<=LONGEST,'plan time')
    start=steady();end=start+left;rest=lambda:min(end-steady(),give_up-wall());tries=[0]*len(holds)
    # All holds share the minute marks of this program, so different leases do not add rounds.
    mark=lambda now:start+POLL*(int((now+AGAIN-start)//POLL)+1)
    due=dict.fromkeys(range(len(holds)),start);said=['waiting']*len(holds)
    while due:
        now=steady()
        if rest()<=0:break
        turn=[i for i,at in due.items() if at<=now]
        if turn:
            for i,answer in zip(turn,ask([holds[i][:2] for i in turn],rest),strict=True):
                # A usable hold waits for its lease. Any other answer that is not final is asked
                # about again after 5, 10, 20 and 40 seconds, once each, and then at the minute marks.
                if answer not in ('stopped','unconfirmed','busy','late'):said[i]=answer;del due[i];continue
                if answer!='late':said[i]='unconfirmed' if answer=='unconfirmed' else 'waiting'
                lease=holds[i][2]-wall();now=steady()
                if answer=='stopped' and lease>0:due[i]=min(mark(now),now+max(AGAIN,lease+1))
                elif tries[i]<4:due[i]=now+AGAIN*2**tries[i];tries[i]+=1
                else:due[i]=mark(now)
            continue
        sleep(max(0,min(min(due.values())-now,rest())))
    return said

def run():
    """Returns the step and what the database decided."""
    step=os.environ.get('SMARTON_A13_HOLD_STEP')
    _need(step in STEPS,'disabled')
    _need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_')) or k.lower().endswith('_proxy') or k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE') for k in os.environ),'ambient authority')
    from internal.runtime import role_process_preflight as pre
    from internal.runtime.worker_authority import read_secret
    role=STEPS[step]
    _need(frozenset(x.name for x in ROOT.iterdir())=={PLAN,pre.CA,pre.dsn_name(role)},'secret inventory')
    d,key=read_plan(read_secret(ROOT/PLAN,16384),step);read_secret(ROOT/pre.CA,65536)
    config=pre.parse_dsn(read_secret(ROOT/pre.dsn_name(role),4096),role,d['database'])
    import psycopg
    from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest,A13UnusedHold,RoleUnusedHold,HoldKey
    def connect():return psycopg.connect(**config,autocommit=False)
    from internal.runtime.a13_hold_desk import DESK,Desk,DeskUnavailable,work,until_signal
    try:
        if step=='reserve':
            desk=Desk(DESK/'a13','a13')
            try:desk.enter({'tenant':key.tenant,'subject':key.subject,'job':key.job_id,'generation':key.lease_generation,'leaseUntil':d['leaseUntil']})
            finally:desk.close()
        elif step in ('desk','desk_role'):
            kind='a13' if step=='desk' else 'role';desk=Desk(DESK/kind,kind);_need(desk.alone(),'another desk runs')
            hold=(A13UnusedHold if step=='desk' else RoleUnusedHold)(connect,expected_database=d['database'])
            total=work(desk,lambda some,left:hold.release_many([(role,HoldKey(*one)) for role,one in some],enabled=True,left=left),until_signal(),poll=POLL,again=AGAIN,largest=LARGEST)
            return step,'stopped '+' '.join(k+'='+str(total[k]) for k in ('released','replay','settled','closed'))
    except DeskUnavailable as reason:raise HoldUnavailable(str(reason)) from None
    if step=='reserve':
        return step,A13AtomicHold(connect,expected_database=d['database']).reserve(A13HoldRequest(key,d['scopeGrant'],d['scopeGeneration'],d['roleJobSHA256'],d['leaseUntil']),enabled=True).reason
    hold=(A13UnusedHold if step=='release' else RoleUnusedHold)(connect,expected_database=d['database'])
    said=give_back(key,lambda some,left:hold.release_many(some,enabled=True,left=left),d['giveUpAt'])
    return step,' '.join(k+'='+str(said.count(k)) for k in ('released','replay','settled','closed','claimed','missing','waiting','unconfirmed') if k in said)

def main():
    try:step,result=run()
    except HoldUnavailable as reason:
        print('a13 hold: HOLD ('+str(reason)+')',flush=True);return 78
    except Exception:
        # Also an answer that was lost after a commit. The same plan may run again: the
        # database answers replay and never reserves or gives back twice.
        print('a13 hold: HOLD (unconfirmed, repeat the same plan)',flush=True);return 78
    print('a13 hold: '+step+' '+result,flush=True)
    return 0 if result in ('reserved','replay') or step in ('desk','desk_role') or step!='reserve' and not {x.split('=')[0] for x in result.split()}-{'released','replay'} else 78

if __name__=='__main__':sys.exit(main())
