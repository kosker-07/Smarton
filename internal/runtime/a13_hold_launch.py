"""One hold step: reserve the approved A13 amount, or give back a hold no worker claimed.

Proposal, disabled by default and not part of any release. One fixed job from one
root-owned mount, one database login per step, then the process ends. A release names only
the exact hold; nothing else in it would be checked. It may be started with the hold and
waits, up to the time in its plan, for the lease to end or the consent to be taken back.
It has no provider key and no network use other than the database.
"""
import os,re,sys,time
from pathlib import Path

ROOT=Path('/run/secrets')
PLAN='smarton-a13-hold-plan'
STEPS={'reserve':'a13_hold_writer','release':'a13_hold_releaser','release_role':'role_hold_releaser'}
DONE={'reserve':('reserved','replay'),'release':('released','replay'),'release_role':('released','replay')}
_FIELDS={'step','tenant','subject','actor','database','job','generation','scopeGrant','scopeGeneration','roleJobSHA256'}
_RELEASE={'step','tenant','subject','database','job','generation','giveUpAt'}
WAIT=2;LONGEST=86400
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
class HoldUnavailable(RuntimeError):
    """Fixed codes only."""
def _need(ok,code):
    if not ok:raise HoldUnavailable(code)

def read_plan(raw,step):
    from internal.runtime.role_process_preflight import parse,DB_RE
    from internal.runtime.worker import WorkerScope
    from internal.runtime.a13_atomic_hold import HoldKey
    d=parse(raw)
    _need(type(d) is dict and set(d)=={'reserve':_FIELDS,'release':_RELEASE,'release_role':_RELEASE|{'role'}}[step],'plan shape')
    _need(step!='release_role' or d['role'] in ('A01','A02','A14','GM'),'plan role')
    # The mounted plan names its step: a reserve plan never releases, nor the other way round.
    _need(d['step']==step,'plan step')
    _need(type(d['database']) is str and DB_RE.fullmatch(d['database']),'plan database')
    _need(all(type(d[k]) is str and _ID.fullmatch(d[k]) for k in ('job',*(('scopeGrant',) if step=='reserve' else ('tenant','subject')))),'plan job')
    _need(all(type(d[k]) is int and 1<=d[k]<=2**53-1 for k in ('generation','scopeGeneration' if step=='reserve' else 'giveUpAt')) and d['generation']<=2,'plan generation')
    if step!='reserve':
        _need(d['giveUpAt']<=time.time()+LONGEST,'plan time')
        return d,HoldKey(d['tenant'],d['subject'],d['job'],d['generation'])
    _need(type(d['roleJobSHA256']) is str and re.fullmatch('[a-f0-9]{64}',d['roleJobSHA256']),'plan digest')
    _need(d['subject']!=d['actor'],'plan actor')
    from internal.skills.role_execution import ExecutionKey
    scope=WorkerScope(d['tenant'],d['subject'],d['actor'])
    return d,ExecutionKey(scope.tenant,scope.subject,d['job'],scope.actor,d['generation'])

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
    from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest,A13UnusedHold,RoleUnusedHold
    def connect():return psycopg.connect(**config,autocommit=False)
    if step=='reserve':
        return step,A13AtomicHold(connect,expected_database=d['database']).reserve(A13HoldRequest(key,d['scopeGrant'],d['scopeGeneration'],d['roleJobSHA256']),enabled=True).reason
    if step=='release':hold=A13UnusedHold(connect,expected_database=d['database']);once=lambda:hold.release(key,enabled=True)
    else:hold=RoleUnusedHold(connect,expected_database=d['database']);once=lambda:hold.release(d['role'],key,enabled=True)
    while True:
        result=once()
        # Only a hold that is still usable is asked about again; every other answer is final.
        if result!='stopped' or time.time()>=d['giveUpAt']:return step,result
        time.sleep(WAIT)

def main():
    try:step,result=run()
    except HoldUnavailable as reason:
        print('a13 hold: HOLD ('+str(reason)+')',flush=True);return 78
    except Exception:
        # Also an answer that was lost after a commit. The same plan may run again: the
        # database answers replay and never reserves or gives back twice.
        print('a13 hold: HOLD (unconfirmed, repeat the same plan)',flush=True);return 78
    print('a13 hold: '+step+' '+result,flush=True)
    return 0 if result in DONE[step] else 78

if __name__=='__main__':sys.exit(main())
