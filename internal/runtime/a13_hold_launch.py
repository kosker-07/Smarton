"""One hold step: reserve the approved A13 amount, or give back a hold no worker claimed.

Proposal, disabled by default and not part of any release. One fixed job from one
root-owned mount, one database login per step, one attempt, then the process ends.
It has no provider key and no network use other than the database.
"""
import os,re,sys
from pathlib import Path

ROOT=Path('/run/secrets')
PLAN='smarton-a13-hold-plan'
STEPS={'reserve':'a13_hold_writer','release':'a13_hold_releaser','release_role':'role_hold_releaser'}
DONE={'reserve':('reserved','replay'),'release':('released','replay'),'release_role':('released','replay')}
_FIELDS={'step','tenant','subject','actor','database','job','generation','scopeGrant','scopeGeneration','roleJobSHA256'}
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
class HoldUnavailable(RuntimeError):
    """Fixed codes only."""
def _need(ok,code):
    if not ok:raise HoldUnavailable(code)

def read_plan(raw,step):
    from internal.runtime.role_process_preflight import parse,DB_RE
    from internal.runtime.worker import WorkerScope
    d=parse(raw)
    _need(type(d) is dict and set(d)==_FIELDS|({'role'} if step=='release_role' else set()),'plan shape')
    _need(step!='release_role' or d['role'] in ('A01','A02','A14','GM'),'plan role')
    # The mounted plan names its step: a reserve plan never releases, nor the other way round.
    _need(d['step']==step,'plan step')
    _need(type(d['database']) is str and DB_RE.fullmatch(d['database']),'plan database')
    _need(all(type(d[k]) is str and _ID.fullmatch(d[k]) for k in ('job','scopeGrant')),'plan job')
    _need(all(type(d[k]) is int and 1<=d[k]<=2**53-1 for k in ('generation','scopeGeneration')) and d['generation']<=2,'plan generation')
    _need(type(d['roleJobSHA256']) is str and re.fullmatch('[a-f0-9]{64}',d['roleJobSHA256']),'plan digest')
    _need(d['subject']!=d['actor'],'plan actor')
    return d,WorkerScope(d['tenant'],d['subject'],d['actor'])

def run():
    """Returns the step and what the database decided."""
    step=os.environ.get('SMARTON_A13_HOLD_STEP')
    _need(step in STEPS,'disabled')
    _need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_')) or k.lower().endswith('_proxy') or k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE') for k in os.environ),'ambient authority')
    from internal.runtime import role_process_preflight as pre
    from internal.runtime.worker_authority import read_secret
    role=STEPS[step]
    _need(frozenset(x.name for x in ROOT.iterdir())=={PLAN,pre.CA,pre.dsn_name(role)},'secret inventory')
    d,scope=read_plan(read_secret(ROOT/PLAN,16384),step);read_secret(ROOT/pre.CA,65536)
    config=pre.parse_dsn(read_secret(ROOT/pre.dsn_name(role),4096),role,d['database'])
    import psycopg
    from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest,A13UnusedHold,RoleUnusedHold
    from internal.skills.role_execution import ExecutionKey
    def connect():return psycopg.connect(**config,autocommit=False)
    key=ExecutionKey(scope.tenant,scope.subject,d['job'],scope.actor,d['generation'])
    if step=='reserve':
        return step,A13AtomicHold(connect,expected_database=d['database']).reserve(A13HoldRequest(key,d['scopeGrant'],d['scopeGeneration'],d['roleJobSHA256']),enabled=True).reason
    if step=='release_role':return step,RoleUnusedHold(connect,expected_database=d['database']).release(d['role'],key,enabled=True)
    return step,A13UnusedHold(connect,expected_database=d['database']).release(key,enabled=True)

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
