"""Disposable local-peer fault choreography; not a shipped/operator entry."""
import json,os,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
import psycopg
from deploy.smarton import customer_strategy_ga4_install_review as m
class PlannedInterrupt(RuntimeError):pass
def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("SMARTON_PROSPECTIVE_INSTALL_FAULT_FIXTURE_ONLY")=="yes"
    assert os.getuid()==os.geteuid()==70 and os.getgid()==os.getegid()==70
    assert len(sys.argv)==2 and sys.argv[1] in ("canonical-interrupt","proposal-rollback")
    mode=sys.argv[1];nonce,pw=m.parse(sys.stdin.buffer.read(16385));m.source_check()
    phase="canonical-018" if mode=="canonical-interrupt" else "proposal-vault_enrollment_binding"
    i=next(i for i,s in enumerate(m.STEPS) if s.name==phase);actor=m.STEPS[i].actor
    with psycopg.connect(host=m.SOCKET,port=5432,dbname=m.DB,user=actor,sslmode="disable",autocommit=False) as db:
        with db.transaction():
            m.local_identity(db,actor);m.marker(db,nonce,pw,actor)
            complete,pending=m.journal(db);assert len(complete)==i and pending is None
            initial=m.catalog(db)
        if mode=="canonical-interrupt":
            actual=m.append
            def interrupt(conn,index,event,cat):
                if index==i and event=="complete":raise PlannedInterrupt()
                return actual(conn,index,event,cat)
            m.append=interrupt
            try:m.run_group(db,phase,nonce,pw)
            except PlannedInterrupt:pass
            else:raise AssertionError("interruption not exercised")
            finally:m.append=actual
            with db.transaction():
                complete,pending=m.journal(db)
                assert len(complete)==i and pending is not None and pending[0]==i and m.history_is(db,17)
                assert m.catalog(db)!=initial
        else:
            def interrupted_after_actual_sql(conn,step,passwords):
                m.atomic_action(conn,step,passwords)
                raise PlannedInterrupt()
            try:m.execute_step(db,i,nonce,pw,atomic=interrupted_after_actual_sql)
            except PlannedInterrupt:pass
            else:raise AssertionError("atomic rollback not exercised")
            with db.transaction():
                complete,pending=m.journal(db)
                assert len(complete)==i and pending is None and m.catalog(db)==initial
        print(json.dumps({"fault":mode,"actualPG16":True,"rollbackOrDurableIntentVerified":True,"production":False},sort_keys=True))
if __name__=="__main__":main()
