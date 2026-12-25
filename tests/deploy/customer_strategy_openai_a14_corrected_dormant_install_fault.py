"""Disposable hosted fixture only; actual V4 install interruption/rollback."""
import json,os,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
import psycopg
from deploy.smarton import customer_strategy_openai_a14_corrected_dormant_install_review as profile
m=profile.core
class PlannedFault(RuntimeError):pass
def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("SMARTON_A14_CORRECTED_DORMANT_INSTALL_FAULT_FIXTURE_ONLY")=="yes"
    assert (os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(70,70,70,70)
    assert len(sys.argv)==2 and sys.argv[1] in ("canonical-018","proposal-gm_commitment_enrollment_v1")
    start=sys.argv[1];nonce,pw=m.parse(sys.stdin.buffer.read(16385));m.source_check()
    mode=os.environ.get("SMARTON_A14_CORRECTED_DORMANT_INSTALL_FAULT_TARGET")
    assert mode in ("canonical","a14-response") and (start=="canonical-018")== (mode=="canonical")
    target={"a14-response":"proposal-customer_strategy_manifest_openai_a14_response_dormant","canonical":"canonical-018","route-response":"proposal-customer_strategy_manifest_openai_a02_response_dormant","a13-route":"proposal-customer_strategy_manifest_openai_a13_stage_wire_draft","a13-response":"proposal-customer_strategy_manifest_openai_a13_response_dormant","gm-claim":"proposal-gm_openai_claim_only_v1_dormant"}[mode]
    relation={"a14-response":"snapshot_v1.manifest_stage_a14_response_observed","route-response":"snapshot_v1.manifest_stage_a02_response_observed","a13-route":"snapshot_v1.manifest_stage_a13_wire_admission","a13-response":"snapshot_v1.manifest_stage_a13_response_observed","gm-claim":"gm_openai_claim_only_v1.opened"}.get(mode)
    i=next(i for i,s in enumerate(m.STEPS) if s.name==target);actor=m.STEPS[i].actor
    def connection():return psycopg.connect(host=m.SOCKET,port=5432,dbname=m.DB,user=actor,sslmode="disable",autocommit=False)
    with connection() as db:
        if start=="canonical-018":
            old=m.append
            def interrupt(conn,index,event,cat):
                if index==i and event=="complete":raise PlannedFault()
                return old(conn,index,event,cat)
            m.append=interrupt
        else:
            old=m.execute_step
            def interrupt(conn,index,n,p):
                if index!=i:return old(conn,index,n,p)
                def after_sql(c,s,passwords):
                    m.atomic_action(c,s,passwords)
                    assert c.execute("SELECT to_regclass(%s) IS NOT NULL",(relation,)).fetchone()==(True,)
                    raise PlannedFault()
                return profile.prior.prior.prior.prior.prior.prior.prior._exact_execute(conn,index,n,p,atomic=after_sql)
            m.execute_step=interrupt
        try:m.run_group(db,start,nonce,pw,connections=connection)
        except PlannedFault:pass
        else:raise AssertionError("planned fault not exercised")
        finally:
            if start=="canonical-018":m.append=old
            else:m.execute_step=old
        with db.transaction():
            complete,pending=m.journal(db);assert len(complete)==i
            if start=="canonical-018":
                assert pending is not None and pending[0]==i and m.history_is(db,17) and m.catalog(db)!=pending[5]
            else:
                assert pending is None and m.catalog(db)==complete[-1][5]
                assert db.execute("SELECT to_regclass(%s) IS NULL",(relation,)).fetchone()==(True,)
        print(json.dumps({"actualPG16":True,"rollbackOrDurableIntentVerified":True,"production":False},sort_keys=True))
if __name__=="__main__":
    try:main()
    except BaseException as exc:
        import traceback
        print("OPENAI_FAULT_DIAGNOSTIC "+type(exc).__name__+" "+str(getattr(exc,"sqlstate",None)),file=sys.stderr)
        for frame in traceback.extract_tb(exc.__traceback__):
            print("OPENAI_FAULT_DIAGNOSTIC "+Path(frame.filename).name+":"+str(frame.lineno)+" "+frame.name,file=sys.stderr)
        if isinstance(exc,m.Rejected):print("OPENAI_FAULT_DIAGNOSTIC "+str(exc),file=sys.stderr)
        raise SystemExit(1)
