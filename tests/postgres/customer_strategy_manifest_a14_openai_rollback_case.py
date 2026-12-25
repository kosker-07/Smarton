"""Disposable alternate A14 empty rollback/reinstall and evidence-preserving refusal."""
import os,sys
from pathlib import Path
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import psycopg
import w07_service_harness as pg
import customer_run_case as customer

UP=('customer_strategy_manifest_a14_openai_hold_bridge.proposal.sql','customer_strategy_manifest_a14_form2.proposal.sql','customer_strategy_manifest_a14_openai_derivation.proposal.sql')
DOWN=('customer_strategy_manifest_a14_openai_derivation_down.proposal.sql','customer_strategy_manifest_a14_form2_down.proposal.sql','customer_strategy_manifest_a14_openai_hold_bridge_down.proposal.sql')
MIG=Path(__file__).resolve().parents[2]/'internal/db'
PINS=('manifest_a01_runtime_pins','manifest_a01_runtime_seams','manifest_a02_runtime_pins','manifest_a02_runtime_seams','manifest_a13_runtime_pins','manifest_a13_runtime_seams')
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_OPENAI_A14_ROLLBACK_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
def empty(c,check):
    safety()
    q="SELECT "+','.join('snapshot_v1.'+x+'()' for x in PINS)
    before=c.execute(q).fetchone();assert before==(True,)*6
    customer._logins(c,('customer_strategy_manifest_a14_gate',))
    for name in UP:c.execute((MIG/name).read_text(),prepare=False);c.commit()
    check('A14_rollback_before_all_four_exact',c.execute("SELECT snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,True))
    for name in DOWN:c.execute((MIG/name).read_text(),prepare=False);c.commit()
    check('A14_rollback_exact_absence',c.execute("SELECT to_regclass('snapshot_v1.managed_openai_a14_review_binding') IS NULL,to_regclass('snapshot_v1.customer_strategy_manifest_a14_plan') IS NULL,to_regprocedure('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)') IS NULL,NOT has_schema_privilege('customer_strategy_manifest_a14_gate','snapshot_v1','USAGE')").fetchone(),(True,)*4)
    check('A14_rollback_prior_three_unchanged',c.execute(q).fetchone(),before)
    for name in UP:c.execute((MIG/name).read_text(),prepare=False);c.commit()
    check('A14_rollback_reinstall_exact',c.execute("SELECT snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,True))
def refusal(admin,j,check):
    safety()
    for name in (DOWN[0],DOWN[2]):
        with admin() as c:
            try:
                c.execute((MIG/name).read_text(),prepare=False)
            except psycopg.errors.RaiseException as exc:
                check('A14_rollback_nonempty_'+('derivation' if name==DOWN[0] else 'bridge'), 'evidence exists' in exc.diag.message_primary,True)
                c.rollback()
            else:
                c.rollback();raise AssertionError('rollback removed approved authority')
    with admin() as c:
        check('A14_rollback_refusal_preserves_plan',c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE job_id=%s",(j,)).fetchone()[0],1)
        check('A14_rollback_refusal_preserves_exact_seams',c.execute("SELECT snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,True))
def install(mode):
    safety();assert mode in ('empty','refusal')
    stage='a13' if mode=='empty' else 'a14'
    path=Path(__file__).with_name('customer_strategy_manifest_'+stage+'_openai_case.py')
    raw=path.read_bytes()
    assert sha256(raw).hexdigest()=={'a13':'1ec4dc952455d589a6d24ca0ca4d80ca2222189a1d6367debeff5dfeaaae8bfd','a14':'5a0d4b9193c7bbcb4261852cbe37e6c70785a6128f85d0a6dd6e686f2ccead9d'}[stage]
    lines=raw.decode().splitlines(keepends=True)
    marker="check('coinstalled_all_three_OpenAI_runtime_pins_seams'" if mode=='empty' else "check('immutable_plan_no_replay'"
    i=[n for n,s in enumerate(lines) if marker in s];assert len(i)==1
    indent='            ' if mode=='empty' else '    '
    op='empty(c,check)' if mode=='empty' else 'refusal(admin,j,check)'
    lines[i[0]+1:i[0]+1]=[indent+'from customer_strategy_manifest_a14_openai_rollback_case import '+op.split('(')[0]+'\n',indent+op+'\n']
    path.write_text(''.join(lines))
if __name__=='__main__':install(sys.argv[1])
