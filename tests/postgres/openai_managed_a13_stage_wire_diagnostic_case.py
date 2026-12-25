"""Disposable A13 wire catalog exact discovery; no send."""
import os
from pathlib import Path
def run(admin):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A13_STAGE_WIRE_DISPOSABLE_ONLY')=='yes'
    with admin() as c:
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_openai_a13_stage_wire_draft.proposal.sql').read_text(),prepare=False);c.commit()
def install():
    import openai_managed_a13_stage_broker_case as prior
    prior.install()
    p=Path(__file__).with_name('openai_managed_a13_stage_broker_case.py')
    s=p.read_text(); marker="            check('a13_stage_broker_final_prior_A01_A02_A13_pins',c.execute(\"SELECT snapshot_v1.a13_stage_broker_prereqs(),snapshot_v1.a13_stage_launch_prereqs(),snapshot_v1.stage_launch_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_a13_runtime_pins()\").fetchone(),(True,)*6)"
    extra="\n    from openai_managed_a13_stage_wire_diagnostic_case import run\n    run(admin)"
    assert s.count(marker)==1;p.write_text(s.replace(marker,marker+extra,1))
if __name__=='__main__':install()
