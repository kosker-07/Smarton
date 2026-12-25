"""Disposable exact latest all-schema gate fixture hook. No product source changes."""
import os
from pathlib import Path
from hashlib import sha256
assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_POPULATED_RESTORE_ONLY')=='yes' and os.getenv('SMARTON_GM_RECOVERY_GATE_ONLY')=='1'
pins={"combined_adoption_harness.py":"338a61723644131ca08ee70c8580baa59b706169676bd2e36900270ec2464fb5","gm_metadata_recovery_gate_case.py":"1155412bca5707ff3469c0581690f18284237f4ff3c64dad1fa2c4b0f234bb7e"}
def read(name):
    p=Path(__file__).resolve().with_name(name)
    data=p.read_bytes();assert sha256(data).hexdigest()==pins[name], 'fixture source changed; re-review'
    return p,data.decode()
p,s=read('combined_adoption_harness.py')
mark="    scope_checks('reapplied')"
assert s.count(mark)==1
s=s.replace(mark,mark+"\n    from populated_restore_rehearsal import combined as populate_for_gate,gated_after_quarantine\n    restore_fixture=populate_for_gate(factory,admin,expect,gated=True)")
mark="        gm_metadata_recovery_gate_case.run(admin,db,expect,pg)"
assert s.count(mark)==1
s=s.replace(mark,mark+"\n        gated_after_quarantine(admin,restore_fixture)")
p.write_text(s)
p,s=read('gm_metadata_recovery_gate_case.py')
mark="    # Actual irreversible canonical quarantine on this disposable database only."
assert s.count(mark)==1
s=s.replace(mark,"    from populated_restore_rehearsal import stale_full_witness_fixture\n    stale_full_witness_fixture(admin,db,expect)\n"+mark)
mark="    expect('gm_recovery_metadata_evidence_preserved',counts(),(1,1,0,0,0,0,1,0))"
assert s.count(mark)==1
s=s.replace(mark,"    expect('gm_recovery_metadata_evidence_preserved',counts(),(1,1,0,0,0,0,1,1))")
p.write_text(s)
