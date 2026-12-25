"""Disposable exact latest all-schema gate fixture hook."""
import os
from pathlib import Path
from hashlib import sha256
assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_POPULATED_RESTORE_ONLY')=='yes' and os.getenv('SMARTON_GM_RECOVERY_GATE_ONLY')=='1'
p=Path(__file__).resolve().with_name('combined_adoption_harness.py')
data=p.read_bytes();assert sha256(data).hexdigest()=='e64b7a050afea94bd737c532125880f37398c436cfea082d85a7e1056bca601e'
s=data.decode()
mark="    scope_checks('reapplied')"
assert s.count(mark)==1
s=s.replace(mark,mark+"\n    from populated_restore_rehearsal import combined as populate_for_gate,gated_after_quarantine\n    restore_fixture=populate_for_gate(factory,admin,expect,gated=True)")
mark="        gm_metadata_recovery_gate_case.run(admin,db,expect,pg)"
assert s.count(mark)==1
s=s.replace(mark,mark+"\n        gated_after_quarantine(admin,restore_fixture)")
p.write_text(s)
