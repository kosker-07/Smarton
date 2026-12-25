"""Narrow removable disposable-CI hook. Pins exact base source; no stage/product file edits in review tree."""
import os,sys
from hashlib import sha256
from pathlib import Path
assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_TRANSPORT_GUARD_DISPOSABLE_ONLY')=='yes'
stage=sys.argv[1]
pins={"A01":"6cd679f2cb6549255eae377a995f7b78a7e506d7996a94a298a2f19974d0e612","A13":"5f9cc768ca89f28dd60bdd5316ac64f48feed84b04f42de73c2182130c0a7869","MANUAL":"5af478987f3f2392d370422abc8212eaefe0cfc11d27aa95b24bd7113cf2cf30"}
assert stage in pins
path=Path(__file__).resolve().with_name('full_chain_055_a14.py' if stage=='MANUAL' else 'customer_strategy_manifest_'+stage.lower()+'_case.py')
raw=path.read_bytes()
assert sha256(raw).hexdigest()==pins[stage], 'stage fixture source changed; review hook'
text=raw.decode()
if stage=='MANUAL':
    mark="    worker='a14-worker';key=ExecutionKey(tenant,subject,jobid,worker,1)"
    assert text.count(mark)==1
    text=text.replace(mark,"    from manifest_transport_guard_manual_case import install,manual_tick\n    install(admin,expect)\n"+mark)
    mark="            result=actual.tick()"
    assert text.count(mark)==1
    text=text.replace(mark,"            result=manual_tick(actual,synthetic_send,admin,expect,tenant,subject,jobid)")
else:
    mark="    print(json.dumps("
    assert text.count(mark)==1
    args="factory,admin,key,repository,runtime_request,execution['provider']['payload_sha256']" if stage=='A01' else "factory,admin,key,repo,actual,execution['provider']['payload_sha256']"
    text=text.replace(mark,"    from manifest_transport_guard_case import run as transport_guard_case\n    transport_guard_case("+repr(stage)+","+args+")\n"+mark)
path.write_text(text)
